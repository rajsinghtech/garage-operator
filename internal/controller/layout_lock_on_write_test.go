/*
Copyright 2026 Raj Singh.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func TestLayoutMutationBusyRemainsAPendingWait(t *testing.T) {
	coordinator := NewLayoutMutationCoordinator()
	key := types.NamespacedName{Namespace: "garage", Name: "garage"}
	release, acquired := coordinator.TryAcquire(key)
	if !acquired {
		t.Fatal("could not hold the layout coordinator")
	}
	defer release()
	_, err := acquireLayoutMutationUnconditionally(coordinator, key)
	if !stderrors.Is(err, errLayoutMutationPending) || !stderrors.Is(err, errLayoutMutationBusy) {
		t.Fatalf("contention error %v must match errLayoutMutationPending and errLayoutMutationBusy", err)
	}
	if want := "garage layout mutation pending: another reconciler is changing Garage layout garage/garage"; err.Error() != want {
		t.Fatalf("contention error = %q, want %q", err.Error(), want)
	}
}

func TestFederatedImportSkipsCoordinatorWhenRolesExist(t *testing.T) {
	const remoteNodeID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cap10 := uint64((10 * 1024 * 1024 * 1024))
	layout := garage.ClusterLayout{
		Version: 3,
		Roles: []garage.LayoutNodeRole{{
			ID: remoteNodeID, Zone: "ottawa", Capacity: &cap10,
			Tags: []string{"tier:storage", "cluster-uid:remote-uid"},
		}},
	}
	server := newLayoutWriteRecorder(t, layout)
	remote := garagev1beta2.RemoteClusterConfig{
		Name: "ottawa",
		Zone: "ottawa",
		Connection: garagev1beta2.RemoteClusterConnection{
			AdminAPIEndpoint: server.server.URL,
			AdminTokenSecretRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "ottawa-admin"},
				Key:                  DefaultAdminTokenKey,
			},
		},
	}
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: "garage", UID: "local-uid"},
		Spec: garagev1beta2.GarageClusterSpec{
			Zone:           "robbinsdale",
			RemoteClusters: []garagev1beta2.RemoteClusterConfig{remote},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ottawa-admin", Namespace: cluster.Namespace},
		Data:       map[string][]byte{DefaultAdminTokenKey: []byte("remote-token")},
	}
	fakeClient := fake.NewClientBuilder().
		WithScheme(connectNodesAnnotationTestScheme(t)).
		WithObjects(cluster, secret).
		Build()
	coordinator := NewLayoutMutationCoordinator()
	release, acquired := coordinator.TryAcquire(layoutOwnerKey(cluster))
	if !acquired {
		t.Fatal("could not hold the layout coordinator")
	}
	defer release()

	var logs strings.Builder
	ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) {
		logs.WriteString(prefix + args + "\n")
	}, funcr.Options{Verbosity: 1}))
	reconciler := &GarageClusterReconciler{
		Client: fakeClient, APIReader: fakeClient, Scheme: fakeClient.Scheme(), LayoutMutations: coordinator,
	}
	localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
		ID: remoteNodeID, IsUp: true, Role: &garage.NodeAssignedRole{Zone: remote.Zone, Capacity: &cap10},
	}}}
	status, err := reconciler.connectAndObserveRemoteClusterWithLayout(
		ctx, cluster, server.client(), localStatus, remote, true,
	)
	if err != nil {
		t.Fatalf("federation pass returned %v; a no-op import must not take the coordinator", err)
	}
	if !status.Connected || status.HealthyNodes != 1 {
		t.Fatalf("remote status = %+v, want connected with 1 healthy node", status)
	}
	if server.writeCount() != 0 {
		t.Fatalf("no-op import wrote to the layout: %v", server.writes)
	}
	if strings.Contains(logs.String(), "Failed to add remote nodes to layout") {
		t.Fatalf("no-op import logged an error while the coordinator was held:\n%s", logs.String())
	}
}

func TestFederatedImportLayoutLockContentionIsNotAnError(t *testing.T) {
	const (
		remoteNodeID   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		importFailed   = "Failed to add remote nodes to layout"
		importDeferred = "Waiting to import remote roles behind another layout writer"
	)
	for _, tc := range []struct {
		name         string
		storageDrain *garagev1beta2.StorageDrainStatus
		wantError    bool
	}{
		{name: "lock held by another reconciler", wantError: false},
		{name: "storage drain active", storageDrain: &garagev1beta2.StorageDrainStatus{}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + args + "\n")
			}, funcr.Options{Verbosity: 1}))

			// A missing remote role is work, so the import must take the
			// coordinator. The admin server should not be called for a write
			// when the lock is held; drain refuses before the write too.
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == pathGetClusterLayout {
					_ = writeJSON(w, garage.ClusterLayout{Version: 1})
					return
				}
				if r.URL.Path == pathGetClusterStatus {
					_ = writeJSON(w, garage.ClusterStatus{})
					return
				}
				if tc.wantError {
					http.NotFound(w, r)
					return
				}
				t.Errorf("unexpected local Admin API request %s while the layout is not ours to change", r.URL.Path)
				http.NotFound(w, r)
			}))
			t.Cleanup(server.Close)

			remote := garagev1beta2.RemoteClusterConfig{
				Name: "ottawa",
				Zone: "ottawa",
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: server.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "ottawa-admin"},
						Key:                  DefaultAdminTokenKey,
					},
				},
			}
			cluster := &garagev1beta2.GarageCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: "garage", UID: "local-uid"},
				Spec: garagev1beta2.GarageClusterSpec{
					Zone:           "robbinsdale",
					RemoteClusters: []garagev1beta2.RemoteClusterConfig{remote},
				},
				Status: garagev1beta2.GarageClusterStatus{StorageDrain: tc.storageDrain},
			}
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ottawa-admin", Namespace: cluster.Namespace},
				Data:       map[string][]byte{DefaultAdminTokenKey: []byte("remote-token")},
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(connectNodesAnnotationTestScheme(t)).
				WithObjects(cluster, secret).
				Build()
			coordinator := NewLayoutMutationCoordinator()
			if !tc.wantError {
				release, acquired := coordinator.TryAcquire(layoutOwnerKey(cluster))
				if !acquired {
					t.Fatal("could not hold the layout coordinator")
				}
				defer release()
			}
			reconciler := &GarageClusterReconciler{
				Client: fakeClient, APIReader: fakeClient, Scheme: fakeClient.Scheme(), LayoutMutations: coordinator,
			}
			localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
				ID: remoteNodeID, IsUp: true, Role: &garage.NodeAssignedRole{Zone: remote.Zone},
			}}}
			status, err := reconciler.connectAndObserveRemoteClusterWithLayout(
				ctx, cluster, garage.NewClient(server.URL, "local-token"), localStatus, remote, true,
			)
			if err != nil {
				t.Fatalf("federation pass returned %v; the import is best-effort", err)
			}
			if !status.Connected || status.HealthyNodes != 1 {
				t.Fatalf("remote status = %+v, want connected with 1 healthy node", status)
			}
			out := logs.String()
			if got := strings.Contains(out, importFailed); got != tc.wantError {
				t.Fatalf("logged %q = %v, want %v; logs:\n%s", importFailed, got, tc.wantError, out)
			}
			if !tc.wantError && !strings.Contains(out, importDeferred) {
				t.Fatalf("wanted %q in logs:\n%s", importDeferred, out)
			}
		})
	}
}

func TestGarageNodeHealthyPassDoesNotTakeCoordinator(t *testing.T) {
	scheme := siteRoleScheme(t)
	capacity := resource.MustParse("10Gi")
	size := uint64(capacity.Value())
	cluster := siteRoleCluster("garage", "")
	cluster.Spec.Zone = "dc1"
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "n1", Namespace: siteRoleTestNS, UID: "n1-uid", Generation: 1},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
			NodeID:     siteRoleTestNodeID,
			Zone:       "dc1",
			Capacity:   &capacity,
			External:   &garagev1beta1.ExternalNodeConfig{Address: "10.0.0.9", Port: 3901},
		},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: siteRoleTestNodeID,
			Phase:  PhaseReady,
		},
	}
	meta.SetStatusCondition(&node.Status.Conditions, metav1.Condition{
		Type:   PhaseReady,
		Status: metav1.ConditionTrue,
		Reason: "NodeReady",
	})
	role := garage.LayoutNodeRole{
		ID:       siteRoleTestNodeID,
		Zone:     "dc1",
		Capacity: &size,
		Tags: []string{
			"cluster:" + cluster.Name + "/" + cluster.Namespace,
			nodeClusterUIDTagPrefix + string(cluster.UID),
			"tier:" + tierStorage,
			nodeRPCAddressTagPrefix + "10.0.0.9:3901",
		},
	}
	server := newLayoutWriteRecorder(t, garage.ClusterLayout{Version: 3, Roles: []garage.LayoutNodeRole{role}})
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).WithObjects(node, cluster).Build()
	coordinator := NewLayoutMutationCoordinator()
	release, acquired := coordinator.TryAcquire(layoutOwnerKey(cluster))
	if !acquired {
		t.Fatal("could not hold the layout coordinator")
	}
	defer release()
	reconciler := &GarageNodeReconciler{Client: kubeClient, Scheme: scheme, LayoutMutations: coordinator}
	runLocked := func(mutate func() error) error {
		return runLayoutMutation(context.Background(), coordinator, cluster, server.client(), mutate)
	}
	err := reconciler.reconcileNodeWithLayoutLock(context.Background(), node, cluster, server.client(), cluster, runLocked)
	if err != nil {
		t.Fatalf("healthy no-op returned %v; it must not take the coordinator", err)
	}
	if server.writeCount() != 0 {
		t.Fatalf("healthy no-op wrote to the layout: %v", server.writes)
	}
}

func TestGarageNodeWriteContentionDoesNotUseFailedReady(t *testing.T) {
	scheme := siteRoleScheme(t)
	capacity := resource.MustParse("10Gi")
	cluster := siteRoleCluster("garage", "")
	cluster.Spec.Zone = "dc1"
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "n1", Namespace: siteRoleTestNS, UID: "n1-uid", Generation: 1},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
			NodeID:     siteRoleTestNodeID,
			Zone:       "dc1",
			Capacity:   &capacity,
			External:   &garagev1beta1.ExternalNodeConfig{Address: "10.0.0.9", Port: 3901},
		},
		Status: garagev1beta1.GarageNodeStatus{NodeID: siteRoleTestNodeID, Phase: PhaseReady},
	}
	meta.SetStatusCondition(&node.Status.Conditions, metav1.Condition{
		Type: PhaseReady, Status: metav1.ConditionTrue, Reason: "NodeReady",
	})
	// Empty roles: the node needs a layout assignment, so the write path
	// must take the coordinator and lose it.
	server := newLayoutWriteRecorder(t, garage.ClusterLayout{Version: 3})
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).WithObjects(node, cluster).Build()
	coordinator := NewLayoutMutationCoordinator()
	release, acquired := coordinator.TryAcquire(layoutOwnerKey(cluster))
	if !acquired {
		t.Fatal("could not hold the layout coordinator")
	}
	defer release()
	reconciler := &GarageNodeReconciler{Client: kubeClient, Scheme: scheme, LayoutMutations: coordinator}
	runLocked := func(mutate func() error) error {
		return runLayoutMutation(context.Background(), coordinator, cluster, server.client(), mutate)
	}
	err := reconciler.reconcileNodeWithLayoutLock(context.Background(), node, cluster, server.client(), cluster, runLocked)
	if !stderrors.Is(err, errLayoutMutationBusy) {
		t.Fatalf("err = %v, want errLayoutMutationBusy", err)
	}
	if server.writeCount() != 0 {
		t.Fatalf("lost writer wrote to the layout: %v", server.writes)
	}
}

func TestGarageNodeRolloutActorDoesNotDeferOwnHandoff(t *testing.T) {
	const nodeUID = "324db29b-9b68-4147-834d-445ba899e8db"
	actor := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "garage-node-net", Namespace: "garage", UID: types.UID(nodeUID), Generation: 5},
		Status:     garagev1beta1.GarageNodeStatus{ObservedGeneration: 4, Connected: true, InLayout: true},
	}
	bystander := actor.DeepCopy()
	bystander.Name = "garage-node-1"
	bystander.UID = "11111111-1111-1111-1111-111111111111"
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: "garage"},
		Status: garagev1beta2.GarageClusterStatus{
			StorageRollout: &garagev1beta2.StorageRolloutStatus{
				GarageNodeName:     "garage-node-net",
				GarageNodeUID:      nodeUID,
				GarageNodeID:       "76786dd44a2a19896c964509d26f324f9841adeced58288e23c3f2a9e99724e0",
				WorkloadUID:        "3e288777-7a43-4809-af1e-55e7053090d0",
				PreviousPodUID:     "4875b0b5-b8df-4802-a344-03838c233b74",
				DesiredPodSpecHash: "470069d8aefdd3ca",
				DesiredConfigHash:  "e7984851ddaafa9a",
			},
		},
	}
	if !nodeLocalPoolRolloutConditionActive(cluster) {
		t.Fatal("test setup: storage rollout must be an active handoff")
	}
	if garageNodeDefersLayoutDuringRolloutHandoff(actor, cluster) {
		t.Fatal("rollout actor must keep reconciling so the parent can observe a fresh Connected and InLayout identity")
	}
	if !garageNodeDefersLayoutDuringRolloutHandoff(bystander, cluster) {
		t.Fatal("a bystander GarageNode must defer layout writes during another node's handoff")
	}
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}
