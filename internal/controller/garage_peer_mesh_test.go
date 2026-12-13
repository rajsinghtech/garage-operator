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
	"errors"
	"sort"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func fullPeerHealth(storageNodes int) *garage.ClusterHealth {
	return &garage.ClusterHealth{
		Status: healthStatusHealthy, StorageNodes: storageNodes, StorageNodesUp: storageNodes,
		Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 256,
	}
}

// #733: a storage node that just restarted is up from its own view and from
// whichever peer the Admin Service picked, but another process can still be
// waiting out its redial backoff. Any lagging view must block the next stop.
func TestGaragePeerMeshObservationRequiresEveryView(t *testing.T) {
	lagging := &garage.ClusterHealth{
		Status: "degraded", StorageNodes: 3, StorageNodesUp: 2,
		Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 0,
	}
	view := func(name string, h *garage.ClusterHealth, err error) garagePeerView {
		return garagePeerView{pod: types.NamespacedName{Namespace: "ns", Name: name}, health: h, err: err}
	}
	cases := []struct {
		name    string
		obs     *garagePeerMeshObservation
		wantErr string
	}{
		{name: "all views connected", obs: &garagePeerMeshObservation{views: []garagePeerView{
			view("storage-0", fullPeerHealth(3), nil), view("storage-1", fullPeerHealth(3), nil), view("gw-0", fullPeerHealth(3), nil),
		}}},
		{name: "one gateway lags", obs: &garagePeerMeshObservation{views: []garagePeerView{
			view("storage-0", fullPeerHealth(3), nil), view("gw-0", lagging, nil),
		}}, wantErr: "ns/gw-0 does not yet see every storage node"},
		{name: "unreadable view", obs: &garagePeerMeshObservation{views: []garagePeerView{
			view("storage-0", fullPeerHealth(3), nil), view("storage-1", nil, errors.New("timeout")),
		}}, wantErr: "could not read Garage health from Pod ns/storage-1"},
		{name: "no live process", obs: &garagePeerMeshObservation{}, wantErr: "no live Garage process"},
		{name: "not observed", obs: nil, wantErr: "no per-process Garage connectivity observation"},
		{name: "discovery failed", obs: &garagePeerMeshObservation{err: errors.New("list failed")}, wantErr: "list failed"},
		{name: "empty layout", obs: &garagePeerMeshObservation{views: []garagePeerView{
			view("storage-0", &garage.ClusterHealth{Status: healthStatusHealthy}, nil),
		}}, wantErr: "does not yet see every storage node"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.obs.require()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("require() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("require() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

const peerMeshNamespace = "garage"

func peerMeshPod(name, cluster, tier string, ready bool) *corev1.Pod {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: peerMeshNamespace,
			Labels: map[string]string{labelCluster: cluster, labelTier: tier},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: "10.0.0.1",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}},
		},
	}
}

// The sweep must cover the storage cluster's own storage and gateway Pods and
// the Pods of gateway-only clusters attached to the same layout, because those
// gateways are where client requests fail with 503 when they lag (#733).
func TestGaragePeerMeshCoversStorageAndAttachedGateways(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := garagev1beta2.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	const ns = peerMeshNamespace
	storage := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "storage", Namespace: ns, UID: "storage-uid"},
		Spec:       garagev1beta2.GarageClusterSpec{Storage: &garagev1beta2.StorageSpec{}},
	}
	attached := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: ns, UID: "edge-uid"},
		Spec: garagev1beta2.GarageClusterSpec{
			Gateway:   &garagev1beta2.GatewaySpec{},
			ConnectTo: &garagev1beta2.ConnectToConfig{ClusterRef: &garagev1beta2.ClusterReference{Name: "storage"}},
		},
	}
	unrelatedStorage := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: ns, UID: "other-uid"},
		Spec:       garagev1beta2.GarageClusterSpec{Storage: &garagev1beta2.StorageSpec{}},
	}
	unrelatedGateway := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "other-edge", Namespace: ns, UID: "other-edge-uid"},
		Spec: garagev1beta2.GarageClusterSpec{
			Gateway:   &garagev1beta2.GatewaySpec{},
			ConnectTo: &garagev1beta2.ConnectToConfig{ClusterRef: &garagev1beta2.ClusterReference{Name: "other"}},
		},
	}
	objects := []client.Object{
		storage, attached, unrelatedStorage, unrelatedGateway,
		peerMeshPod("storage-a-0", "storage", tierStorage, true),
		peerMeshPod("storage-b-0", "storage", tierStorage, true),
		peerMeshPod("storage-gateway-0", "storage", tierGateway, true),
		peerMeshPod("storage-unready-0", "storage", tierStorage, false),
		peerMeshPod("storage-job", "storage", "", true),
		peerMeshPod("edge-0", "edge", tierGateway, true),
		peerMeshPod("other-0", "other", tierStorage, true),
		peerMeshPod("other-edge-0", "other-edge", tierGateway, true),
	}
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()

	views := map[string]*garage.ClusterHealth{}
	asked := []string{}
	reconciler := &GarageClusterReconciler{
		Client: kubeClient, APIReader: kubeClient, Scheme: scheme,
		garagePeerHealthGetter: func(_ context.Context, pod *corev1.Pod) (*garage.ClusterHealth, error) {
			asked = append(asked, pod.Name)
			if h, ok := views[pod.Name]; ok {
				return h, nil
			}
			return fullPeerHealth(2), nil
		},
	}
	if err := reconciler.requireGaragePeerMeshConnected(ctx, storage); err != nil {
		t.Fatalf("fully connected mesh refused: %v", err)
	}
	want := "edge-0,storage-a-0,storage-b-0,storage-gateway-0"
	sort.Strings(asked)
	got := strings.Join(asked, ",")
	if got != want {
		t.Fatalf("peer views read from %s, want %s", got, want)
	}

	// The attached gateway has not redialed the restarted storage node yet.
	views["edge-0"] = &garage.ClusterHealth{
		Status: "degraded", StorageNodes: 2, StorageNodesUp: 1,
		Partitions: 256, PartitionsQuorum: 0, PartitionsAllOK: 0,
	}
	asked = nil
	err := reconciler.requireGaragePeerMeshConnected(ctx, storage)
	if err == nil || !strings.Contains(err.Error(), "garage/edge-0") {
		t.Fatalf("lagging attached gateway did not block: %v", err)
	}
}

// #733 end to end on the GarageNode StatefulSet path the reporter used: the
// Service-picked health answer is fully healthy and the candidate identity is
// live, but one other process still lags. No Pod may be deleted and no actor
// may be persisted until that process has redialed.
func TestStorageRolloutWaitsForEveryProcessToReconnect(t *testing.T) {
	ctx := context.Background()
	cluster, _, pod, fakeClient := singleStatefulSetRolloutFixture(t, ctx)
	state := healthyNodeLocalPoolRolloutState(testGarageNodeID)
	state.peerMesh = &garagePeerMeshObservation{views: []garagePeerView{
		{pod: types.NamespacedName{Namespace: cluster.Namespace, Name: "storage-a-0"}, health: fullPeerHealth(3)},
		{pod: types.NamespacedName{Namespace: cluster.Namespace, Name: "storage-b-0"}, health: &garage.ClusterHealth{
			Status: "degraded", StorageNodes: 3, StorageNodesUp: 2,
			Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 0,
		}},
	}}
	reconciler := &GarageClusterReconciler{
		Client: fakeClient, LayoutMutations: NewLayoutMutationCoordinator(),
		nodeLocalPoolRolloutStateGetter: func(context.Context, *garagev1beta2.GarageCluster) (*nodeLocalPoolRolloutGarageState, error) {
			return state, nil
		},
	}
	complete, message, err := reconciler.reconcileNodeLocalPoolRollout(
		ctx, cluster, map[string]*nodeLocalPoolState{}, map[string]*garagev1beta1.GarageNode{},
	)
	if err != nil || complete {
		t.Fatalf("rollout = complete %v, err %v; want a wait", complete, err)
	}
	if !strings.Contains(message, "storage-b-0 does not yet see every storage node") {
		t.Fatalf("wait message does not name the lagging process: %q", message)
	}
	if err := fakeClient.Get(ctx, clientKey(pod), &corev1.Pod{}); err != nil {
		t.Fatalf("pod was stopped while another process could not reach every storage node: %v", err)
	}
	if cluster.Status.StorageRollout != nil {
		t.Fatalf("rollout actor persisted before the mesh gate passed: %#v", cluster.Status.StorageRollout)
	}

	// Once the lagging process has redialed, the same actor is replaced.
	state.peerMesh.views[1].health = fullPeerHealth(3)
	if _, _, err := reconciler.reconcileNodeLocalPoolRollout(
		ctx, cluster, map[string]*nodeLocalPoolState{}, map[string]*garagev1beta1.GarageNode{},
	); err != nil {
		t.Fatal(err)
	}
	if err := fakeClient.Get(ctx, clientKey(pod), &corev1.Pod{}); !apierrors.IsNotFound(err) {
		t.Fatalf("pod was not replaced after every process reconnected: %v", err)
	}
}
