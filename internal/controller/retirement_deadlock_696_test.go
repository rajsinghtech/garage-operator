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
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	issue696LostSourceID = "abababababababababababababababababababababababababababababababab"
	issue696RetiredID    = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
)

func issue696Scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		appsv1.AddToScheme, corev1.AddToScheme, garagev1beta1.AddToScheme, garagev1beta2.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// issue696ExemptRetiringNodes models the two retiring GarageNodes from #696:
// an acknowledged lost source (its StatefulSet fenced to zero, so it has no
// pod) and a drained node whose role is already gone from the layout.
func issue696ExemptRetiringNodes(namespace, clusterName string) []client.Object {
	lost := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: "garage-storage-0", Namespace: namespace, UID: "lost-node-uid", Generation: 6,
			Annotations: map[string]string{
				garagev1beta1.AnnotationDrain:                 annotationTrue,
				garagev1beta1.AnnotationAcknowledgeLostSource: issue696LostSourceID,
			},
		},
		Spec: garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: clusterName}},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: issue696LostSourceID, InLayout: true, ObservedGeneration: 2,
		},
	}
	retired := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: "garage-storage-1", Namespace: namespace, UID: "retired-node-uid", Generation: 6,
			Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
		},
		Spec: garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: clusterName}},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: issue696RetiredID, InLayout: false, ObservedGeneration: 6,
		},
	}
	return []client.Object{lost, retired}
}

// #696: the coordinator's fresh re-list under the layout lock treated exempt
// retiring GarageNodes as "newly observed" and never replaced an outdated pod.
// singleStatefulSetRolloutFixture is one Connected, InLayout GarageNode whose
// StatefulSet template moved to a new revision while its Ready Pod still runs
// the old one, i.e. the next actor of a parent-controlled OnDelete rollout.
func singleStatefulSetRolloutFixture(
	t *testing.T, ctx context.Context, extra ...client.Object,
) (*garagev1beta2.GarageCluster, *garagev1beta1.GarageNode, *corev1.Pod, client.Client) {
	t.Helper()
	scheme := issue696Scheme(t)

	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: testSiteA, Namespace: testGarageValue, UID: testClusterUID, Generation: 1}}
	configBody := "desired garage config"
	configRevision := garageConfigHash(configBody)
	desiredConfigHash := configRevision[:16]
	configName := garageConfigRevisionName(cluster.Name+"-config", configRevision)
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: testSMBNodeName, Namespace: cluster.Namespace, UID: testNodeUID, Generation: 1},
		Spec:       garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: testGarageNodeID, Connected: true, InLayout: true,
			ObservedGeneration: 1, ObservedPodUID: testOldPodUID,
		},
	}
	statefulSet := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: node.Name, Namespace: node.Namespace, UID: "sts-uid",
			Annotations: map[string]string{annotationStorageRolloutInput: storageRolloutInputToken(cluster, node, testNewSpecHash, desiredConfigHash)},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: garagev1beta1.GroupVersion.String(), Kind: kindGarageNode,
				Name: node.Name, UID: node.UID, Controller: ptrTo(true),
			}},
		},
		Spec: appsv1.StatefulSetSpec{
			UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
					annotationPodSpecHash: testNewSpecHash,
					annotationConfigHash:  desiredConfigHash,
				}},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name: configVolumeName, VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: configName}},
					},
				}}},
			},
		},
	}
	pod := readyNodeLocalPoolPod(cluster.Namespace, node.Name+"-0", testKubernetesWorkerA, "old-spec", "old-config", testOldPodUID)
	pod.Annotations[annotationConfigHash] = "old-config"
	pod.Spec.Volumes = []corev1.Volume{{
		Name: metadataVolName, VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: testSMBMetadataPVC},
		},
	}}
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: appsv1.SchemeGroupVersion.String(), Kind: kindStatefulSet,
		Name: statefulSet.Name, UID: statefulSet.UID, Controller: ptrTo(true),
	}}
	objects := make([]client.Object, 0, 8)
	objects = append(objects, cluster, node, statefulSet, pod, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: testSMBMetadataPVC, Namespace: cluster.Namespace, UID: testPVCUID},
	}, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: configName, Namespace: cluster.Namespace,
			Annotations: garageConfigRevisionAnnotations(cluster.Name+"-config", nil),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: garagev1beta2.GroupVersion.String(), Kind: kindGarageCluster,
				Name: cluster.Name, UID: cluster.UID, Controller: ptrTo(true),
			}},
		},
		Immutable: ptrTo(true),
		Data:      map[string]string{configFileName: configBody},
	})
	objects = append(objects, extra...)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta2.GarageCluster{}).
		WithObjects(objects...).Build()
	if err := fakeClient.Get(ctx, clientKey(cluster), cluster); err != nil {
		t.Fatal(err)
	}
	return cluster, node, pod, fakeClient
}

func TestStorageRolloutReplacesPodWhileExemptRetiringNodesExist(t *testing.T) {
	ctx := context.Background()
	cluster, node, pod, fakeClient := singleStatefulSetRolloutFixture(
		t, ctx, issue696ExemptRetiringNodes(testGarageValue, testSiteA)...,
	)
	reconciler := &GarageClusterReconciler{
		Client: fakeClient, LayoutMutations: NewLayoutMutationCoordinator(),
		nodeLocalPoolRolloutStateGetter: func(context.Context, *garagev1beta2.GarageCluster) (*nodeLocalPoolRolloutGarageState, error) {
			return healthyNodeLocalPoolRolloutState(testGarageNodeID), nil
		},
	}
	complete, message, err := reconciler.reconcileNodeLocalPoolRollout(
		ctx, cluster, map[string]*nodeLocalPoolState{}, map[string]*garagev1beta1.GarageNode{},
	)
	if err != nil {
		t.Fatalf("storage rollout failed: %v", err)
	}
	if complete {
		t.Fatal("outdated StatefulSet actor was reported converged")
	}
	if strings.Contains(message, "newly observed") {
		t.Fatalf("exempt retiring GarageNode blocked the rollout as newly observed: %s", message)
	}
	if err := fakeClient.Get(ctx, clientKey(pod), &corev1.Pod{}); !apierrors.IsNotFound(err) {
		t.Fatalf("outdated pod was not replaced while exempt retiring nodes exist (message %q): %v", message, err)
	}
	if cluster.Status.StorageRollout == nil || cluster.Status.StorageRollout.GarageNodeName != node.Name {
		t.Fatalf("wrong rollout actor persisted: %#v", cluster.Status.StorageRollout)
	}
}

// #696: the handoff-release path rebuilt its member set from every
// StatefulSet-backed GarageNode, so a fenced lost source or a role-less drained
// node held the exclusion forever waiting for a Connected+InLayout identity.
func TestStorageRolloutRecoveryIgnoresExemptRetiringNodes(t *testing.T) {
	ctx := context.Background()
	scheme := issue696Scheme(t)

	const namespace = testGarageValue
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: testSiteA, Namespace: namespace, UID: testClusterUID},
		Status: garagev1beta2.GarageClusterStatus{
			StorageRollout: &garagev1beta2.StorageRolloutStatus{
				GarageNodeName: testSMBNodeName, PreviousPodUID: testOldPodUID,
				GarageNodeUID: testGarageNodeUID, GarageNodeID: testGarageNodeID, WorkloadUID: testStatefulSetUID,
				DesiredPodSpecHash: testNewSpecHash, DesiredConfigHash: testNewConfigHash,
				StatefulSetWorkloadRecreationSafe: true,
				PersistentVolumeClaims: []garagev1beta2.StorageRolloutPersistentVolumeClaimStatus{{
					Name: testSMBMetadataPVC, UID: testPVCUID,
				}},
			},
			Conditions: []metav1.Condition{{
				Type: garagev1beta1.ConditionStorageRolloutReady, Status: metav1.ConditionFalse,
				Reason: garagev1beta1.ReasonStorageRollingOut,
			}},
		},
	}
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: testSMBNodeName, Namespace: namespace, UID: testGarageNodeUID, Generation: 1},
		Spec:       garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: testGarageNodeID, Connected: true, InLayout: true,
			ObservedGeneration: 1, ObservedPodUID: "new-pod",
		},
	}
	statefulSet := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
		Name: testSMBNodeName, Namespace: namespace, UID: testStatefulSetUID,
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: garagev1beta1.GroupVersion.String(), Kind: kindGarageNode,
			Name: node.Name, UID: node.UID, Controller: ptrTo(true),
		}},
	}}
	pod := readyNodeLocalPoolPod(namespace, "smb-a-0", testKubernetesWorkerA, testNewSpecHash, testNewConfigHash, "new-pod")
	pod.Annotations[annotationConfigHash] = testNewConfigHash
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: appsv1.SchemeGroupVersion.String(), Kind: kindStatefulSet,
		Name: statefulSet.Name, UID: statefulSet.UID, Controller: ptrTo(true),
	}}
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Name: testSMBMetadataPVC, Namespace: namespace, UID: testPVCUID,
		Finalizers: []string{storageRolloutPVCFinalizer(cluster)},
	}}
	objects := make([]client.Object, 0, 9)
	objects = append(objects, cluster, node, statefulSet, pod, claim)
	// Each retiring node keeps its StatefulSet: the lost source is fenced to
	// zero replicas (no pod) and the drained node still runs a role-less pod.
	for _, retiring := range issue696ExemptRetiringNodes(namespace, cluster.Name) {
		retiringNode := retiring.(*garagev1beta1.GarageNode)
		retiringSet := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
			Name: retiringNode.Name, Namespace: namespace, UID: "sts-" + retiringNode.UID,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: garagev1beta1.GroupVersion.String(), Kind: kindGarageNode,
				Name: retiringNode.Name, UID: retiringNode.UID, Controller: ptrTo(true),
			}},
		}}
		objects = append(objects, retiringNode, retiringSet)
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta2.GarageCluster{}).
		WithObjects(objects...).Build()
	if err := fakeClient.Get(ctx, clientKey(cluster), cluster); err != nil {
		t.Fatal(err)
	}
	reconciler := &GarageClusterReconciler{
		Client:          fakeClient,
		LayoutMutations: NewLayoutMutationCoordinator(),
		nodeLocalPoolRolloutStateGetter: func(context.Context, *garagev1beta2.GarageCluster) (*nodeLocalPoolRolloutGarageState, error) {
			return healthyNodeLocalPoolRolloutState(testGarageNodeID), nil
		},
	}
	if err := rehydrateNodeLocalPoolRolloutsForOwner(
		ctx, fakeClient, reconciler.LayoutMutations, cluster, true,
	); err != nil {
		t.Fatalf("rehydrating StatefulSet rollout: %v", err)
	}
	blocked, err := reconciler.recoverNodeLocalPoolRolloutExclusion(ctx, cluster, map[string]*garagev1beta1.GarageNode{})
	if err != nil || blocked {
		t.Fatalf("exempt retiring nodes held the rollout handoff: blocked=%v err=%v status=%+v", blocked, err, cluster.Status.Conditions)
	}
	stored := &garagev1beta2.GarageCluster{}
	if err := fakeClient.Get(ctx, clientKey(cluster), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.StorageRollout != nil {
		t.Fatalf("completed handoff retained transaction state: %+v", stored.Status.StorageRollout)
	}
}

// #696: during a storage-rollout prepare boundary the drain branch falls
// through to reconcileNode. That path must never re-add a role for a
// drain-requested node whose role is already gone.
func TestReconcileNodeNeverAddsRoleForDrainingNode(t *testing.T) {
	const (
		namespace   = "drain-no-readd"
		clusterName = "drain-no-readd-cluster"
		nodeName    = "drain-no-readd-node"
		selfID      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	ctx := context.Background()
	var layoutWrites atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case testGetNodeInfoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				testHTTPSuccessKey: map[string]any{selfID: map[string]any{testNodeIDJSONKey: selfID}},
				testHTTPErrorKey:   map[string]string{},
			})
		case pathGetClusterStatus:
			_ = json.NewEncoder(w).Encode(garage.ClusterStatus{Nodes: []garage.NodeInfo{{
				ID: selfID, Address: ptrTo(testLoopbackPodIP + ":3901"), IsUp: true,
			}}})
		case pathGetClusterLayout:
			// The role was removed (by drain preparation or by hand): the
			// committed layout has no role for selfID.
			_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 7})
		case "/v2/GetClusterLayoutHistory":
			_ = json.NewEncoder(w).Encode(map[string]any{"currentVersion": 7, "minAck": 7, "versions": []any{}})
		case "/v2/UpdateClusterLayout", "/v2/ApplyClusterLayout":
			layoutWrites.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer func() {
		server.CloseClientConnections()
		server.Close()
	}()

	scheme := issue696Scheme(t)
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: namespace, UID: testClusterUID},
		Spec: garagev1beta2.GarageClusterSpec{Admin: &garagev1beta2.AdminConfig{
			BindPort: int32(server.Listener.Addr().(*net.TCPAddr).Port),
		}},
	}
	capacity := resource.MustParse("500Gi")
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: nodeName, Namespace: namespace, UID: testGarageNodeUID, Generation: 6,
			Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
		},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
			Zone:       testNodeZone,
			Capacity:   &capacity,
		},
		Status: garagev1beta1.GarageNodeStatus{NodeID: selfID, InLayout: true, ObservedGeneration: 2},
	}
	statefulSet := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
		Name: node.Name, Namespace: namespace, UID: testStatefulSetUID,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
			node, garagev1beta1.GroupVersion.WithKind(kindGarageNode),
		)},
	}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: node.Name + "-0", Namespace: namespace, UID: testSourcePodUID,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
				statefulSet, appsv1.SchemeGroupVersion.WithKind(kindStatefulSet),
			)},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name: defaultAppName,
			Env: []corev1.EnvVar{{
				Name: envGarageAdminToken,
				ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: DefaultAdminTokenKey},
					Key:                  DefaultAdminTokenKey,
				}},
			}},
		}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: testLoopbackPodIP},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultAdminTokenKey, Namespace: namespace},
		Data:       map[string][]byte{DefaultAdminTokenKey: []byte("token")},
	}
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).
		WithObjects(node, statefulSet, pod, secret).Build()
	reconciler := &GarageNodeReconciler{Client: kubeClient, Scheme: scheme}
	err := reconciler.reconcileNode(ctx, node, cluster, garage.NewClient(server.URL, "token"), cluster)
	if !errors.Is(err, errLayoutMutationPending) || !strings.Contains(err.Error(), "draining") {
		t.Fatalf("expected a pending refusal to assign a role to a draining node, got %v", err)
	}
	if writes := layoutWrites.Load(); writes != 0 {
		t.Fatalf("reconcileNode staged/applied %d layout writes for a draining node with no role", writes)
	}
}

// #696: the drain branch returned before updateStatusFromGarage, so a node
// whose role was removed kept status.inLayout=true and never became exempt.
func TestRefreshGarageNodeObservationLayoutMembership(t *testing.T) {
	ctx := context.Background()
	var roles atomic.Value
	roles.Store([]garage.LayoutRole{{ID: testGarageNodeID + "-peer", Zone: testNodeZone}})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != pathGetClusterLayout {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(garage.ClusterLayout{
			Version: 9, Roles: roles.Load().([]garage.LayoutRole),
			// A staged removal is not a committed removal.
			StagedRoleChanges: nil,
		})
	}))
	defer server.Close()

	scheme := issue696Scheme(t)
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: testSiteA, Namespace: testGarageValue, UID: testClusterUID}}
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: "garage-storage-1", Namespace: testGarageValue, Generation: 6,
			Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
		},
		Spec:   garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status: garagev1beta1.GarageNodeStatus{NodeID: issue696RetiredID, InLayout: true, ObservedGeneration: 2},
	}
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).
		WithObjects(node).Build()
	reconciler := &GarageNodeReconciler{
		Client: kubeClient, Scheme: scheme,
		lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
			return garage.NewClient(server.URL, "token"), nil
		},
	}
	if garageNodeExemptFromAdminAndRolloutProof(node) {
		t.Fatal("precondition: stale InLayout=true must not be exempt")
	}
	if err := reconciler.refreshGarageNodeObservation(ctx, node, cluster); err != nil {
		t.Fatal(err)
	}
	stored := &garagev1beta1.GarageNode{}
	if err := kubeClient.Get(ctx, clientKey(node), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.InLayout {
		t.Fatal("status.inLayout stayed true after the role left the committed layout")
	}
	if stored.Status.ObservedGeneration != 2 {
		t.Fatalf("refresh must not claim a full reconcile; observedGeneration=%d", stored.Status.ObservedGeneration)
	}
	if !garageNodeExemptFromAdminAndRolloutProof(stored) {
		t.Fatal("drained node with no committed role must become exempt (#544/#696)")
	}

	// A committed role (for example a staged removal not yet applied) reads as
	// in-layout again, so the exemption is never granted on stale evidence.
	roles.Store([]garage.LayoutRole{{ID: issue696RetiredID, Zone: testNodeZone}})
	if err := reconciler.refreshGarageNodeObservation(ctx, stored, cluster); err != nil {
		t.Fatal(err)
	}
	if err := kubeClient.Get(ctx, clientKey(node), stored); err != nil {
		t.Fatal(err)
	}
	if !stored.Status.InLayout || stored.Status.LayoutVersion != 9 {
		t.Fatalf("committed role not reflected: inLayout=%v layoutVersion=%d", stored.Status.InLayout, stored.Status.LayoutVersion)
	}
}

func TestGarageNodeDrainSuspendedBy(t *testing.T) {
	node := &garagev1beta1.GarageNode{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}
	cluster := &garagev1beta2.GarageCluster{}
	if got := garageNodeDrainSuspendedBy(node, cluster); got != "" {
		t.Fatalf("unsuspended node reported %q", got)
	}
	node.Spec.Maintenance = &garagev1beta1.NodeMaintenanceSpec{Suspended: true}
	if got := garageNodeDrainSuspendedBy(node, cluster); !strings.Contains(got, "spec.maintenance.suspended") {
		t.Fatalf("user suspension not reported: %q", got)
	}
	node.Spec.Maintenance = nil
	cluster.Spec.Maintenance = &garagev1beta2.MaintenanceSpec{Suspended: true}
	if got := garageNodeDrainSuspendedBy(node, cluster); !strings.Contains(got, "parent") {
		t.Fatalf("parent suspension not reported: %q", got)
	}
	cluster.Spec.Maintenance = nil
	node.Annotations[garagev1beta1.AnnotationOperatorSuspended] = "purge-1"
	if got := garageNodeDrainSuspendedBy(node, cluster); !strings.Contains(got, "purge-1") {
		t.Fatalf("operator suspension not reported: %q", got)
	}
}
