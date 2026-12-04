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
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// #696 follow-up (issuecomment-7420631655): storage-1 was suspended, its spec
// was edited (generation 2 -> 6) and its Pod restarted, all while the drain
// branch of Reconcile (which never runs updateStatusFromGarage) owned it. The
// drain's peer assessment then reported the drain target itself as
// "foreign, orphaned, or unmapped" because status.observedPodUid named the
// old Pod and status.observedGeneration lagged metadata.generation.

const issue696IdentityNodeID = "c5a70d33a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c"

func issue696IdentityFixture(observedPodUID string, connected bool) (
	*garagev1beta2.GarageCluster, *garagev1beta1.GarageNode, *appsv1.StatefulSet, *corev1.Pod, *corev1.Secret,
) {
	const namespace = "drain-identity-696"
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: namespace, UID: testClusterUID},
		Spec:       garagev1beta2.GarageClusterSpec{Admin: &garagev1beta2.AdminConfig{}},
	}
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: "garage-storage-1", Namespace: namespace, UID: testGarageNodeUID,
			// Suspended at generation 2, then spec edits and the unsuspend.
			Generation:  6,
			Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
		},
		Spec: garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status: garagev1beta1.GarageNodeStatus{
			NodeID: issue696IdentityNodeID, ObservedPodUID: observedPodUID, ObservedGeneration: 2,
			Connected: connected, InLayout: false,
		},
	}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
		Name: node.Name, Namespace: namespace, UID: testStatefulSetUID,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
			node, garagev1beta1.GroupVersion.WithKind(kindGarageNode),
		)},
	}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: node.Name + "-0", Namespace: namespace, UID: testReplacementPodUID,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
				sts, appsv1.SchemeGroupVersion.WithKind(kindStatefulSet),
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
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: testLoopbackPodIP,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultAdminTokenKey, Namespace: namespace},
		Data:       map[string][]byte{DefaultAdminTokenKey: []byte("token")},
	}
	return cluster, node, sts, pod, secret
}

// The peer assessment must map a drain-requested node to its live Pod even
// though its spec generation moved on while it was suspended: the drain path
// never applies that spec, so observedGeneration can never catch up.
func TestStorageDrainPeerAssessmentVerifiesDrainTargetAcrossGenerationDrift(t *testing.T) {
	scheme := deletionTestScheme(t)
	cluster, node, _, pod, _ := issue696IdentityFixture(testReplacementPodUID, true)
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, node, pod).Build()

	assessment, err := assessStorageDrainPeers(
		context.Background(), reader, cluster, nil, []string{issue696IdentityNodeID},
	)
	if err != nil {
		t.Fatalf("drain target with a re-proved Pod UID was reported unverified: %v", err)
	}
	if got := assessment.ManagedPodUIDs[issue696IdentityNodeID]; got != testReplacementPodUID {
		t.Fatalf("drain target Pod UID = %q, want %q", got, testReplacementPodUID)
	}

	// The relaxation is scoped to the generation only. A stale Pod UID, a
	// disconnected process, or a node that is not drain-requested stays
	// unverified.
	for name, mutate := range map[string]func(*garagev1beta1.GarageNode){
		"stale pod uid": func(n *garagev1beta1.GarageNode) { n.Status.ObservedPodUID = testSourcePodUID },
		"disconnected":  func(n *garagev1beta1.GarageNode) { n.Status.Connected = false },
		"not draining":  func(n *garagev1beta1.GarageNode) { delete(n.Annotations, garagev1beta1.AnnotationDrain) },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := node.DeepCopy()
			mutate(mutated)
			reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster.DeepCopy(), mutated, pod.DeepCopy()).Build()
			if _, err := assessStorageDrainPeers(
				context.Background(), reader, cluster, nil, []string{issue696IdentityNodeID},
			); err == nil || !strings.Contains(err.Error(), "unverified Garage processes") {
				t.Fatalf("expected the drain target to stay unverified, got %v", err)
			}
		})
	}
}

// The drain path must re-prove the restarted Pod's identity and refresh
// connected/inLayout, without claiming the new generation was observed, so
// the assessment above can succeed on the next reconcile.
func TestRefreshDrainingGarageNodeObservationReprovesRestartedPod(t *testing.T) {
	selfID := issue696IdentityNodeID
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case testGetNodeInfoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				testHTTPSuccessKey: map[string]any{selfID: map[string]any{testNodeIDJSONKey: selfID}},
				testHTTPErrorKey:   map[string]string{},
			})
		case pathGetClusterStatus:
			_ = json.NewEncoder(w).Encode(garage.ClusterStatus{LayoutVersion: 9, Nodes: []garage.NodeInfo{
				{ID: selfID, IsUp: true}, // role-less but known and up
			}})
		case pathGetClusterLayout:
			_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 9})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scheme := deletionTestScheme(t)
	// Status frozen from before the suspension: old Pod, disconnected.
	cluster, node, sts, pod, secret := issue696IdentityFixture(testSourcePodUID, false)
	cluster.Spec.Admin.BindPort = int32(server.Listener.Addr().(*net.TCPAddr).Port)
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).
		WithObjects(cluster, node, sts, pod, secret).Build()
	reconciler := &GarageNodeReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
			return garage.NewClient(server.URL, "token"), nil
		},
	}
	ctx := context.Background()

	before := &garagev1beta1.GarageNode{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(node), before); err != nil {
		t.Fatal(err)
	}
	if _, err := assessStorageDrainPeers(ctx, kube, cluster, nil, []string{selfID}); err == nil {
		t.Fatal("precondition: the stale status must leave the drain target unverified")
	}

	if err := reconciler.refreshDrainingGarageNodeObservation(ctx, before, cluster); err != nil {
		t.Fatal(err)
	}
	stored := &garagev1beta1.GarageNode{}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name}, stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ObservedPodUID != testReplacementPodUID {
		t.Fatalf("observedPodUid = %q, want the re-proved restarted Pod %q", stored.Status.ObservedPodUID, testReplacementPodUID)
	}
	if !stored.Status.Connected || stored.Status.LastSeen == nil {
		t.Fatalf("connected/lastSeen not refreshed: %+v", stored.Status)
	}
	if stored.Status.InLayout {
		t.Fatal("a role-less drained node must read inLayout=false")
	}
	if stored.Status.ObservedGeneration != 2 {
		t.Fatalf("observedGeneration = %d; the drain path does not apply the spec and must not claim it", stored.Status.ObservedGeneration)
	}
	assessment, err := assessStorageDrainPeers(ctx, kube, cluster, nil, []string{selfID})
	if err != nil {
		t.Fatalf("drain target still unverified after the refresh: %v", err)
	}
	if assessment.ManagedPodUIDs[selfID] != testReplacementPodUID {
		t.Fatalf("drain target fingerprinted as %q", assessment.ManagedPodUIDs[selfID])
	}
}

// A Pod answering with a different Garage identity (for example a lost
// source's slot now running a replacement key) is never recorded.
func TestRefreshDrainingGarageNodeObservationRejectsForeignSelfIdentity(t *testing.T) {
	const otherID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != testGetNodeInfoPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			testHTTPSuccessKey: map[string]any{otherID: map[string]any{testNodeIDJSONKey: otherID}},
			testHTTPErrorKey:   map[string]string{},
		})
	}))
	defer server.Close()

	scheme := deletionTestScheme(t)
	cluster, node, sts, pod, secret := issue696IdentityFixture(testSourcePodUID, true)
	cluster.Spec.Admin.BindPort = int32(server.Listener.Addr().(*net.TCPAddr).Port)
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).
		WithObjects(cluster, node, sts, pod, secret).Build()
	reconciler := &GarageNodeReconciler{
		Client: kube, APIReader: kube, Scheme: scheme,
		lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
			return garage.NewClient(server.URL, "token"), nil
		},
	}
	ctx := context.Background()
	current := &garagev1beta1.GarageNode{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.refreshDrainingGarageNodeObservation(ctx, current, cluster); err != nil {
		t.Fatal(err)
	}
	stored := &garagev1beta1.GarageNode{}
	if err := kube.Get(ctx, client.ObjectKeyFromObject(node), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ObservedPodUID != testSourcePodUID {
		t.Fatalf("a foreign self identity re-bound observedPodUid to %q", stored.Status.ObservedPodUID)
	}
}
