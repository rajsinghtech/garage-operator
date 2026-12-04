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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// A retiring (drain-requested) node that already left the committed layout,
// and whose spec was edited after the drain began, is not "joining": it used
// to block every Auto layout change until a user deleted it.
func TestLayoutBarrierIgnoresRetiringNodeOutOfLayout(t *testing.T) {
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{
		Name: testGarageValue, Namespace: testGarageValue, UID: testClusterUID,
	}}
	retiring := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{
			Name: "manual-retiring", Namespace: testGarageValue, Generation: 5,
			Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
		},
		Spec:   garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status: garagev1beta1.GarageNodeStatus{NodeID: issue696IdentityNodeID, InLayout: false, ObservedGeneration: 3},
	}
	history := func(context.Context, *garagev1beta2.GarageCluster) (*garage.LayoutHistoryResponse, error) {
		return &garage.LayoutHistoryResponse{
			CurrentVersion: 4,
			Versions:       []garage.LayoutVersion{{Version: 4, Status: garage.LayoutVersionStatusCurrent}},
		}, nil
	}
	scheme := deletionTestScheme(t)
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(retiring).Build()
	reconciler := &GarageClusterReconciler{Client: kubeClient, APIReader: kubeClient, layoutHistoryGetter: history}
	ready, _, message, err := reconciler.clusterLayoutReadyForMutation(context.Background(), cluster, false)
	if err != nil || !ready {
		t.Fatalf("retiring node out of the layout blocked Auto layout changes: ready=%v message=%q err=%v", ready, message, err)
	}

	// Without the drain request the same status is a genuine join and blocks.
	joining := retiring.DeepCopy()
	joining.Annotations = nil
	kubeClient = fake.NewClientBuilder().WithScheme(scheme).WithObjects(joining).Build()
	reconciler = &GarageClusterReconciler{Client: kubeClient, APIReader: kubeClient, layoutHistoryGetter: history}
	ready, _, message, err = reconciler.clusterLayoutReadyForMutation(context.Background(), cluster, false)
	if err != nil || ready || !strings.Contains(message, "to discover its identity and enter the committed Garage layout") {
		t.Fatalf("a joining node must still block: ready=%v message=%q err=%v", ready, message, err)
	}
}

// The end-of-pass refresh reuses the layout and cluster status the pass
// already fetched instead of issuing its own Admin calls, and re-reads the
// layout only after an apply invalidated the earlier read.
func TestGarageNodeObservationReusesResponsesFetchedThisPass(t *testing.T) {
	var layoutReads, statusReads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case pathGetClusterLayout:
			layoutReads.Add(1)
			_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 3})
		case pathGetClusterStatus:
			statusReads.Add(1)
			_ = json.NewEncoder(w).Encode(garage.ClusterStatus{Nodes: []garage.NodeInfo{{ID: issue696IdentityNodeID, IsUp: false}}})
		case pathApplyLayout:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scheme := deletionTestScheme(t)
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: testGarageValue, Namespace: testGarageValue, UID: testClusterUID}}
	node := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "external-node", Namespace: testGarageValue, Generation: 4},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
			External:   &garagev1beta1.ExternalNodeConfig{Address: "10.0.0.9", Port: 3901},
		},
		Status: garagev1beta1.GarageNodeStatus{NodeID: issue696IdentityNodeID, InLayout: true, Connected: true, ObservedGeneration: 2},
	}
	kubeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageNode{}).WithObjects(node).Build()
	reconciler := &GarageNodeReconciler{
		Client: kubeClient, Scheme: scheme,
		lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
			return garage.NewClient(server.URL, "token"), nil
		},
	}
	ctx := garage.WithObservationRecorder(context.Background(), &garage.ObservationRecorder{})
	passClient := garage.NewClient(server.URL, "token")
	if _, err := passClient.GetClusterLayout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := passClient.GetClusterStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.refreshGarageNodeObservation(ctx, node, cluster); err != nil {
		t.Fatal(err)
	}
	if layoutReads.Load() != 1 || statusReads.Load() != 1 {
		t.Fatalf("refresh issued its own reads: layout=%d status=%d", layoutReads.Load(), statusReads.Load())
	}
	stored := &garagev1beta1.GarageNode{}
	if err := kubeClient.Get(ctx, clientKey(node), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.InLayout || stored.Status.Connected || stored.Status.ObservedGeneration != 2 {
		t.Fatalf("observation not refreshed from the pass's responses: %+v", stored.Status)
	}

	// An apply in the same pass makes the earlier layout read stale.
	if err := passClient.ApplyClusterLayout(ctx, 4); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.refreshGarageNodeObservation(ctx, stored, cluster); err != nil {
		t.Fatal(err)
	}
	if layoutReads.Load() != 2 || statusReads.Load() != 1 {
		t.Fatalf("after apply: layout=%d status=%d, want a single fresh layout read", layoutReads.Load(), statusReads.Load())
	}
}
