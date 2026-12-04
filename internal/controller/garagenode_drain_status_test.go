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
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// #696: drive the real GarageNode Reconcile for a drain-requested node whose
// Garage role is already gone while status.inLayout is still true.
var _ = Describe("GarageNode drain status refresh (#696)", func() {
	const (
		clusterName = "drain-refresh-cluster"
		nodeName    = "drain-refresh-node"
	)
	key := types.NamespacedName{Name: nodeName, Namespace: testNamespace}
	clusterKey := types.NamespacedName{Name: clusterName, Namespace: testNamespace}

	var (
		server       *httptest.Server
		layoutWrites atomic.Int32
	)

	BeforeEach(func() {
		layoutWrites.Store(0)
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case pathGetClusterLayout:
				// The drained identity has no committed role (removed by hand or
				// by an earlier drain while the node was suspended).
				_ = json.NewEncoder(w).Encode(garage.ClusterLayout{
					Version: 12,
					Roles:   []garage.LayoutRole{{ID: issue696LostSourceID, Zone: testNodeZone}},
				})
			case "/v2/UpdateClusterLayout", "/v2/ApplyClusterLayout", "/v2/RevertClusterLayout":
				layoutWrites.Add(1)
				http.Error(w, "unexpected layout write", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
	})

	AfterEach(func() {
		server.Close()
		_ = deleteTestGarageConfigResourcesForCluster(ctx, k8sClient, clusterName)
		node := &garagev1beta1.GarageNode{}
		if err := k8sClient.Get(ctx, key, node); err == nil {
			node.Finalizers = nil
			_ = k8sClient.Update(ctx, node)
			_ = k8sClient.Delete(ctx, node)
		}
		cluster := &garagev1beta2.GarageCluster{}
		if err := k8sClient.Get(ctx, clusterKey, cluster); err == nil {
			cluster.Finalizers = nil
			_ = k8sClient.Update(ctx, cluster)
			_ = k8sClient.Delete(ctx, cluster)
		}
	})

	createDrainingNode := func(suspended bool) *GarageNodeReconciler {
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: testNamespace},
			Spec: garagev1beta2.GarageClusterSpec{
				LayoutPolicy: LayoutPolicyManual,
				Replication:  &garagev1beta2.ReplicationConfig{Factor: 1},
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 1,
					Metadata: &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
			},
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		Expect(publishTestClusterConfig(ctx, k8sClient, cluster)).To(Succeed())

		capacity := resource.MustParse("500Gi")
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{
				Name: nodeName, Namespace: testNamespace,
				Finalizers:  []string{garageNodeFinalizer},
				Annotations: map[string]string{garagev1beta1.AnnotationDrain: annotationTrue},
			},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef: garagev1beta1.ClusterReference{Name: clusterName},
				Zone:       testNodeZone,
				Capacity:   &capacity,
				Storage: &garagev1beta1.NodeStorageConfig{
					Metadata: &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
			},
		}
		if suspended {
			node.Spec.Maintenance = &garagev1beta1.NodeMaintenanceSpec{Suspended: true}
		}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, node)).To(Succeed())
		// Status frozen from before the role was removed.
		node.Status.NodeID = issue696RetiredID
		node.Status.InLayout = true
		node.Status.Connected = true
		node.Status.ObservedGeneration = node.Generation
		Expect(k8sClient.Status().Update(ctx, node)).To(Succeed())

		return &GarageNodeReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(),
			lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
				return garage.NewClient(server.URL, "token"), nil
			},
		}
	}

	It("clears a stale status.inLayout so the #544 exemption applies", func() {
		reconciler := createDrainingNode(false)
		stale := &garagev1beta1.GarageNode{}
		Expect(k8sClient.Get(ctx, key, stale)).To(Succeed())
		Expect(garageNodeExemptFromAdminAndRolloutProof(stale)).To(BeFalse(), "precondition")

		_, _ = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		node := &garagev1beta1.GarageNode{}
		Expect(k8sClient.Get(ctx, key, node)).To(Succeed())
		Expect(node.Status.InLayout).To(BeFalse(),
			"the drain path must refresh status.inLayout from the committed layout")
		Expect(garageNodeExemptFromAdminAndRolloutProof(node)).To(BeTrue())
		Expect(layoutWrites.Load()).To(BeZero())
	})

	It("does not prepare a drain while the node is suspended, but still refreshes status", func() {
		reconciler := createDrainingNode(true)

		_, _ = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		node := &garagev1beta1.GarageNode{}
		Expect(k8sClient.Get(ctx, key, node)).To(Succeed())
		condition := meta.FindStatusCondition(node.Status.Conditions, garagev1beta1.ConditionDrainPrepared)
		Expect(condition).NotTo(BeNil())
		Expect(condition.Status).To(Equal(metav1.ConditionFalse))
		Expect(condition.Message).To(ContainSubstring("paused while spec.maintenance.suspended"))
		suspended := meta.FindStatusCondition(node.Status.Conditions, "Suspended")
		Expect(suspended).NotTo(BeNil())
		Expect(suspended.Status).To(Equal(metav1.ConditionTrue))
		Expect(node.Status.InLayout).To(BeFalse())
		Expect(layoutWrites.Load()).To(BeZero(), "a suspended node's layout must stay frozen")
	})
})
