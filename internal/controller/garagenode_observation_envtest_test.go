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
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Every Reconcile pass keeps observed status truthful, not only the drain
// branch: a suspended node (no drain requested) whose role was removed and
// whose process went down while suspended must not keep reporting
// inLayout=true / connected=true, and the pass must not claim the spec edited
// during the suspension was applied.
var _ = Describe("GarageNode observed status on every pass", func() {
	var (
		namespace string
		server    *httptest.Server
	)

	BeforeEach(func() {
		namespace = fmt.Sprintf("observed-status-%d", time.Now().UnixNano())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case pathGetClusterLayout:
				_ = json.NewEncoder(w).Encode(garage.ClusterLayout{
					Version: 7, Roles: []garage.LayoutRole{{ID: issue696LostSourceID, Zone: testNodeZone}},
				})
			case pathGetClusterStatus:
				_ = json.NewEncoder(w).Encode(garage.ClusterStatus{LayoutVersion: 7, Nodes: []garage.NodeInfo{
					{ID: issue696RetiredID, IsUp: false}, {ID: issue696LostSourceID, IsUp: true},
				}})
			default:
				http.NotFound(w, r)
			}
		}))
		DeferCleanup(func() {
			server.Close()
			_ = k8sClient.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
		})
	})

	It("refreshes inLayout and connected for a suspended node without touching observedGeneration", func() {
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "observed", Namespace: namespace},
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

		capacity := resource.MustParse("100Gi")
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{Name: "observed-node", Namespace: namespace, Finalizers: []string{garageNodeFinalizer}},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
				Zone:       testNodeZone, Capacity: &capacity,
				Storage: &garagev1beta1.NodeStorageConfig{
					Metadata: &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
				Maintenance: &garagev1beta1.NodeMaintenanceSpec{Suspended: true},
			},
		}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		node.Status = garagev1beta1.GarageNodeStatus{
			NodeID: issue696RetiredID, InLayout: true, Connected: true, ObservedGeneration: node.Generation,
		}
		Expect(k8sClient.Status().Update(ctx, node)).To(Succeed())
		observedAt := node.Generation
		node.Spec.Tags = []string{"edited-while-suspended"}
		Expect(k8sClient.Update(ctx, node)).To(Succeed())

		reconciler := &GarageNodeReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(),
			lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
				return garage.NewClient(server.URL, "token"), nil
			},
		}
		key := types.NamespacedName{Namespace: namespace, Name: node.Name}
		_, _ = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		stored := &garagev1beta1.GarageNode{}
		Expect(k8sClient.Get(ctx, key, stored)).To(Succeed())
		suspended := meta.FindStatusCondition(stored.Status.Conditions, "Suspended")
		Expect(suspended).NotTo(BeNil())
		Expect(suspended.Status).To(Equal(metav1.ConditionTrue), "precondition: the pass took the suspension early return")
		Expect(stored.Status.InLayout).To(BeFalse(), "role left the committed layout while suspended")
		Expect(stored.Status.Connected).To(BeFalse(), "process is down")
		Expect(stored.Status.ObservedGeneration).To(Equal(observedAt),
			"a suspended pass does not apply the spec and must not claim the new generation")
	})
})
