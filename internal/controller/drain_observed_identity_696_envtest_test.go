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
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// #696 follow-up against a real API server, driving the real Reconcile through
// the reporter's exact sequence: storage-1 is suspended, its spec is edited
// (metadata.generation moves past status.observedGeneration), its Pod
// restarts (new UID), it is unsuspended and drained. With the default
// unverifiedPeersPolicy=Block the storage drain used to stop at "unverified
// Garage processes: c5a70d33… (foreign, orphaned, or unmapped process)" for
// the drain target itself.
var _ = Describe("drain target identity after suspension (#696 follow-up)", func() {
	const (
		targetID = issue696IdentityNodeID
		peerAID  = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
		peerBID  = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
		token    = "static-admin-token"
	)
	var (
		namespace    string
		server       *httptest.Server
		layoutWrites atomic.Int32
	)

	BeforeEach(func() {
		namespace = fmt.Sprintf("drain-identity-696-%d", time.Now().UnixNano())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		layoutWrites.Store(0)
		capacity := uint64(100 << 30)
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case testGetNodeInfoPath:
				// Only the drain target's Pod listens on the loopback Pod IP.
				_ = json.NewEncoder(w).Encode(map[string]any{
					testHTTPSuccessKey: map[string]any{targetID: map[string]any{testNodeIDJSONKey: targetID}},
					testHTTPErrorKey:   map[string]string{},
				})
			case pathGetClusterStatus:
				_ = json.NewEncoder(w).Encode(garage.ClusterStatus{LayoutVersion: 5, Nodes: []garage.NodeInfo{
					{ID: targetID, IsUp: true}, {ID: peerAID, IsUp: true}, {ID: peerBID, IsUp: true},
				}})
			case pathGetClusterLayout:
				// The target's role was already removed and applied.
				_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 5, Roles: []garage.LayoutNodeRole{
					{ID: peerAID, Zone: testNodeZone, Capacity: &capacity},
					{ID: peerBID, Zone: testNodeZone, Capacity: &capacity},
				}})
			case pathGetLayoutHistory:
				_ = json.NewEncoder(w).Encode(garage.LayoutHistoryResponse{
					CurrentVersion: 5, MinAck: 5,
					Versions: []garage.LayoutVersion{{Version: 5, Status: garage.LayoutVersionStatusCurrent}},
				})
			case pathUpdateLayout, pathApplyLayout, "/v2/RevertClusterLayout":
				layoutWrites.Add(1)
				http.Error(w, "unexpected layout write", http.StatusConflict)
			default:
				http.NotFound(w, r)
			}
		}))
		DeferCleanup(func() {
			server.Close()
			_ = k8sClient.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
		})
	})

	readyPod := func(name string, owner *appsv1.StatefulSet, ip string) *corev1.Pod {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{
				Name: defaultAppName, Image: "dxflrs/garage:v2.6.0",
				Env: []corev1.EnvVar{{
					Name: envGarageAdminToken,
					ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: DefaultAdminTokenKey},
						Key:                  DefaultAdminTokenKey,
					}},
				}},
			}}},
		}
		if owner != nil {
			pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(
				owner, appsv1.SchemeGroupVersion.WithKind(kindStatefulSet),
			)}
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		pod.Status = corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: ip, PodIPs: []corev1.PodIP{{IP: ip}},
			Conditions: []corev1.PodCondition{{
				Type: corev1.PodReady, Status: corev1.ConditionTrue, LastTransitionTime: metav1.Now(),
			}},
		}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		return pod
	}

	newNode := func(name string, annotations map[string]string) *garagev1beta1.GarageNode {
		capacity := resource.MustParse("100Gi")
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: annotations},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef: garagev1beta1.ClusterReference{Name: "garage"},
				Zone:       testNodeZone, Capacity: &capacity,
				Storage: &garagev1beta1.NodeStorageConfig{
					Metadata: &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta1.NodeVolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
			},
		}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		return node
	}

	It("re-proves the restarted drain target and records its live Pod in the drain proof", func() {
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: namespace},
			Spec: garagev1beta2.GarageClusterSpec{
				LayoutPolicy: LayoutPolicyManual,
				Replication:  &garagev1beta2.ReplicationConfig{Factor: 2, ConsistencyMode: consistencyModeConsistent},
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 3,
					Metadata: &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
				Admin: &garagev1beta2.AdminConfig{
					BindPort: int32(server.Listener.Addr().(*net.TCPAddr).Port),
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: DefaultAdminTokenKey},
						Key:                  DefaultAdminTokenKey,
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		markGarageClusterDrainReady(cluster)
		cluster.Status.Phase = PhaseRunning
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(publishTestClusterConfig(ctx, k8sClient, cluster)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: DefaultAdminTokenKey, Namespace: namespace},
			Data:       map[string][]byte{DefaultAdminTokenKey: []byte(token)},
		})).To(Succeed())

		// Two healthy in-layout peers with fresh observations.
		for name, id := range map[string]string{"garage-storage-0": peerAID, "garage-storage-2": peerBID} {
			peer := newNode(name, nil)
			pod := readyPod(name+"-0", nil, "10.0.0.10")
			peer.Status = garagev1beta1.GarageNodeStatus{
				NodeID: id, ObservedPodUID: string(pod.UID), ObservedGeneration: peer.Generation,
				Connected: true, InLayout: true,
			}
			Expect(k8sClient.Status().Update(ctx, peer)).To(Succeed())
		}

		// storage-1 as last observed by updateStatusFromGarage, before the
		// suspension: in layout, connected, observing its first Pod.
		target := newNode("garage-storage-1", nil)
		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Name: target.Name, Namespace: namespace,
				Labels: map[string]string{labelCluster: cluster.Name},
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
					target, garagev1beta1.GroupVersion.WithKind(kindGarageNode),
				)},
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas: ptrTo(int32(1)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"slot": target.Name}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"slot": target.Name}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: defaultAppName, Image: "dxflrs/garage:v2.6.0"}}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, sts)).To(Succeed())
		oldPod := readyPod(target.Name+"-0", sts, testLoopbackPodIP)
		target.Status = garagev1beta1.GarageNodeStatus{
			NodeID: targetID, ObservedPodUID: string(oldPod.UID), ObservedGeneration: target.Generation,
			Connected: true, InLayout: true,
		}
		Expect(k8sClient.Status().Update(ctx, target)).To(Succeed())
		suspendedAt := target.Generation

		// 1. Suspend. 2. Spec edits while suspended bump the generation.
		target.Spec.Maintenance = &garagev1beta1.NodeMaintenanceSpec{Suspended: true}
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		target.Spec.Tags = []string{"rack-b"}
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		// 3. The Pod restarts: same name, new UID.
		Expect(k8sClient.Delete(ctx, oldPod, client.GracePeriodSeconds(0))).To(Succeed())
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKeyFromObject(oldPod), &corev1.Pod{})
		}).ShouldNot(Succeed())
		newPod := readyPod(target.Name+"-0", sts, testLoopbackPodIP)
		Expect(newPod.UID).NotTo(Equal(oldPod.UID))
		// 4. Unsuspend and drain.
		target.Spec.Maintenance = nil
		target.Annotations = map[string]string{garagev1beta1.AnnotationDrain: annotationTrue}
		Expect(k8sClient.Update(ctx, target)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(target), target)).To(Succeed())
		Expect(target.Generation).To(BeNumerically(">", suspendedAt))
		Expect(target.Status.ObservedGeneration).To(Equal(suspendedAt))

		reconciler := &GarageNodeReconciler{
			Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(),
			LayoutMutations: NewLayoutMutationCoordinator(),
			lostSourceGarageClientGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error) {
				return garage.NewClient(server.URL, token), nil
			},
			clusterHealthGetter: func(context.Context, *garage.Client) (*garage.ClusterHealth, error) {
				return &garage.ClusterHealth{
					Status: healthStatusHealthy, StorageNodes: 3, StorageNodesUp: 3,
					Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 256,
				}, nil
			},
			blockResyncObservationGetter: func(context.Context, *garage.Client) (*blockResyncObservation, error) {
				return nil, fmt.Errorf("%w: block-resync proof intentionally pending", errLayoutMutationPending)
			},
		}
		key := types.NamespacedName{Namespace: namespace, Name: target.Name}
		var lastErr error
		for range 4 {
			_, lastErr = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		}

		stored := &garagev1beta1.GarageNode{}
		Expect(k8sClient.Get(ctx, key, stored)).To(Succeed())
		condition := meta.FindStatusCondition(stored.Status.Conditions, garagev1beta1.ConditionDrainPrepared)
		message := fmt.Sprintf("reconcile error: %v; DrainPrepared: %+v", lastErr, condition)
		Expect(stored.Status.ObservedPodUID).To(Equal(string(newPod.UID)), message)
		Expect(stored.Status.Connected).To(BeTrue(), message)
		Expect(stored.Status.InLayout).To(BeFalse(), message)
		Expect(stored.Status.ObservedGeneration).To(Equal(suspendedAt),
			"the drain path does not apply the spec and must not claim the new generation")
		if condition != nil {
			Expect(condition.Message).NotTo(ContainSubstring("unverified Garage processes"), message)
		}

		storedCluster := &garagev1beta2.GarageCluster{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), storedCluster)).To(Succeed())
		proof := clusterStorageDrainProof(storedCluster.Status.StorageDrain)
		Expect(proof).NotTo(BeNil(), message)
		Expect(proof.ManagedPodUIDs).To(HaveKeyWithValue(targetID, string(newPod.UID)), message)
		Expect(layoutWrites.Load()).To(BeZero())
	})
})
