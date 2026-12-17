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
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

func expectHostUsers(got, want *bool) {
	GinkgoHelper()
	if want == nil {
		Expect(got).To(BeNil())
		return
	}
	Expect(got).NotTo(BeNil())
	Expect(*got).To(Equal(*want))
}

func hostUsersCases() []struct {
	name  string
	value *bool
} {
	return []struct {
		name  string
		value *bool
	}{
		{name: "unset", value: nil},
		{name: "true", value: ptr.To(true)},
		{name: "false", value: ptr.To(false)},
	}
}

func TestBuildGaragePodSpecHostUsers(t *testing.T) {
	for _, tc := range hostUsersCases() {
		t.Run(tc.name, func(t *testing.T) {
			spec := buildGaragePodSpec(PodSpecConfig{Image: defaultGarageImage, HostUsers: tc.value}, nil, nil, nil)
			switch {
			case tc.value == nil && spec.HostUsers != nil:
				t.Fatalf("unset hostUsers rendered %v", *spec.HostUsers)
			case tc.value != nil && (spec.HostUsers == nil || *spec.HostUsers != *tc.value):
				t.Fatalf("hostUsers = %v, want %v", spec.HostUsers, *tc.value)
			}
			if tc.value != nil && spec.HostUsers == tc.value {
				t.Fatal("hostUsers pointer must be copied, not shared with the API object")
			}
		})
	}

	unset := buildGaragePodSpec(PodSpecConfig{Image: defaultGarageImage}, nil, nil, nil)
	withFalse := buildGaragePodSpec(PodSpecConfig{Image: defaultGarageImage, HostUsers: ptr.To(false)}, nil, nil, nil)
	withTrue := buildGaragePodSpec(PodSpecConfig{Image: defaultGarageImage, HostUsers: ptr.To(true)}, nil, nil, nil)
	h0 := computePodSpecHash(unset, nil, nil)
	hFalse := computePodSpecHash(withFalse, nil, nil)
	hTrue := computePodSpecHash(withTrue, nil, nil)
	if h0 == hFalse || h0 == hTrue || hFalse == hTrue {
		t.Fatalf("pod-spec hash must change with hostUsers: unset=%s false=%s true=%s", h0, hFalse, hTrue)
	}
}

func TestReplicationJobHostUsers(t *testing.T) {
	build := func(pt *garagev1beta1.ReplicationPodTemplate) corev1.PodSpec {
		repl := replicationFixture()
		repl.Spec.PodTemplate = pt
		return buildReplicationJob(replicationJobInput{
			Replication: repl, Bucket: repl.Spec.Buckets[0], RunID: replicationRunID(time.Unix(1762689600, 0)),
			Source:      resolvedReplicationEndpoint{URL: "https://s3.prod.example.com", Region: "garage", Credentials: repl.Spec.Source.CredentialsSecretRef},
			Destination: resolvedReplicationEndpoint{URL: replTestDstURL, Region: "dr", Credentials: repl.Spec.Destination.CredentialsSecretRef},
		}).Spec.Template.Spec
	}
	if got := build(nil).HostUsers; got != nil {
		t.Fatalf("no podTemplate: hostUsers = %v, want nil", *got)
	}
	for _, tc := range hostUsersCases() {
		got := build(&garagev1beta1.ReplicationPodTemplate{HostUsers: tc.value}).HostUsers
		switch {
		case tc.value == nil && got != nil:
			t.Fatalf("%s: hostUsers = %v, want nil", tc.name, *got)
		case tc.value != nil && (got == nil || *got != *tc.value):
			t.Fatalf("%s: hostUsers = %v, want %v", tc.name, got, *tc.value)
		}
	}
}

func TestNodeLocalPoolProbeHostUsers(t *testing.T) {
	pool := func(v *bool) garagev1beta2.NodeLocalPoolSpec {
		return garagev1beta2.NodeLocalPoolSpec{Name: "p", PodTemplate: &garagev1beta2.NodeLocalPoolPodTemplate{HostUsers: v}}
	}
	storage := func(v *bool, pools ...garagev1beta2.NodeLocalPoolSpec) *garagev1beta2.GarageCluster {
		return &garagev1beta2.GarageCluster{Spec: garagev1beta2.GarageClusterSpec{
			Storage: &garagev1beta2.StorageSpec{PodTemplate: garagev1beta2.PodTemplate{HostUsers: v}, NodeLocalPools: pools},
		}}
	}
	check := func(name string, got, want *bool) {
		t.Helper()
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Fatalf("%s: got %v want %v", name, got, want)
		}
	}
	check("nil cluster", nodeLocalPoolProbeHostUsers(nil), nil)
	check("unset", nodeLocalPoolProbeHostUsers(storage(nil, pool(nil))), nil)
	check("storage false", nodeLocalPoolProbeHostUsers(storage(ptr.To(false), pool(ptr.To(true)))), ptr.To(false))
	check("pool false", nodeLocalPoolProbeHostUsers(storage(nil, pool(nil), pool(ptr.To(false)))), ptr.To(false))

	cluster := storage(ptr.To(false))
	cluster.Namespace = testNamespace
	cluster.UID = "probe-uid"
	ds := nodeLocalPoolSchedulingGateDaemonSetProbe(cluster.Namespace, nodeLocalPoolProbeHostUsers(cluster))
	check("dry-run daemonset probe", ds.Spec.Template.Spec.HostUsers, ptr.To(false))
	pod := nodeLocalPoolSchedulingGatePodProbe(cluster)
	check("scheduler probe pod", pod.Spec.HostUsers, ptr.To(false))
	plain := nodeLocalPoolSchedulingGatePodProbe(storage(nil))
	check("scheduler probe pod unset", plain.Spec.HostUsers, nil)
}

var _ = Describe("hostUsers on operator-built pods (#755)", func() {
	clusterReconciler := func() *GarageClusterReconciler {
		return &GarageClusterReconciler{
			Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(),
			ClusterScoped: true, NodeLocalPoolPrerequisites: supportedNodeLocalPoolPrerequisites(),
		}
	}
	nodeReconciler := func() *GarageNodeReconciler {
		return &GarageNodeReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme()}
	}

	It("sets spec.gateway.hostUsers on the gateway StatefulSet and changes its pod-spec hash", func() {
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueClusterName("hostusers-gw"), Namespace: testNamespace},
			Spec: garagev1beta2.GarageClusterSpec{
				Gateway:     &garagev1beta2.GatewaySpec{Replicas: 1},
				Replication: &garagev1beta2.ReplicationConfig{Factor: 1},
				ConnectTo:   &garagev1beta2.ConnectToConfig{BootstrapPeers: []string{testBootstrapPeer}},
			},
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { extrasForceDeleteCluster(cluster.Name) })
		key := types.NamespacedName{Name: cluster.Name + "-gateway", Namespace: testNamespace}
		get := func() *appsv1.StatefulSet {
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
			return sts
		}

		Expect(clusterReconciler().reconcileGatewayStatefulSet(ctx, cluster, "cfg")).To(Succeed())
		Expect(get().Spec.Template.Spec.HostUsers).To(BeNil())
		unsetHash := get().Spec.Template.Annotations[annotationPodSpecHash]

		for _, v := range []bool{false, true} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
			cluster.Spec.Gateway.HostUsers = ptr.To(v)
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			Expect(clusterReconciler().reconcileGatewayStatefulSet(ctx, cluster, "cfg")).To(Succeed())
			expectHostUsers(get().Spec.Template.Spec.HostUsers, ptr.To(v))
			Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).NotTo(Equal(unsetHash))
		}
		trueHash := get().Spec.Template.Annotations[annotationPodSpecHash]

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		cluster.Spec.Gateway.HostUsers = ptr.To(false)
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(clusterReconciler().reconcileGatewayStatefulSet(ctx, cluster, "cfg")).To(Succeed())
		Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).NotTo(Equal(trueHash))

		By("clearing the field restores the default and the original hash")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		cluster.Spec.Gateway.HostUsers = nil
		Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		Expect(clusterReconciler().reconcileGatewayStatefulSet(ctx, cluster, "cfg")).To(Succeed())
		Expect(get().Spec.Template.Spec.HostUsers).To(BeNil())
		Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).To(Equal(unsetHash))
	})

	It("inherits spec.storage.hostUsers on GarageNode storage StatefulSets and changes the pod-spec hash", func() {
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueClusterName("hostusers-node"), Namespace: testNamespace},
			Spec: garagev1beta2.GarageClusterSpec{
				LayoutPolicy: LayoutPolicyManual,
				Replication:  &garagev1beta2.ReplicationConfig{Factor: 1},
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 1,
					Metadata: &garagev1beta2.VolumeConfig{Size: ptr.To(resource.MustParse("1Gi"))},
					Data:     &garagev1beta2.VolumeConfig{Size: ptr.To(resource.MustParse("10Gi"))},
				},
			},
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		Expect(publishTestClusterConfig(ctx, k8sClient, cluster)).To(Succeed())
		DeferCleanup(func() { extrasForceDeleteCluster(cluster.Name) })

		capacity := resource.MustParse("100Gi")
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{
				Name: cluster.Name + "-storage-0", Namespace: testNamespace,
				Labels: map[string]string{
					labelAppManagedBy: managedByOperatorValue, labelTier: tierStorage, labelCluster: cluster.Name,
				},
			},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
				Zone:       testNodeZone,
				Capacity:   &capacity,
				Storage: &garagev1beta1.NodeStorageConfig{
					Metadata: &garagev1beta1.NodeVolumeConfig{Size: ptr.To(resource.MustParse("1Gi"))},
					Data:     &garagev1beta1.NodeVolumeConfig{Size: ptr.To(resource.MustParse("10Gi"))},
				},
			},
		}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: testNamespace}})
		})
		get := func() *appsv1.StatefulSet {
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(node), sts)).To(Succeed())
			return sts
		}

		Expect(nodeReconciler().reconcileStatefulSet(ctx, node, cluster)).To(Succeed())
		Expect(get().Spec.Template.Spec.HostUsers).To(BeNil())
		unsetHash := get().Spec.Template.Annotations[annotationPodSpecHash]

		cluster.Spec.Storage.HostUsers = ptr.To(false)
		Expect(nodeReconciler().reconcileStatefulSet(ctx, node, cluster)).To(Succeed())
		expectHostUsers(get().Spec.Template.Spec.HostUsers, ptr.To(false))
		falseHash := get().Spec.Template.Annotations[annotationPodSpecHash]
		Expect(falseHash).NotTo(Equal(unsetHash))
		Expect(storageRolloutInputToken(cluster, node, falseHash, "cfg")).
			NotTo(Equal(storageRolloutInputToken(cluster, node, unsetHash, "cfg")))

		cluster.Spec.Storage.HostUsers = ptr.To(true)
		Expect(nodeReconciler().reconcileStatefulSet(ctx, node, cluster)).To(Succeed())
		expectHostUsers(get().Spec.Template.Spec.HostUsers, ptr.To(true))
		Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).NotTo(Equal(falseHash))

		cluster.Spec.Storage.HostUsers = nil
		Expect(nodeReconciler().reconcileStatefulSet(ctx, node, cluster)).To(Succeed())
		Expect(get().Spec.Template.Spec.HostUsers).To(BeNil())
		Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).To(Equal(unsetHash))
	})

	It("sets nodeLocalPools[].podTemplate.hostUsers on the pool DaemonSet and changes its pod-spec hash", func() {
		capacity := resource.MustParse("500Gi")
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueClusterName("hostusers-pool"), Namespace: testNamespace},
			Spec: garagev1beta2.GarageClusterSpec{
				LayoutPolicy: LayoutPolicyManual,
				Zone:         testZone,
				Replication:  &garagev1beta2.ReplicationConfig{Factor: 1},
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 0,
					NodeLocalPools: []garagev1beta2.NodeLocalPoolSpec{{
						Name:     daemonSetTestNodeLocalPoolName,
						Selector: metav1.LabelSelector{MatchLabels: map[string]string{daemonSetTestNodeLabel: daemonSetTestNodeLocalPoolName}},
						Capacity: &capacity,
						Metadata: &garagev1beta2.HostPathVolumeConfig{HostPath: "/var/lib/garage/meta"},
						Data:     &garagev1beta2.HostPathVolumeConfig{HostPath: daemonSetTestDataHostPath},
					}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
		DeferCleanup(func() { extrasForceDeleteCluster(cluster.Name) })
		pool := &cluster.Spec.Storage.NodeLocalPools[0]
		activationLabel := nodeLocalPoolActivationLabel(cluster, pool.Name)
		get := func() *appsv1.DaemonSet {
			ds := &appsv1.DaemonSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: storageDaemonSetName(cluster, pool.Name), Namespace: testNamespace,
			}, ds)).To(Succeed())
			return ds
		}

		Expect(clusterReconciler().reconcileNodeLocalPoolDaemonSet(ctx, cluster, pool, activationLabel, "hash")).To(Succeed())
		Expect(get().Spec.Template.Spec.HostUsers).To(BeNil())
		unsetHash := get().Spec.Template.Annotations[annotationPodSpecHash]

		pool.PodTemplate = &garagev1beta2.NodeLocalPoolPodTemplate{HostUsers: ptr.To(false)}
		Expect(clusterReconciler().reconcileNodeLocalPoolDaemonSet(ctx, cluster, pool, activationLabel, "hash")).To(Succeed())
		expectHostUsers(get().Spec.Template.Spec.HostUsers, ptr.To(false))
		falseHash := get().Spec.Template.Annotations[annotationPodSpecHash]
		Expect(falseHash).NotTo(Equal(unsetHash))

		pool.PodTemplate = &garagev1beta2.NodeLocalPoolPodTemplate{HostUsers: ptr.To(true)}
		Expect(clusterReconciler().reconcileNodeLocalPoolDaemonSet(ctx, cluster, pool, activationLabel, "hash")).To(Succeed())
		expectHostUsers(get().Spec.Template.Spec.HostUsers, ptr.To(true))
		Expect(get().Spec.Template.Annotations[annotationPodSpecHash]).NotTo(Equal(falseHash))
	})
})
