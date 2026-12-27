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

package cosi

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cosiv1alpha2 "sigs.k8s.io/container-object-storage-interface/client/apis/objectstorage/v1alpha2"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func readCOSIStatus(kind string, key types.NamespacedName) map[string]any {
	u := unstructuredCOSIObject(kind)
	Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
	status, _, err := unstructured.NestedMap(u.Object, "status")
	Expect(err).NotTo(HaveOccurred())
	if status == nil {
		status = map[string]any{}
	}
	return status
}

func writeCOSIStatus(kind string, key types.NamespacedName, mutate func(map[string]any)) {
	u := unstructuredCOSIObject(kind)
	Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
	status, _, err := unstructured.NestedMap(u.Object, "status")
	Expect(err).NotTo(HaveOccurred())
	if status == nil {
		status = map[string]any{}
	}
	mutate(status)
	Expect(unstructured.SetNestedMap(u.Object, status, "status")).To(Succeed())
	Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())
}

func findProvisioned(status map[string]any) map[string]any {
	for _, cond := range cosiStatusConditions(status) {
		if cond["type"] == cosiProvisionedCondition {
			return cond
		}
	}
	return nil
}

func ensureRunningCluster() {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: cosiGarageNS}}
	if err := k8sClient.Create(ctx, ns); err != nil && !isAlreadyExists(err) {
		Expect(err).NotTo(HaveOccurred())
	}
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: cosiClusterName, Namespace: cosiGarageNS},
		Spec: garagev1beta2.GarageClusterSpec{
			Storage: &garagev1beta2.StorageSpec{
				Replicas: 1,
				Metadata: &garagev1beta2.VolumeConfig{},
				Data:     &garagev1beta2.VolumeConfig{},
			},
			Replication: &garagev1beta2.ReplicationConfig{Factor: 1},
		},
	}
	if err := k8sClient.Create(ctx, cluster); err != nil && !isAlreadyExists(err) {
		Expect(err).NotTo(HaveOccurred())
	}
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster)).To(Succeed())
	cluster.Status = garagev1beta2.GarageClusterStatus{
		Phase:     garagev1beta1.PhaseRunning,
		Endpoints: &garagev1beta2.ClusterEndpoints{S3: cosiS3Endpoint},
	}
	Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
}

var _ = Describe("COSI Provisioned condition", func() {
	It("sets Bucket and BucketClaim readiness for both COSI status schemas", func() {
		ensureRunningCluster()
		const bucketName = "provisioned-bucket"
		claim := &cosiv1alpha2.BucketClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "provisioned-claim", Namespace: cosiTestNamespace},
			Spec:       cosiv1alpha2.BucketClaimSpec{BucketClassName: "test-class"},
		}
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		claim.Status.BoundBucketName = bucketName
		claim.Status.ReadyToUse = ptr.To(false)
		Expect(k8sClient.Status().Update(ctx, claim)).To(Succeed())
		claimKey := types.NamespacedName{Name: claim.Name, Namespace: claim.Namespace}
		writeCOSIStatus("BucketClaim", claimKey, func(status map[string]any) {
			status["conditions"] = []any{map[string]any{
				"type": "ResourcesValidated", "status": "True", "reason": "ResourcesValid",
				"message": "ok", "lastTransitionTime": "2026-12-01T00:00:00Z",
			}}
		})

		bucket := &cosiv1alpha2.Bucket{
			ObjectMeta: metav1.ObjectMeta{Name: bucketName},
			Spec: cosiv1alpha2.BucketSpec{
				DriverName:     cosiTestDriver,
				DeletionPolicy: cosiv1alpha2.BucketDeletionPolicyDelete,
				Protocols:      []cosiv1alpha2.ObjectProtocol{cosiv1alpha2.ObjectProtocolS3},
				Parameters: map[string]string{
					paramClusterRef:       cosiClusterName,
					paramClusterNamespace: cosiGarageNS,
				},
				BucketClaimRef: cosiv1alpha2.BucketClaimReference{
					Name: claim.Name, Namespace: claim.Namespace, UID: claim.UID,
				},
			},
		}
		Expect(k8sClient.Create(ctx, bucket)).To(Succeed())
		bucketKey := types.NamespacedName{Name: bucketName}
		writeCOSIStatus("Bucket", bucketKey, func(status map[string]any) {
			status["readyToUse"] = false
			status["conditions"] = []any{map[string]any{
				"type": "ResourcesValidated", "status": "True", "reason": "ResourcesValid",
				"message": "ok", "lastTransitionTime": "2026-12-01T00:00:00Z",
			}}
		})
		DeferCleanup(func() {
			b := &cosiv1alpha2.Bucket{}
			if err := k8sClient.Get(ctx, bucketKey, b); err == nil {
				b.Finalizers = nil
				_ = k8sClient.Update(ctx, b)
				_ = k8sClient.Delete(ctx, b)
			}
			_ = k8sClient.Delete(ctx, claim)
			gc := &garagev1beta2.GarageCluster{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: cosiClusterName, Namespace: cosiGarageNS}, gc); err == nil {
				_ = k8sClient.Delete(ctx, gc)
			}
			deleteCOSIShadows()
		})

		mockClient := newMockGarageClient()
		provisioner := NewProvisionerWithFactory(k8sClient, cosiGarageNS, func(_ context.Context, _ client.Client, _ *garagev1beta2.GarageCluster) (GarageClient, error) {
			return mockClient, nil
		})
		reconciler := &BucketReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), DriverName: cosiTestDriver,
			Namespace: cosiGarageNS, Provisioner: provisioner,
		}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: bucketKey})
		Expect(err).NotTo(HaveOccurred())
		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: bucketKey})
		Expect(err).NotTo(HaveOccurred())

		status := readCOSIStatus("Bucket", bucketKey)
		Expect(status["readyToUse"]).To(BeTrue())
		cond := findProvisioned(status)
		Expect(cond).NotTo(BeNil())
		Expect(cond["status"]).To(Equal("True"))
		Expect(cond["reason"]).To(Equal("Succeeded"))
		Expect(cond["message"]).To(Equal(cosiBucketProvisionedMessage))
		Expect(cond["lastTransitionTime"]).NotTo(BeEmpty())
		Expect(cond).NotTo(HaveKey("observedGeneration"))
		Expect(cosiStatusConditions(status)).To(HaveLen(2))
		transition := cond["lastTransitionTime"]

		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: bucketKey})
		Expect(err).NotTo(HaveOccurred())
		again := findProvisioned(readCOSIStatus("Bucket", bucketKey))
		Expect(again["lastTransitionTime"]).To(Equal(transition))

		claimStatus := readCOSIStatus("BucketClaim", claimKey)
		Expect(claimStatus["readyToUse"]).To(BeTrue())
		Expect(findProvisioned(claimStatus)).To(BeNil(), "BucketClaim Provisioned is owned by the COSI controller")
		Expect(cosiStatusConditions(claimStatus)).To(HaveLen(1))
		Expect(cosiStatusConditions(claimStatus)[0]["type"]).To(Equal("ResourcesValidated"))
	})

	It("reports a terminal Bucket failure as Provisioned=False and keeps legacy readyToUse", func() {
		const bucketName = "provisioned-static-bucket"
		bucket := &cosiv1alpha2.Bucket{
			ObjectMeta: metav1.ObjectMeta{Name: bucketName},
			Spec: cosiv1alpha2.BucketSpec{
				DriverName:       cosiTestDriver,
				ExistingBucketID: "existing",
				DeletionPolicy:   cosiv1alpha2.BucketDeletionPolicyDelete,
				BucketClaimRef:   cosiv1alpha2.BucketClaimReference{Name: "static-claim", Namespace: cosiTestNamespace},
				Parameters:       map[string]string{paramClusterRef: cosiClusterName},
			},
		}
		Expect(k8sClient.Create(ctx, bucket)).To(Succeed())
		key := types.NamespacedName{Name: bucketName}
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, bucket) })

		reconciler := &BucketReconciler{Client: k8sClient, DriverName: cosiTestDriver}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())

		status := readCOSIStatus("Bucket", key)
		Expect(status["readyToUse"]).To(BeFalse())
		Expect(status).To(HaveKey("error"))
		cond := findProvisioned(status)
		Expect(cond).NotTo(BeNil())
		Expect(cond["status"]).To(Equal("False"))
		Expect(cond["reason"]).To(Equal(cosiReasonNonRetryableDriverErr))
		Expect(cond["message"]).To(ContainSubstring("static provisioning not supported"))
		transition := cond["lastTransitionTime"]

		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())
		Expect(findProvisioned(readCOSIStatus("Bucket", key))["lastTransitionTime"]).To(Equal(transition))
	})

	It("sets BucketAccess Provisioned=True without dropping other conditions", func() {
		ensureRunningCluster()
		const (
			accessName = "provisioned-access"
			claimName  = "provisioned-access-claim"
			bucketName = "provisioned-access-bucket"
			secretName = "provisioned-access-creds"
			bucketID   = "garage-bucket-id-provisioned"
		)
		claim := &cosiv1alpha2.BucketClaim{
			ObjectMeta: metav1.ObjectMeta{Name: claimName, Namespace: cosiTestNamespace},
			Spec:       cosiv1alpha2.BucketClaimSpec{BucketClassName: "test-class"},
		}
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		claim.Status = cosiv1alpha2.BucketClaimStatus{BoundBucketName: bucketName, ReadyToUse: ptr.To(true)}
		Expect(k8sClient.Status().Update(ctx, claim)).To(Succeed())

		bucket := &cosiv1alpha2.Bucket{
			ObjectMeta: metav1.ObjectMeta{Name: bucketName},
			Spec: cosiv1alpha2.BucketSpec{
				DriverName:     cosiTestDriver,
				DeletionPolicy: cosiv1alpha2.BucketDeletionPolicyDelete,
				Parameters: map[string]string{
					paramClusterRef: cosiClusterName, paramClusterNamespace: cosiGarageNS,
				},
				BucketClaimRef: cosiv1alpha2.BucketClaimReference{Name: claimName, Namespace: cosiTestNamespace, UID: claim.UID},
			},
		}
		Expect(k8sClient.Create(ctx, bucket)).To(Succeed())
		bucket.Status = cosiv1alpha2.BucketStatus{ReadyToUse: ptr.To(true), BucketID: bucketID}
		Expect(k8sClient.Status().Update(ctx, bucket)).To(Succeed())

		shadow := &garagev1beta1.GarageBucket{
			ObjectMeta: metav1.ObjectMeta{
				Name: ShadowResourceName(bucketName), Namespace: cosiGarageNS,
				Labels: map[string]string{LabelCOSIManaged: paramTrue, LabelCOSIBucketID: truncateLabelValue(bucketID)},
				Annotations: map[string]string{
					AnnotationCOSIBucketID:                        testBucketAnnotation(bucketID),
					annotationCOSIReservationOwner:                bucketName,
					garagev1beta1.AnnotationCOSIProvisioningState: garagev1beta1.COSIProvisioningStateBound,
				},
			},
			Spec: garagev1beta1.GarageBucketSpec{
				GlobalAlias: bucketName,
				ClusterRef:  garagev1beta1.ClusterReference{Name: cosiClusterName, Namespace: cosiGarageNS},
			},
		}
		Expect(k8sClient.Create(ctx, shadow)).To(Succeed())
		shadow.Status.BucketID = bucketID
		Expect(k8sClient.Status().Update(ctx, shadow)).To(Succeed())

		access := &cosiv1alpha2.BucketAccess{
			ObjectMeta: metav1.ObjectMeta{Name: accessName, Namespace: cosiTestNamespace},
			Spec: cosiv1alpha2.BucketAccessSpec{
				BucketAccessClassName: "test-access-class",
				Protocol:              cosiv1alpha2.ObjectProtocolS3,
				BucketClaims: []cosiv1alpha2.BucketClaimAccess{{
					BucketClaimName:  claimName,
					AccessModes:      cosiv1alpha2.BucketAccessModes{ObjectData: cosiv1alpha2.BucketAccessModeReadWrite},
					AccessSecretName: secretName,
				}},
			},
		}
		Expect(k8sClient.Create(ctx, access)).To(Succeed())
		accessKey := types.NamespacedName{Name: accessName, Namespace: cosiTestNamespace}
		writeCOSIStatus("BucketAccess", accessKey, func(status map[string]any) {
			status["readyToUse"] = false
			status["driverName"] = cosiTestDriver
			status["authenticationType"] = "Key"
			status["parameters"] = map[string]any{paramClusterRef: cosiClusterName, paramClusterNamespace: cosiGarageNS}
			status["conditions"] = []any{map[string]any{
				"type": "ResourcesValidated", "status": "True", "reason": "ResourcesValid",
				"message": "ok", "lastTransitionTime": "2026-12-01T00:00:00Z",
			}}
		})
		DeferCleanup(func() {
			a := &cosiv1alpha2.BucketAccess{}
			if err := k8sClient.Get(ctx, accessKey, a); err == nil {
				a.Finalizers = nil
				_ = k8sClient.Update(ctx, a)
				_ = k8sClient.Delete(ctx, a)
			}
			_ = k8sClient.Delete(ctx, claim)
			b := &cosiv1alpha2.Bucket{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: bucketName}, b); err == nil {
				b.Finalizers = nil
				_ = k8sClient.Update(ctx, b)
				_ = k8sClient.Delete(ctx, b)
			}
			_ = k8sClient.Delete(ctx, shadow)
			gc := &garagev1beta2.GarageCluster{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: cosiClusterName, Namespace: cosiGarageNS}, gc); err == nil {
				_ = k8sClient.Delete(ctx, gc)
			}
			deleteCOSIShadows()
		})

		mockClient := newMockGarageClient()
		mockClient.buckets[bucketID] = &garage.Bucket{ID: bucketID, GlobalAliases: []string{bucketName}}
		provisioner := NewProvisionerWithFactory(k8sClient, cosiGarageNS, func(_ context.Context, _ client.Client, _ *garagev1beta2.GarageCluster) (GarageClient, error) {
			return mockClient, nil
		})
		reconciler := &BucketAccessReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), DriverName: cosiTestDriver,
			Namespace: cosiGarageNS, Provisioner: provisioner,
		}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: accessKey})
		Expect(err).NotTo(HaveOccurred())
		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: accessKey})
		Expect(err).NotTo(HaveOccurred())

		status := readCOSIStatus("BucketAccess", accessKey)
		Expect(status["readyToUse"]).To(BeTrue())
		Expect(status["accountID"]).NotTo(BeEmpty())
		cond := findProvisioned(status)
		Expect(cond).NotTo(BeNil())
		Expect(cond["status"]).To(Equal("True"))
		Expect(cond["reason"]).To(Equal("Succeeded"))
		Expect(cond["message"]).To(Equal(cosiBucketAccessProvisionedMsg))
		Expect(cosiStatusConditions(status)).To(HaveLen(2))
		transition := cond["lastTransitionTime"]

		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: accessKey})
		Expect(err).NotTo(HaveOccurred())
		Expect(findProvisioned(readCOSIStatus("BucketAccess", accessKey))["lastTransitionTime"]).To(Equal(transition))
	})

	It("reports a terminal BucketAccess failure as Provisioned=False", func() {
		access := &cosiv1alpha2.BucketAccess{
			ObjectMeta: metav1.ObjectMeta{Name: "provisioned-access-sa", Namespace: cosiTestNamespace},
			Spec: cosiv1alpha2.BucketAccessSpec{
				BucketAccessClassName: "test-access-class",
				Protocol:              cosiv1alpha2.ObjectProtocolS3,
				BucketClaims: []cosiv1alpha2.BucketClaimAccess{{
					BucketClaimName:  "provisioned-access-sa-claim",
					AccessModes:      cosiv1alpha2.BucketAccessModes{ObjectData: cosiv1alpha2.BucketAccessModeReadWrite},
					AccessSecretName: "provisioned-access-sa-creds",
				}},
			},
		}
		Expect(k8sClient.Create(ctx, access)).To(Succeed())
		key := client.ObjectKeyFromObject(access)
		writeCOSIStatus("BucketAccess", key, func(status map[string]any) {
			status["readyToUse"] = false
			status["driverName"] = cosiTestDriver
			status["authenticationType"] = string(cosiv1alpha2.BucketAccessAuthenticationTypeServiceAccount)
			status["parameters"] = map[string]any{paramClusterRef: cosiClusterName, paramClusterNamespace: cosiGarageNS}
		})
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, access) })

		reconciler := &BucketAccessReconciler{
			Client: k8sClient, DriverName: cosiTestDriver,
			Provisioner: NewProvisioner(k8sClient, cosiGarageNS, "cluster.local"),
		}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())
		status := readCOSIStatus("BucketAccess", key)
		Expect(status["readyToUse"]).To(BeFalse())
		cond := findProvisioned(status)
		Expect(cond).NotTo(BeNil())
		Expect(cond["status"]).To(Equal("False"))
		Expect(cond["message"]).To(ContainSubstring("ServiceAccount auth not supported"))
	})
})

func testBucketAnnotation(id string) string { return id }

// deleteCOSIShadows removes shadow GarageBuckets and GarageKeys, clearing the
// finalizers that no controller removes in envtest.
func deleteCOSIShadows() {
	gbList := &garagev1beta1.GarageBucketList{}
	if err := k8sClient.List(ctx, gbList, client.InNamespace(cosiGarageNS)); err == nil {
		for i := range gbList.Items {
			gb := &gbList.Items[i]
			gb.Finalizers = nil
			_ = k8sClient.Update(ctx, gb)
			_ = k8sClient.Delete(ctx, gb)
		}
	}
	gkList := &garagev1beta1.GarageKeyList{}
	if err := k8sClient.List(ctx, gkList, client.InNamespace(cosiGarageNS)); err == nil {
		for i := range gkList.Items {
			gk := &gkList.Items[i]
			gk.Finalizers = nil
			_ = k8sClient.Update(ctx, gk)
			_ = k8sClient.Delete(ctx, gk)
		}
	}
}
