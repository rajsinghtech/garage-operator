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

package v1beta1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/testutil"
)

func TestConversionPreservesStorageRPCEndpointTemplateAndDoesNotMutateSourceAnnotations(t *testing.T) {
	hub := &v1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "federated",
			Namespace:   "default",
			Annotations: map[string]string{"user.example.com/keep": "yes"},
		},
		Spec: v1beta2.GarageClusterSpec{
			Zone: "us-east",
			Storage: &v1beta2.StorageSpec{
				Replicas: 3,
			},
			Gateway: &v1beta2.GatewaySpec{
				Replicas: 2,
			},
			RemoteClusters: []v1beta2.RemoteClusterConfig{
				{
					Name: "ottawa",
					Zone: "ca-central",
					Connection: v1beta2.RemoteClusterConnection{
						AdminAPIEndpoint:           "https://ottawa-admin.example.com",
						GatewayRPCEndpointTemplate: "ottawa-gw-{ordinal}.example.com:3901",
						StorageRPCEndpointTemplate: "ottawa-storage-{ordinal}.example.com:3901",
					},
				},
			},
		},
	}

	var spoke GarageCluster
	if err := spoke.ConvertFrom(hub); err != nil {
		t.Fatalf("ConvertFrom failed: %v", err)
	}

	// Source annotations must not be mutated by ConvertFrom's v1beta2-only transport annotations.
	if _, leaked := hub.Annotations[v1beta2AnnotationGatewayTierData]; leaked {
		t.Fatalf("ConvertFrom mutated source hub annotations: %v", hub.Annotations)
	}
	if _, leaked := hub.Annotations[v1beta2AnnotationGatewayTierPresent]; leaked {
		t.Fatalf("ConvertFrom mutated source hub v1beta2-only annotation: %v", hub.Annotations)
	}

	if got := spoke.Spec.RemoteClusters[0].Connection.StorageRPCEndpointTemplate; got != "ottawa-storage-{ordinal}.example.com:3901" {
		t.Fatalf("v1beta1 StorageRPCEndpointTemplate = %q, want %q", got, "ottawa-storage-{ordinal}.example.com:3901")
	}

	var roundTripped v1beta2.GarageCluster
	if err := spoke.ConvertTo(&roundTripped); err != nil {
		t.Fatalf("ConvertTo failed: %v", err)
	}

	// Spoke annotations must still hold the transport payload after ConvertTo (no in-place delete on src).
	if _, ok := spoke.Annotations[v1beta2AnnotationGatewayTierData]; !ok {
		t.Fatalf("ConvertTo mutated source spoke annotations by deleting %s", v1beta2AnnotationGatewayTierData)
	}
	if got := roundTripped.Spec.RemoteClusters[0].Connection.StorageRPCEndpointTemplate; got != "ottawa-storage-{ordinal}.example.com:3901" {
		t.Fatalf("round-tripped StorageRPCEndpointTemplate = %q, want %q", got, "ottawa-storage-{ordinal}.example.com:3901")
	}
}

func TestCRDSchemaAndCELValidationWithoutWebhooks(t *testing.T) {
	binaryDir := testutil.FindEnvTestBinaryDir(
		os.Getenv("KUBEBUILDER_ASSETS"),
		filepath.Join("..", "..", "bin", "k8s"),
	)
	if binaryDir == "" {
		t.Skip("envtest binaries not available")
	}

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: binaryDir,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest without webhooks: %v", err)
	}
	defer func() {
		if stopErr := env.Stop(); stopErr != nil {
			t.Errorf("stop envtest: %v", stopErr)
		}
	}()

	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme v1beta1: %v", err)
	}
	if err := v1beta2.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme v1beta2: %v", err)
	}
	k8sClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create k8s client: %v", err)
	}

	ctx := context.Background()
	const ns = "default"

	t.Run("GarageCluster", func(t *testing.T) {
		// ReplicationConfig: AtLeast requires zoneRedundancyMinZones and cannot exceed factor.
		badAtLeastMissing := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-zr-missing", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 3},
				Replication: &v1beta2.ReplicationConfig{
					Factor:             3,
					ZoneRedundancyMode: "AtLeast",
				},
			},
		}
		if err := k8sClient.Create(ctx, badAtLeastMissing); err == nil || !strings.Contains(err.Error(), "zoneRedundancyMinZones") {
			t.Fatalf("expected zoneRedundancyMinZones required error, got %v", err)
		}

		badAtLeastExceeds := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-zr-exceeds", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 3},
				Replication: &v1beta2.ReplicationConfig{
					Factor:                 3,
					ZoneRedundancyMode:     "AtLeast",
					ZoneRedundancyMinZones: ptr.To(4),
				},
			},
		}
		if err := k8sClient.Create(ctx, badAtLeastExceeds); err == nil || !strings.Contains(err.Error(), "cannot exceed replication factor") {
			t.Fatalf("expected zoneRedundancyMinZones > factor error, got %v", err)
		}

		// PodDisruptionBudgetConfig: minAvailable and maxUnavailable mutually exclusive.
		badPDB := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-pdb", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{
					Replicas: 3,
					PodDisruptionBudget: &v1beta2.PodDisruptionBudgetConfig{
						Enabled:        true,
						MinAvailable:   ptr.To(intstr.FromInt(2)),
						MaxUnavailable: ptr.To(intstr.FromInt(1)),
					},
				},
			},
		}
		if err := k8sClient.Create(ctx, badPDB); err == nil || !strings.Contains(err.Error(), "minAvailable and maxUnavailable are mutually exclusive") {
			t.Fatalf("expected PDB mutual exclusivity error, got %v", err)
		}

		// ServiceConfig: externalTrafficPolicy enum.
		badETP := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-etp", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 3},
				Network: v1beta2.NetworkConfig{
					Service: &v1beta2.ServiceConfig{
						Type:                  corev1.ServiceTypeLoadBalancer,
						ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicy("Bogus"),
					},
				},
			},
		}
		if err := k8sClient.Create(ctx, badETP); err == nil || !strings.Contains(err.Error(), "externalTrafficPolicy") {
			t.Fatalf("expected externalTrafficPolicy enum error, got %v", err)
		}

		// ConsulDiscoveryConfig: clientCertSecretRef and clientKeySecretRef paired, and not with api: agent.
		badConsulPair := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-consul-pair", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 3},
				Discovery: &v1beta2.DiscoveryConfig{
					Consul: &v1beta2.ConsulDiscoveryConfig{
						Enabled:             ptr.To(true),
						ClientCertSecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "c"}, Key: "cert"},
					},
				},
			},
		}
		if err := k8sClient.Create(ctx, badConsulPair); err == nil || !strings.Contains(err.Error(), "configured together") {
			t.Fatalf("expected consul client cert/key pairing error, got %v", err)
		}

		badConsulAgent := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gc-bad-consul-agent", Namespace: ns},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 3},
				Discovery: &v1beta2.DiscoveryConfig{
					Consul: &v1beta2.ConsulDiscoveryConfig{
						Enabled:             ptr.To(true),
						API:                 "agent",
						ClientCertSecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "c"}, Key: "cert"},
						ClientKeySecretRef:  &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "c"}, Key: "key"},
					},
				},
			},
		}
		if err := k8sClient.Create(ctx, badConsulAgent); err == nil || !strings.Contains(err.Error(), "api: catalog") {
			t.Fatalf("expected consul agent clientCert error, got %v", err)
		}
	})

	t.Run("GarageBucket", func(t *testing.T) {
		// websiteExposure requires website.enabled: true.
		badExposure := &GarageBucket{
			ObjectMeta: metav1.ObjectMeta{Name: "gb-bad-exposure", Namespace: ns},
			Spec: GarageBucketSpec{
				ClusterRef: ClusterReference{Name: "c1"},
				WebsiteExposure: &WebsiteExposureConfig{
					Ingress: &WebsiteExposureIngressConfig{},
				},
			},
		}
		if err := k8sClient.Create(ctx, badExposure); err == nil || !strings.Contains(err.Error(), "websiteExposure requires spec.website.enabled: true") {
			t.Fatalf("expected websiteExposure requires website.enabled error, got %v", err)
		}

		// WebsiteExposureConfig ingress xor gateway.
		badExposureBoth := &GarageBucket{
			ObjectMeta: metav1.ObjectMeta{Name: "gb-bad-exposure-both", Namespace: ns},
			Spec: GarageBucketSpec{
				ClusterRef: ClusterReference{Name: "c1"},
				Website:    &WebsiteConfig{Enabled: ptr.To(true)},
				WebsiteExposure: &WebsiteExposureConfig{
					Ingress: &WebsiteExposureIngressConfig{},
					Gateway: &WebsiteExposureGatewayConfig{
						ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}},
					},
				},
			},
		}
		if err := k8sClient.Create(ctx, badExposureBoth); err == nil || !strings.Contains(err.Error(), "exactly one of websiteExposure.ingress or websiteExposure.gateway") {
			t.Fatalf("expected websiteExposure ingress/gateway xor error, got %v", err)
		}

		// LifecycleRule requires at least one action & rejects expirationDays + expirationDate.
		badLifecycleEmpty := &GarageBucket{
			ObjectMeta: metav1.ObjectMeta{Name: "gb-bad-lc-empty", Namespace: ns},
			Spec: GarageBucketSpec{
				ClusterRef: ClusterReference{Name: "c1"},
				Lifecycle: &BucketLifecycle{
					Rules: []LifecycleRule{{ID: "r1"}},
				},
			},
		}
		if err := k8sClient.Create(ctx, badLifecycleEmpty); err == nil || !strings.Contains(err.Error(), "at least one of expirationDays") {
			t.Fatalf("expected lifecycle missing action error, got %v", err)
		}

		expDate := metav1.NewTime(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
		badLifecycleBoth := &GarageBucket{
			ObjectMeta: metav1.ObjectMeta{Name: "gb-bad-lc-both", Namespace: ns},
			Spec: GarageBucketSpec{
				ClusterRef: ClusterReference{Name: "c1"},
				Lifecycle: &BucketLifecycle{
					Rules: []LifecycleRule{{ID: "r1", ExpirationDays: ptr.To(int32(30)), ExpirationDate: &expDate}},
				},
			},
		}
		if err := k8sClient.Create(ctx, badLifecycleBoth); err == nil || !strings.Contains(err.Error(), "expirationDays and expirationDate are mutually exclusive") {
			t.Fatalf("expected lifecycle expiration mutual exclusivity error, got %v", err)
		}

		// LifecycleFilter size bounds.
		badFilter := &GarageBucket{
			ObjectMeta: metav1.ObjectMeta{Name: "gb-bad-lc-filter", Namespace: ns},
			Spec: GarageBucketSpec{
				ClusterRef: ClusterReference{Name: "c1"},
				Lifecycle: &BucketLifecycle{
					Rules: []LifecycleRule{{
						ID:             "r1",
						ExpirationDays: ptr.To(int32(7)),
						Filter: &LifecycleFilter{
							ObjectSizeGreaterThan: ptr.To(int64(100)),
							ObjectSizeLessThan:    ptr.To(int64(100)),
						},
					}},
				},
			},
		}
		if err := k8sClient.Create(ctx, badFilter); err == nil || !strings.Contains(err.Error(), "objectSizeGreaterThan must be less than objectSizeLessThan") {
			t.Fatalf("expected lifecycle filter size range error, got %v", err)
		}
	})

	t.Run("GarageKey", func(t *testing.T) {
		exp := metav1.NewTime(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
		badExpiry := &GarageKey{
			ObjectMeta: metav1.ObjectMeta{Name: "gk-bad-expiry", Namespace: ns},
			Spec: GarageKeySpec{
				ClusterRef:   ClusterReference{Name: "c1"},
				ExpiresAt:    &exp,
				NeverExpires: true,
			},
		}
		if err := k8sClient.Create(ctx, badExpiry); err == nil || !strings.Contains(err.Error(), "expiresAt and neverExpires are mutually exclusive") {
			t.Fatalf("expected expiresAt/neverExpires error, got %v", err)
		}

		badImportHalf := &GarageKey{
			ObjectMeta: metav1.ObjectMeta{Name: "gk-bad-import-half", Namespace: ns},
			Spec: GarageKeySpec{
				ClusterRef: ClusterReference{Name: "c1"},
				ImportKey:  &ImportKeyConfig{AccessKeyID: "GK0123456789abcdef01234567"},
			},
		}
		if err := k8sClient.Create(ctx, badImportHalf); err == nil || !strings.Contains(err.Error(), "both accessKeyId and secretAccessKey are required") {
			t.Fatalf("expected inline importKey incomplete error, got %v", err)
		}

		badImportSameKeys := &GarageKey{
			ObjectMeta: metav1.ObjectMeta{Name: "gk-bad-import-keys", Namespace: ns},
			Spec: GarageKeySpec{
				ClusterRef: ClusterReference{Name: "c1"},
				ImportKey: &ImportKeyConfig{
					SecretRef:          &corev1.SecretReference{Name: "s1"},
					AccessKeyIDKey:     "same",
					SecretAccessKeyKey: "same",
				},
			},
		}
		if err := k8sClient.Create(ctx, badImportSameKeys); err == nil || !strings.Contains(err.Error(), "must be different") {
			t.Fatalf("expected distinct secret keys error, got %v", err)
		}
	})

	t.Run("GarageReplication", func(t *testing.T) {
		badSelfRepl := &GarageReplication{
			ObjectMeta: metav1.ObjectMeta{Name: "gr-bad-self", Namespace: ns},
			Spec: GarageReplicationSpec{
				Source:      ReplicationEndpoint{ClusterRef: &ClusterReference{Name: "c1"}},
				Destination: ReplicationEndpoint{ClusterRef: &ClusterReference{Name: "c1"}},
				Buckets:     []ReplicationBucket{{Source: "b1", Destination: "b1"}},
			},
		}
		if err := k8sClient.Create(ctx, badSelfRepl); err == nil || !strings.Contains(err.Error(), "cannot be replicated onto itself") {
			t.Fatalf("expected same-cluster self-replication error, got %v", err)
		}
	})
}
