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

package v1beta2

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func remoteTokenWebhookCluster(ref *corev1.SecretKeySelector) *GarageCluster {
	q := resource.MustParse("10Gi")
	return &GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "federated", Namespace: testNamespace},
		Spec: GarageClusterSpec{
			Zone: "us-east-1",
			Storage: &StorageSpec{
				Replicas: 1,
				Metadata: &VolumeConfig{Size: &q},
				Data:     &VolumeConfig{Size: &q},
			},
			Replication: &ReplicationConfig{Factor: 1},
			RemoteClusters: []RemoteClusterConfig{{
				Name: "garage-eu",
				Zone: "eu-west-1",
				Connection: RemoteClusterConnection{
					AdminAPIEndpoint:    "https://garage-eu-admin.example.net:3903",
					AdminTokenSecretRef: ref,
				},
			}},
		},
	}
}

func hasRemoteTokenWarning(warnings []string) bool {
	for _, w := range warnings {
		if strings.Contains(w, "connection.adminTokenSecretRef is not set") {
			return true
		}
	}
	return false
}

// TestRemoteClusterWithoutAdminTokenRefWarnsButStaysUpdatable checks that a
// remoteClusters entry without adminTokenSecretRef is admitted with a warning,
// including updates to an existing object that already omitted it.
func TestRemoteClusterWithoutAdminTokenRefWarnsButStaysUpdatable(t *testing.T) {
	ctx := context.Background()
	v := &GarageClusterValidator{}

	warnings, err := v.ValidateCreate(ctx, remoteTokenWebhookCluster(nil))
	if err != nil {
		t.Fatalf("create without remote adminTokenSecretRef rejected: %v", err)
	}
	if !hasRemoteTokenWarning(warnings) {
		t.Fatalf("create warnings %q do not mention the missing remote adminTokenSecretRef", warnings)
	}

	old := remoteTokenWebhookCluster(nil)
	updated := remoteTokenWebhookCluster(nil)
	replicas := int32(2)
	updated.Spec.Storage.Replicas = replicas
	warnings, err = v.ValidateUpdate(ctx, old, updated)
	if err != nil {
		t.Fatalf("unrelated update to existing cluster without remote adminTokenSecretRef rejected: %v", err)
	}
	if !hasRemoteTokenWarning(warnings) {
		t.Fatalf("update warnings %q do not mention the missing remote adminTokenSecretRef", warnings)
	}

	withRef := remoteTokenWebhookCluster(&corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "eu-admin-token"}, Key: "admin-token",
	})
	warnings, err = v.ValidateUpdate(ctx, old, withRef)
	if err != nil {
		t.Fatalf("adding remote adminTokenSecretRef rejected: %v", err)
	}
	if hasRemoteTokenWarning(warnings) {
		t.Fatalf("unexpected warning after adding adminTokenSecretRef: %q", warnings)
	}
}
