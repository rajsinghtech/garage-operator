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
	"errors"
	"net"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// TestReconcileNodeJoinsCommittedFederatedLayout drives a GarageNode role
// commit on a federated site whose local Garage has never committed a layout.
// While the remote site serves a committed layout, the role must not be
// staged locally: Garage would end up with two different version-1 layouts.
func TestReconcileNodeJoinsCommittedFederatedLayout(t *testing.T) {
	t.Parallel()
	scheme := siteRoleScheme(t)
	run := func(t *testing.T, name string, remoteVersion uint64) (*layoutWriteRecorder, error) {
		t.Helper()
		local := newLayoutWriteRecorder(t, garage.ClusterLayout{Version: 0})
		remoteLayout := federatedBootstrapLayout(1)
		remoteLayout.Version = remoteVersion
		if remoteVersion == 0 {
			remoteLayout.Roles = nil
		}
		remote := newFederatedBootstrapRemote(t, remoteLayout)

		cluster := siteRoleCluster(name, "")
		cluster.Spec.Zone = federatedBootstrapLocalZone
		cluster.Spec.Admin = &garagev1beta2.AdminConfig{BindPort: int32(local.server.Listener.Addr().(*net.TCPAddr).Port)}
		cluster.Spec.RemoteClusters = []garagev1beta2.RemoteClusterConfig{{
			Name: "established",
			Zone: federatedBootstrapRemoteZone,
			Connection: garagev1beta2.RemoteClusterConnection{
				AdminAPIEndpoint: remote.server.URL,
				AdminTokenSecretRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: federatedBootstrapTokenSecret},
					Key:                  "admin-token",
				},
			},
		}}
		capacity := resource.MustParse("10Gi")
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{Name: name + "-node", Namespace: siteRoleTestNS, UID: "join-node-uid", Generation: 1},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
				NodeID:     siteRoleTestNodeID,
				Zone:       federatedBootstrapLocalZone,
				Capacity:   &capacity,
				External:   &garagev1beta1.ExternalNodeConfig{Address: "10.0.0.9", Port: 3901},
			},
			// An already observed identity skips the first-observation boundary.
			Status: garagev1beta1.GarageNodeStatus{NodeID: siteRoleTestNodeID},
		}
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: federatedBootstrapTokenSecret, Namespace: siteRoleTestNS},
			Data:       map[string][]byte{"admin-token": []byte(federatedBootstrapRemoteToken)},
		}
		kubeClient := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&garagev1beta1.GarageNode{}).WithObjects(node, tokenSecret).Build()
		reconciler := &GarageNodeReconciler{Client: kubeClient, Scheme: scheme}
		ctx := withLayoutSiteGuardForOwner(context.Background(), cluster, nil)
		return local, reconciler.reconcileNode(ctx, node, cluster, local.client(), cluster)
	}

	t.Run("remote committed layout: waits and writes nothing", func(t *testing.T) {
		t.Parallel()
		local, err := run(t, "join-committed", 3)
		if !errors.Is(err, errLayoutMutationPending) || !strings.Contains(err.Error(), "layout version 3") {
			t.Fatalf("err = %v, want a pending wait naming the remote's committed layout version", err)
		}
		if local.writeCount() != 0 {
			t.Fatalf("version-0 site wrote to its layout while the remote was committed: %v", local.writes)
		}
	})

	t.Run("every site at version 0: stages as before", func(t *testing.T) {
		t.Parallel()
		local, _ := run(t, "join-bootstrap", 0)
		if local.writeCount() == 0 {
			t.Fatal("shared version-0 bootstrap staged nothing; the wait check above would be vacuous")
		}
		if local.writes[0] != pathUpdateLayout {
			t.Fatalf("first write = %q, want %q", local.writes[0], pathUpdateLayout)
		}
	})
}
