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
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Every existing errLayoutMutationPending branch must still treat contention
// as a pending wait, and the message operators grep for must not change.
func TestLayoutMutationBusyRemainsAPendingWait(t *testing.T) {
	coordinator := NewLayoutMutationCoordinator()
	key := types.NamespacedName{Namespace: "garage", Name: "garage"}
	release, acquired := coordinator.TryAcquire(key)
	if !acquired {
		t.Fatal("could not hold the layout coordinator")
	}
	defer release()
	_, err := acquireLayoutMutationUnconditionally(coordinator, key)
	if !stderrors.Is(err, errLayoutMutationPending) || !stderrors.Is(err, errLayoutMutationBusy) {
		t.Fatalf("contention error %v must match errLayoutMutationPending and errLayoutMutationBusy", err)
	}
	if want := "garage layout mutation pending: another reconciler is changing Garage layout garage/garage"; err.Error() != want {
		t.Fatalf("contention error = %q, want %q", err.Error(), want)
	}
}

// A GarageNode reconcile holding the layout coordinator is routine contention:
// the federated import must wait for its next pass without logging an error.
// Any other refusal (here an active storage drain) must stay an error.
func TestFederatedImportLayoutLockContentionIsNotAnError(t *testing.T) {
	const (
		remoteNodeID   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		importFailed   = "Failed to add remote nodes to layout"
		importDeferred = "Waiting to import remote roles behind another layout writer"
	)
	for _, tc := range []struct {
		name         string
		storageDrain *garagev1beta2.StorageDrainStatus
		wantError    bool
	}{
		{name: "lock held by another reconciler", wantError: false},
		{name: "storage drain active", storageDrain: &garagev1beta2.StorageDrainStatus{}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + args + "\n")
			}, funcr.Options{Verbosity: 1}))

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected local Admin API request %s while the layout is not ours to change", r.URL.Path)
				http.NotFound(w, r)
			}))
			defer server.Close()

			remote := garagev1beta2.RemoteClusterConfig{
				Name: "ottawa",
				Zone: "ottawa",
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: server.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "ottawa-admin"},
						Key:                  DefaultAdminTokenKey,
					},
				},
			}
			cluster := &garagev1beta2.GarageCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: "garage", UID: "local-uid"},
				Spec: garagev1beta2.GarageClusterSpec{
					Zone:           "robbinsdale",
					RemoteClusters: []garagev1beta2.RemoteClusterConfig{remote},
				},
				Status: garagev1beta2.GarageClusterStatus{StorageDrain: tc.storageDrain},
			}
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ottawa-admin", Namespace: cluster.Namespace},
				Data:       map[string][]byte{DefaultAdminTokenKey: []byte("remote-token")},
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(connectNodesAnnotationTestScheme(t)).
				WithObjects(cluster, secret).
				Build()

			coordinator := NewLayoutMutationCoordinator()
			if !tc.wantError {
				release, acquired := coordinator.TryAcquire(layoutOwnerKey(cluster))
				if !acquired {
					t.Fatal("could not hold the layout coordinator")
				}
				defer release()
			}
			reconciler := &GarageClusterReconciler{
				Client: fakeClient, APIReader: fakeClient, Scheme: fakeClient.Scheme(), LayoutMutations: coordinator,
			}
			localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
				ID: remoteNodeID, IsUp: true, Role: &garage.NodeAssignedRole{Zone: remote.Zone},
			}}}

			status, err := reconciler.connectAndObserveRemoteClusterWithLayout(
				ctx, cluster, garage.NewClient(server.URL, "local-token"), localStatus, remote, true,
			)
			if err != nil {
				t.Fatalf("federation pass returned %v; the import is best-effort", err)
			}
			if !status.Connected || status.HealthyNodes != 1 {
				t.Fatalf("remote status = %+v, want connected with 1 healthy node", status)
			}
			out := logs.String()
			if got := strings.Contains(out, importFailed); got != tc.wantError {
				t.Fatalf("logged %q = %v, want %v; logs:\n%s", importFailed, got, tc.wantError, out)
			}
			if got := strings.Contains(out, importDeferred); got == tc.wantError {
				t.Fatalf("logged %q = %v, want %v; logs:\n%s", importDeferred, got, !tc.wantError, out)
			}
		})
	}
}
