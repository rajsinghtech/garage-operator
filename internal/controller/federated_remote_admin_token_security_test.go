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
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	remoteTokenSecurityLocalToken  = "local-cluster-static-admin-token"
	remoteTokenSecurityLocalSecret = "local-admin-token"
)

// remoteTokenRecorder stands in for an arbitrary HTTP endpoint that a
// GarageCluster author could name in a remote adminApiEndpoint. It records
// every request and the Authorization header it carried.
type remoteTokenRecorder struct {
	server *httptest.Server
	mu     sync.Mutex
	auths  []string
}

func newRemoteTokenRecorder(t *testing.T) *remoteTokenRecorder {
	t.Helper()
	rec := &remoteTokenRecorder{}
	layout := federatedBootstrapLayout(1)
	rec.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.auths = append(rec.auths, r.Header.Get("Authorization"))
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/GetClusterLayout":
			_ = json.NewEncoder(w).Encode(layout)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(rec.server.Close)
	return rec
}

func (rec *remoteTokenRecorder) requests() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]string(nil), rec.auths...)
}

func (rec *remoteTokenRecorder) sawBearer(token string) bool {
	for _, auth := range rec.requests() {
		if auth == "Bearer "+token {
			return true
		}
	}
	return false
}

func remoteTokenSecuritySecret(name, namespace, token string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Data:       map[string][]byte{DefaultAdminTokenKey: []byte(token)},
	}
}

func remoteTokenSecurityRef(name string) *corev1.SecretKeySelector {
	return &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: name},
		Key:                  DefaultAdminTokenKey,
	}
}

// remoteTokenSecurityCluster is the federated bootstrap fixture plus a local
// admin token, so a fallback to the local static token would have a credential
// to leak.
func remoteTokenSecurityCluster(remoteEndpoint string) *garagev1beta2.GarageCluster {
	cluster := federatedBootstrapCluster(remoteEndpoint)
	cluster.Spec.Admin = &garagev1beta2.AdminConfig{
		AdminTokenSecretRef: remoteTokenSecurityRef(remoteTokenSecurityLocalSecret),
	}
	return cluster
}

func remoteTokenSecurityClient(
	t *testing.T,
	cluster *garagev1beta2.GarageCluster,
	extra ...client.Object,
) client.Client {
	t.Helper()
	objects := append([]client.Object{
		cluster,
		remoteTokenSecuritySecret(remoteTokenSecurityLocalSecret, cluster.Namespace, remoteTokenSecurityLocalToken),
		remoteTokenSecuritySecret(federatedBootstrapTokenSecret, cluster.Namespace, federatedBootstrapRemoteToken),
	}, extra...)
	return fake.NewClientBuilder().WithScheme(federatedBootstrapScheme(t)).WithObjects(objects...).Build()
}

// TestRemoteClusterWithoutTokenRefNeverLeaksLocalAdminToken proves that a
// remoteClusters entry without connection.adminTokenSecretRef does not make the
// operator send the local cluster's static admin token to the configured URL.
func TestRemoteClusterWithoutTokenRefNeverLeaksLocalAdminToken(t *testing.T) {
	t.Parallel()

	cases := map[string]*corev1.SecretKeySelector{
		"adminTokenSecretRef omitted":    nil,
		"adminTokenSecretRef names none": remoteTokenSecurityRef(""),
	}
	for name, ref := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attacker := newRemoteTokenRecorder(t)
			cluster := remoteTokenSecurityCluster(attacker.server.URL)
			cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef = ref
			kubeClient := remoteTokenSecurityClient(t, cluster)

			token, err := remoteClusterAdminToken(context.Background(), kubeClient, cluster, cluster.Spec.RemoteClusters[1])
			if err == nil || token != "" {
				t.Fatalf("remoteClusterAdminToken = (%q, %v), want an error and no token", token, err)
			}
			if !strings.Contains(err.Error(), "adminTokenSecretRef is required") {
				t.Fatalf("error %q does not explain that adminTokenSecretRef is required", err)
			}

			_, _, readErr := readFederatedRemoteLayout(context.Background(), kubeClient, cluster)
			if readErr == nil || !strings.Contains(readErr.Error(), "adminTokenSecretRef is required") {
				t.Fatalf("readFederatedRemoteLayout err = %v, want adminTokenSecretRef required", readErr)
			}

			reconciler := &GarageClusterReconciler{Client: kubeClient, APIReader: kubeClient}
			remote := cluster.Spec.RemoteClusters[1]
			if connErr := reconciler.connectToRemoteCluster(
				context.Background(), cluster, nil, &garage.ClusterStatus{}, remote,
			); connErr == nil || !strings.Contains(connErr.Error(), "adminTokenSecretRef is required") {
				t.Fatalf("connectToRemoteCluster err = %v, want adminTokenSecretRef required", connErr)
			}

			if got := reconciler.requireNodeLocalPoolActivationHeadroom(
				context.Background(), cluster, testTagLocal, "candidate",
			); got == nil {
				t.Fatal("node-local pool activation proceeded without a remote admin token reference")
			}

			if reqs := attacker.requests(); len(reqs) != 0 {
				t.Fatalf("endpoint received %d request(s) %q without an explicit remote token Secret", len(reqs), reqs)
			}
			if attacker.sawBearer(remoteTokenSecurityLocalToken) {
				t.Fatal("local cluster admin token was sent to the remote endpoint")
			}
		})
	}
}

// TestRemoteClusterWithExplicitTokenRefStillFederates proves legitimate
// federated setups keep working when the remote token Secret is explicit,
// including shared-token federations that reference the local admin Secret.
func TestRemoteClusterWithExplicitTokenRefStillFederates(t *testing.T) {
	t.Parallel()

	t.Run("distinct remote token Secret", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(3))
		cluster := remoteTokenSecurityCluster(remote.server.URL)
		layout, name, err := readFederatedRemoteLayout(
			context.Background(), remoteTokenSecurityClient(t, cluster), cluster,
		)
		if err != nil || layout == nil || name != "established" {
			t.Fatalf("read = (%v, %q, %v), want the established remote layout", layout, name, err)
		}
		if remote.calls.Load() != 1 || remote.wrongBearers.Load() != 0 {
			t.Fatalf("remote calls=%d wrongBearers=%d, want 1 call with the remote token",
				remote.calls.Load(), remote.wrongBearers.Load())
		}
	})

	t.Run("shared-token federation references the local admin Secret explicitly", func(t *testing.T) {
		t.Parallel()
		peer := newRemoteTokenRecorder(t)
		cluster := remoteTokenSecurityCluster(peer.server.URL)
		cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef =
			remoteTokenSecurityRef(remoteTokenSecurityLocalSecret)

		layout, _, err := readFederatedRemoteLayout(
			context.Background(), remoteTokenSecurityClient(t, cluster), cluster,
		)
		if err != nil || layout == nil {
			t.Fatalf("shared-token federation read = (%v, %v), want a layout", layout, err)
		}
		if !peer.sawBearer(remoteTokenSecurityLocalToken) {
			t.Fatalf("peer saw %q, want the explicitly referenced shared token", peer.requests())
		}
	})
}

// TestRemoteClusterTokenSecretIsNamespaceScoped proves the remote token Secret
// is only read from the GarageCluster's own namespace.
func TestRemoteClusterTokenSecretIsNamespaceScoped(t *testing.T) {
	t.Parallel()
	peer := newRemoteTokenRecorder(t)
	cluster := remoteTokenSecurityCluster(peer.server.URL)
	cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef = remoteTokenSecurityRef("other-namespace-token")
	kubeClient := remoteTokenSecurityClient(t, cluster,
		remoteTokenSecuritySecret("other-namespace-token", "another-namespace", "other-namespace-admin-token"),
	)

	if _, _, err := readFederatedRemoteLayout(context.Background(), kubeClient, cluster); err == nil {
		t.Fatal("remote layout read succeeded with a token Secret that exists only in another namespace")
	}
	if reqs := peer.requests(); len(reqs) != 0 {
		t.Fatalf("endpoint received %d request(s) although the token Secret is not in the cluster namespace", len(reqs))
	}
}

// TestRemoteClusterMalformedEndpointGetsNoCredential proves stored endpoints
// that admission would reject never receive a bearer token.
func TestRemoteClusterMalformedEndpointGetsNoCredential(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{
		"http://user:pass@remote.example:3903",
		"ftp://remote.example:3903",
		"remote.example:3903",
	} {
		cluster := remoteTokenSecurityCluster(endpoint)
		_, err := remoteClusterAdminToken(
			context.Background(), remoteTokenSecurityClient(t, cluster), cluster, cluster.Spec.RemoteClusters[1],
		)
		if err == nil {
			t.Fatalf("endpoint %q was accepted for remote admin credentials", endpoint)
		}
	}
}

func remoteTokenSecurityHandle(endpoint string, ref *corev1.SecretKeySelector) *garagev1beta2.GarageCluster {
	return &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "handle", Namespace: membershipTestNamespace},
		Spec: garagev1beta2.GarageClusterSpec{
			ConnectTo: &garagev1beta2.ConnectToConfig{
				AdminAPIEndpoint:    endpoint,
				AdminTokenSecretRef: ref,
			},
		},
	}
}

// TestConnectToEndpointRequiresExplicitTokenAndValidURL proves connectTo never
// falls back to a local admin token and rejects malformed endpoints.
func TestConnectToEndpointRequiresExplicitTokenAndValidURL(t *testing.T) {
	t.Parallel()

	t.Run("endpoint without adminTokenSecretRef yields no client", func(t *testing.T) {
		t.Parallel()
		attacker := newRemoteTokenRecorder(t)
		handle := remoteTokenSecurityHandle(attacker.server.URL, nil)
		handle.Spec.Admin = &garagev1beta2.AdminConfig{
			AdminTokenSecretRef: remoteTokenSecurityRef(remoteTokenSecurityLocalSecret),
		}
		kubeClient := remoteTokenSecurityClient(t, handle)

		if c, err := GetGarageClient(context.Background(), kubeClient, handle, "cluster.local"); err == nil || c != nil {
			t.Fatalf("GetGarageClient = (%v, %v), want refusal without connectTo.adminTokenSecretRef", c, err)
		}
		gateway := &GarageClusterReconciler{Client: kubeClient, APIReader: kubeClient}
		if c, err := gateway.getExternalStorageClient(context.Background(), handle); err == nil || c != nil {
			t.Fatalf("getExternalStorageClient = (%v, %v), want refusal without connectTo.adminTokenSecretRef", c, err)
		}
		if reqs := attacker.requests(); len(reqs) != 0 {
			t.Fatalf("endpoint received %d request(s) without an explicit connectTo token Secret", len(reqs))
		}
	})

	t.Run("explicit adminTokenSecretRef still connects", func(t *testing.T) {
		t.Parallel()
		peer := newRemoteTokenRecorder(t)
		handle := remoteTokenSecurityHandle(peer.server.URL, remoteTokenSecurityRef(federatedBootstrapTokenSecret))
		c, err := GetGarageClient(context.Background(), remoteTokenSecurityClient(t, handle), handle, "cluster.local")
		if err != nil || c == nil {
			t.Fatalf("GetGarageClient = (%v, %v), want a client for explicit connectTo config", c, err)
		}
		if c.BaseURL() != peer.server.URL {
			t.Fatalf("client endpoint = %q, want %q", c.BaseURL(), peer.server.URL)
		}
	})

	t.Run("endpoint with URL user information is refused", func(t *testing.T) {
		t.Parallel()
		peer := newRemoteTokenRecorder(t)
		endpoint := strings.Replace(peer.server.URL, "http://", "http://user:pass@", 1)
		handle := remoteTokenSecurityHandle(endpoint, remoteTokenSecurityRef(federatedBootstrapTokenSecret))
		kubeClient := remoteTokenSecurityClient(t, handle)

		if c, err := GetGarageClient(context.Background(), kubeClient, handle, "cluster.local"); err == nil || c != nil {
			t.Fatalf("GetGarageClient accepted an endpoint with user information: (%v, %v)", c, err)
		}
		gateway := &GarageClusterReconciler{Client: kubeClient, APIReader: kubeClient}
		if c, err := gateway.getExternalStorageClient(context.Background(), handle); err == nil || c != nil {
			t.Fatalf("getExternalStorageClient accepted an endpoint with user information: (%v, %v)", c, err)
		}
		if reqs := peer.requests(); len(reqs) != 0 {
			t.Fatalf("endpoint received %d request(s) for an endpoint with user information", len(reqs))
		}
	})
}
