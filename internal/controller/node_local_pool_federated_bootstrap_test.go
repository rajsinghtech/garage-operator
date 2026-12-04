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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	federatedBootstrapRemoteToken = "remote-site-admin-token"
	federatedBootstrapTokenSecret = "remote-admin-token"
	federatedBootstrapLocalZone   = "zone-new"
	federatedBootstrapRemoteZone  = "zone-established"
)

// federatedBootstrapRemote is a fake remote site Admin API that serves one
// committed layout and records how it was called.
type federatedBootstrapRemote struct {
	server       *httptest.Server
	calls        atomic.Int32
	wrongBearers atomic.Int32
}

func newFederatedBootstrapRemote(t *testing.T, layout *garage.ClusterLayout) *federatedBootstrapRemote {
	t.Helper()
	remote := &federatedBootstrapRemote{}
	remote.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote.calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+federatedBootstrapRemoteToken {
			remote.wrongBearers.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/v2/GetClusterLayout" {
			http.Error(w, "unexpected request "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(layout)
	}))
	t.Cleanup(remote.server.Close)
	return remote
}

func federatedBootstrapScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme, garagev1beta1.AddToScheme, garagev1beta2.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func federatedBootstrapLayout(roles int) *garage.ClusterLayout {
	capacity := uint64(1)
	layout := &garage.ClusterLayout{Version: 7, Roles: make([]garage.LayoutNodeRole, roles)}
	for i := range layout.Roles {
		layout.Roles[i] = garage.LayoutNodeRole{
			ID: fmt.Sprintf("%064x", i+1), Zone: federatedBootstrapRemoteZone, Capacity: &capacity,
		}
	}
	return layout
}

// federatedBootstrapCluster is a node-local-pool-only GarageCluster that lists
// itself (as templated deployments do) and one established remote site.
func federatedBootstrapCluster(remoteEndpoint string) *garagev1beta2.GarageCluster {
	capacity := resource.MustParse("100Gi")
	tokenRef := &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: federatedBootstrapTokenSecret},
		Key:                  "admin-token",
	}
	return &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{
			Name: "joining", Namespace: membershipTestNamespace, UID: types.UID("joining-uid"),
		},
		Spec: garagev1beta2.GarageClusterSpec{
			Zone: federatedBootstrapLocalZone,
			Storage: &garagev1beta2.StorageSpec{
				Replicas: 0,
				NodeLocalPools: []garagev1beta2.NodeLocalPoolSpec{{
					Name: testTagLocal,
					Selector: metav1.LabelSelector{MatchLabels: map[string]string{
						membershipTestSelectedLabel: membershipTestSelectedValue,
					}},
					Capacity: &capacity,
				}},
			},
			RemoteClusters: []garagev1beta2.RemoteClusterConfig{
				{
					Name: "self",
					Zone: federatedBootstrapLocalZone,
					Connection: garagev1beta2.RemoteClusterConnection{
						// Never dialed: the self entry is skipped by zone.
						AdminAPIEndpoint:    "http://self.invalid:3903",
						AdminTokenSecretRef: tokenRef,
					},
				},
				{
					Name: "established",
					Zone: federatedBootstrapRemoteZone,
					Connection: garagev1beta2.RemoteClusterConnection{
						AdminAPIEndpoint:    remoteEndpoint,
						AdminTokenSecretRef: tokenRef,
					},
				},
			},
		},
	}
}

func federatedBootstrapReconciler(
	t *testing.T,
	cluster *garagev1beta2.GarageCluster,
	extra ...client.Object,
) *GarageClusterReconciler {
	t.Helper()
	candidate := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name:   "candidate",
		Labels: map[string]string{membershipTestSelectedLabel: membershipTestSelectedValue},
	}}
	tokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: federatedBootstrapTokenSecret, Namespace: cluster.Namespace},
		Data:       map[string][]byte{"admin-token": []byte(federatedBootstrapRemoteToken)},
	}
	objects := append([]client.Object{cluster, candidate, tokenSecret}, extra...)
	kubeClient := fake.NewClientBuilder().WithScheme(federatedBootstrapScheme(t)).WithObjects(objects...).Build()
	return &GarageClusterReconciler{
		Client:    kubeClient,
		APIReader: kubeClient,
		// The first local Garage process does not exist yet, so the local Admin
		// API cannot serve the committed layout.
		nodeLocalPoolLayoutGetter: func(context.Context, *garagev1beta2.GarageCluster) (*garage.ClusterLayout, error) {
			return nil, errors.New("dial tcp 10.4.196.83:3903: connect: connection refused")
		},
	}
}

func TestFederatedNodeLocalPoolBootstrapUsesRemoteLayoutForHeadroom(t *testing.T) {
	t.Parallel()

	t.Run("remote layout with headroom admits the first activation", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(254))
		cluster := federatedBootstrapCluster(remote.server.URL)
		reconciler := federatedBootstrapReconciler(t, cluster)

		if err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		); err != nil {
			t.Fatalf("first federated activation rejected despite remote headroom: %v", err)
		}
		if got := remote.calls.Load(); got != 1 {
			t.Fatalf("remote layout reads = %d, want exactly 1", got)
		}
		if got := remote.wrongBearers.Load(); got != 0 {
			t.Fatalf("remote saw %d requests without the remote site's admin token", got)
		}
	})

	t.Run("full remote layout still enforces Garage's hard maximum", func(t *testing.T) {
		t.Parallel()
		// Proves the decision uses the real remote layout rather than inferring
		// an empty one the way a standalone bootstrap may.
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(256))
		cluster := federatedBootstrapCluster(remote.server.URL)
		reconciler := federatedBootstrapReconciler(t, cluster)

		err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		)
		if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) || !strings.Contains(err.Error(), "hard maximum") {
			t.Fatalf("activation into a full remote layout was not rejected at the hard maximum: %v", err)
		}
	})

	t.Run("staged remote additions consume headroom", func(t *testing.T) {
		t.Parallel()
		layout := federatedBootstrapLayout(255)
		capacity := uint64(1)
		layout.StagedRoleChanges = []garage.NodeRoleChange{{
			ID: fmt.Sprintf("%064x", 900), Zone: federatedBootstrapRemoteZone, Capacity: &capacity, Tags: []string{},
		}}
		remote := newFederatedBootstrapRemote(t, layout)
		cluster := federatedBootstrapCluster(remote.server.URL)
		reconciler := federatedBootstrapReconciler(t, cluster)

		err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		)
		// 255 committed + 1 staged addition reaches Garage's hard maximum; only
		// a decision made from the remote layout can produce this message.
		if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) ||
			!strings.Contains(err.Error(), "uncommitted staged additions already contains 256") {
			t.Fatalf("staged remote roles did not consume headroom: %v", err)
		}
	})
}

func TestFederatedNodeLocalPoolBootstrapFailsClosed(t *testing.T) {
	t.Parallel()

	t.Run("unreachable remote keeps the activation refused", func(t *testing.T) {
		t.Parallel()
		// Port 1 (tcpmux) is never served here, so the dial is refused. Closing
		// an httptest server instead raced with the parallel subtests: the
		// kernel could hand its freed port to another subtest's server, which
		// then answered this "unreachable" remote.
		cluster := federatedBootstrapCluster("http://127.0.0.1:1")
		reconciler := federatedBootstrapReconciler(t, cluster)

		err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		)
		if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) {
			t.Fatalf("activation proceeded without any readable layout: %v", err)
		}
		for _, want := range []string{"cannot read the shared Garage layout", "connection refused", `remote cluster "established" layout`} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not report %q", err, want)
			}
		}
	})

	t.Run("missing remote admin token keeps the activation refused", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(1))
		cluster := federatedBootstrapCluster(remote.server.URL)
		cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef = &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "absent"},
			Key:                  "admin-token",
		}
		reconciler := federatedBootstrapReconciler(t, cluster)

		err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		)
		if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) || !strings.Contains(err.Error(), "admin token") {
			t.Fatalf("activation proceeded without the remote site's admin token: %v", err)
		}
		if got := remote.calls.Load(); got != 0 {
			t.Fatalf("remote was called %d times without a token", got)
		}
	})

	t.Run("only a self entry configured keeps the activation refused", func(t *testing.T) {
		t.Parallel()
		cluster := federatedBootstrapCluster("http://unused.invalid:3903")
		cluster.Spec.RemoteClusters = cluster.Spec.RemoteClusters[:1]
		reconciler := federatedBootstrapReconciler(t, cluster)

		err := reconciler.requireNodeLocalPoolActivationHeadroom(
			context.Background(), cluster, testTagLocal, "candidate",
		)
		if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) || !strings.Contains(err.Error(), "no remote cluster") {
			t.Fatalf("self-only federation was treated as a readable shared layout: %v", err)
		}
	})
}

func TestFederatedNodeLocalPoolBootstrapStaysOutOfOtherStates(t *testing.T) {
	t.Parallel()

	existingNode := func(cluster *garagev1beta2.GarageCluster) *garagev1beta1.GarageNode {
		return &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{Name: "already-materialized", Namespace: cluster.Namespace},
			Spec: garagev1beta1.GarageNodeSpec{
				ClusterRef:         garagev1beta1.ClusterReference{Name: cluster.Name},
				Backing:            garagev1beta1.NodeBackingNodeLocalPool,
				NodeLocalPoolName:  testTagLocal,
				KubernetesNodeName: "other-node",
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*garagev1beta2.GarageCluster) []client.Object
	}{
		{
			// Once a local GarageNode exists the local Admin API is the source of
			// truth; an outage there must keep failing closed, not bypass it.
			name: "local GarageNode already exists",
			mutate: func(cluster *garagev1beta2.GarageCluster) []client.Object {
				return []client.Object{existingNode(cluster)}
			},
		},
		{
			name: "default-group replicas are declared",
			mutate: func(cluster *garagev1beta2.GarageCluster) []client.Object {
				cluster.Spec.Storage.Replicas = 3
				return nil
			},
		},
		{
			name: "connectTo management handle",
			mutate: func(cluster *garagev1beta2.GarageCluster) []client.Object {
				cluster.Spec.ConnectTo = &garagev1beta2.ConnectToConfig{AdminAPIEndpoint: "http://edge.invalid:3903"}
				return nil
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(1))
			cluster := federatedBootstrapCluster(remote.server.URL)
			extra := tc.mutate(cluster)
			reconciler := federatedBootstrapReconciler(t, cluster, extra...)

			err := reconciler.requireNodeLocalPoolActivationHeadroom(
				context.Background(), cluster, testTagLocal, "candidate",
			)
			if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) ||
				!strings.Contains(err.Error(), "connection refused") {
				t.Fatalf("expected the original local-layout refusal, got: %v", err)
			}
			if got := remote.calls.Load(); got != 0 {
				t.Fatalf("remote layout was read %d times outside the federated bootstrap state", got)
			}
		})
	}
}
