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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func TestFederatedJoinMustAwaitSharedLayout(t *testing.T) {
	t.Parallel()
	v := func(version uint64) *garage.ClusterLayout { return &garage.ClusterLayout{Version: version} }
	cases := []struct {
		name          string
		local, remote *garage.ClusterLayout
		want          bool
	}{
		{"fresh site joining a committed layout waits", v(0), v(1), true},
		{"fresh site joining a long-lived layout waits", v(0), v(218), true},
		{"sites bootstrapping together share version 0", v(0), v(0), false},
		{"site with its own committed layout is not a join", v(1), v(5), false},
		{"unknown remote layout never blocks", v(0), nil, false},
		{"unknown local layout never blocks", nil, v(3), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := federatedJoinMustAwaitSharedLayout(tc.local, tc.remote); got != tc.want {
				t.Fatalf("federatedJoinMustAwaitSharedLayout = %v, want %v", got, tc.want)
			}
		})
	}
}

func awaitSharedLayoutClient(t *testing.T, cluster *garagev1beta2.GarageCluster) client.Client {
	t.Helper()
	tokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: federatedBootstrapTokenSecret, Namespace: cluster.Namespace},
		Data:       map[string][]byte{"admin-token": []byte(federatedBootstrapRemoteToken)},
	}
	return fake.NewClientBuilder().WithScheme(federatedBootstrapScheme(t)).
		WithObjects(cluster, tokenSecret).Build()
}

func TestAwaitFederatedSharedLayout(t *testing.T) {
	t.Parallel()

	t.Run("version 0 site refuses to commit while the remote has a committed layout", func(t *testing.T) {
		t.Parallel()
		committed := federatedBootstrapLayout(2)
		committed.Version = 3
		remote := newFederatedBootstrapRemote(t, committed)
		cluster := federatedBootstrapCluster(remote.server.URL)

		err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0})
		if !errors.Is(err, errLayoutMutationPending) {
			t.Fatalf("err = %v, want errLayoutMutationPending", err)
		}
		for _, want := range []string{`remote cluster "established"`, "layout version 3"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %q", err, want)
			}
		}
		if got := remote.wrongBearers.Load(); got != 0 {
			t.Fatalf("remote saw %d requests without its admin token", got)
		}
	})

	t.Run("sites bootstrapping together may commit", func(t *testing.T) {
		t.Parallel()
		empty := federatedBootstrapLayout(0)
		empty.Version = 0
		remote := newFederatedBootstrapRemote(t, empty)
		cluster := federatedBootstrapCluster(remote.server.URL)

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0}); err != nil {
			t.Fatalf("shared version-0 bootstrap was blocked: %v", err)
		}
	})

	t.Run("site with a committed layout never asks the remote", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(1))
		cluster := federatedBootstrapCluster(remote.server.URL)

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 4}); err != nil {
			t.Fatalf("established site was blocked: %v", err)
		}
		if got := remote.calls.Load(); got != 0 {
			t.Fatalf("remote was called %d times for an established site", got)
		}
	})

	t.Run("unreachable remote keeps the first site able to bootstrap", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(1))
		endpoint := remote.server.URL
		remote.server.Close()
		cluster := federatedBootstrapCluster(endpoint)

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0}); err != nil {
			t.Fatalf("first site was blocked without evidence of a committed remote layout: %v", err)
		}
	})

	t.Run("edge gateway handles are out of scope", func(t *testing.T) {
		t.Parallel()
		remote := newFederatedBootstrapRemote(t, federatedBootstrapLayout(1))
		cluster := federatedBootstrapCluster(remote.server.URL)
		cluster.Spec.ConnectTo = &garagev1beta2.ConnectToConfig{AdminAPIEndpoint: "http://edge.invalid:3903"}

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0}); err != nil {
			t.Fatalf("connectTo cluster was blocked: %v", err)
		}
		if got := remote.calls.Load(); got != 0 {
			t.Fatalf("remote was called %d times for a connectTo cluster", got)
		}
	})

	t.Run("cluster without remotes is unaffected", func(t *testing.T) {
		t.Parallel()
		cluster := federatedBootstrapCluster("http://unused.invalid:3903")
		cluster.Spec.RemoteClusters = nil

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0}); err != nil {
			t.Fatalf("standalone bootstrap was blocked: %v", err)
		}
	})
}
