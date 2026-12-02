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

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// federatedThreeSiteCluster is a joining site that lists a fresh peer (A)
// before a committed one (B), as when two sites are added to a federation at
// once.
func federatedThreeSiteCluster(freshEndpoint, committedEndpoint string) *garagev1beta2.GarageCluster {
	cluster := federatedBootstrapCluster(freshEndpoint)
	committed := cluster.Spec.RemoteClusters[1]
	committed.Name = "committed"
	committed.Zone = "zone-committed"
	committed.Connection.AdminAPIEndpoint = committedEndpoint
	cluster.Spec.RemoteClusters[1].Name = "fresh"
	cluster.Spec.RemoteClusters = append(cluster.Spec.RemoteClusters, committed)
	return cluster
}

func freshRemoteLayout() *garage.ClusterLayout {
	layout := federatedBootstrapLayout(0)
	layout.Version = 0
	return layout
}

func TestReadFederatedRemoteLayoutPrefersHighestVersion(t *testing.T) {
	t.Parallel()

	t.Run("a fresh peer listed first does not hide a committed one", func(t *testing.T) {
		t.Parallel()
		fresh := newFederatedBootstrapRemote(t, freshRemoteLayout())
		committedLayout := federatedBootstrapLayout(3)
		committedLayout.Version = 5
		committed := newFederatedBootstrapRemote(t, committedLayout)
		cluster := federatedThreeSiteCluster(fresh.server.URL, committed.server.URL)

		layout, name, err := readFederatedRemoteLayout(context.Background(), awaitSharedLayoutClient(t, cluster), cluster)
		if err != nil || layout == nil || layout.Version != 5 || name != "committed" {
			t.Fatalf("read = (%v, %q, %v), want committed v5", layout, name, err)
		}
		if fresh.calls.Load() != 1 || committed.calls.Load() != 1 {
			t.Fatalf("calls fresh=%d committed=%d, want every remote asked once", fresh.calls.Load(), committed.calls.Load())
		}
	})

	t.Run("a failing remote is ignored while another answers", func(t *testing.T) {
		t.Parallel()
		down := newFederatedBootstrapRemote(t, freshRemoteLayout())
		endpoint := down.server.URL
		down.server.Close()
		committedLayout := federatedBootstrapLayout(1)
		committedLayout.Version = 4
		committed := newFederatedBootstrapRemote(t, committedLayout)
		cluster := federatedThreeSiteCluster(endpoint, committed.server.URL)

		layout, name, err := readFederatedRemoteLayout(context.Background(), awaitSharedLayoutClient(t, cluster), cluster)
		if err != nil || layout == nil || layout.Version != 4 || name != "committed" {
			t.Fatalf("read = (%v, %q, %v), want committed v4", layout, name, err)
		}
	})

	t.Run("no answering remote fails closed and names every failure", func(t *testing.T) {
		t.Parallel()
		a := newFederatedBootstrapRemote(t, freshRemoteLayout())
		b := newFederatedBootstrapRemote(t, freshRemoteLayout())
		endpointA, endpointB := a.server.URL, b.server.URL
		a.server.Close()
		b.server.Close()
		cluster := federatedThreeSiteCluster(endpointA, endpointB)

		_, _, err := readFederatedRemoteLayout(context.Background(), awaitSharedLayoutClient(t, cluster), cluster)
		if err == nil {
			t.Fatal("read succeeded with no answering remote")
		}
		for _, want := range []string{`remote cluster "fresh"`, `remote cluster "committed"`} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %s", err, want)
			}
		}
	})
}

func TestAwaitFederatedSharedLayoutAcrossRemotes(t *testing.T) {
	t.Parallel()

	t.Run("fresh peer at v0 and committed peer at v5 block a v0 site", func(t *testing.T) {
		t.Parallel()
		fresh := newFederatedBootstrapRemote(t, freshRemoteLayout())
		committedLayout := federatedBootstrapLayout(2)
		committedLayout.Version = 5
		committed := newFederatedBootstrapRemote(t, committedLayout)
		cluster := federatedThreeSiteCluster(fresh.server.URL, committed.server.URL)

		err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 0})
		if !errors.Is(err, errLayoutMutationPending) {
			t.Fatalf("err = %v, want errLayoutMutationPending", err)
		}
		for _, want := range []string{`remote cluster "committed"`, "layout version 5"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %q", err, want)
			}
		}
	})

	t.Run("site proceeds once its local version has caught up", func(t *testing.T) {
		t.Parallel()
		fresh := newFederatedBootstrapRemote(t, freshRemoteLayout())
		committedLayout := federatedBootstrapLayout(2)
		committedLayout.Version = 5
		committed := newFederatedBootstrapRemote(t, committedLayout)
		cluster := federatedThreeSiteCluster(fresh.server.URL, committed.server.URL)

		if err := awaitFederatedSharedLayout(context.Background(), awaitSharedLayoutClient(t, cluster),
			cluster, &garage.ClusterLayout{Version: 5}); err != nil {
			t.Fatalf("site that received the shared layout was blocked: %v", err)
		}
	})
}

func TestFederatedNodeLocalPoolHeadroomUsesHighestVersionRemote(t *testing.T) {
	t.Parallel()
	// The fresh peer serves an empty v0 layout; only the committed peer's full
	// layout can produce the hard-maximum refusal.
	fresh := newFederatedBootstrapRemote(t, freshRemoteLayout())
	full := federatedBootstrapLayout(256)
	full.Version = 5
	committed := newFederatedBootstrapRemote(t, full)
	cluster := federatedThreeSiteCluster(fresh.server.URL, committed.server.URL)
	reconciler := federatedBootstrapReconciler(t, cluster)

	err := reconciler.requireNodeLocalPoolActivationHeadroom(context.Background(), cluster, testTagLocal, "candidate")
	if !errors.Is(err, errNodeLocalPoolGarageRoleLimit) || !strings.Contains(err.Error(), "hard maximum") {
		t.Fatalf("headroom was not decided from the committed v5 layout: %v", err)
	}
}
