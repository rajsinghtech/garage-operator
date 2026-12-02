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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	tiebreakLocalZone  = "zone-local"
	tiebreakRemoteZone = "zone-remote"
	tiebreakLowUID     = "11111111-aaaa-4aaa-8aaa-000000000001"
	tiebreakHighUID    = "99999999-ffff-4fff-8fff-000000000009"
)

func tiebreakRole(id, zone string, tags ...string) garage.LayoutNodeRole {
	capacity := uint64(1 << 30)
	return garage.LayoutNodeRole{ID: id, Zone: zone, Capacity: &capacity, Tags: tags}
}

func tiebreakSite(uid string) (*garagev1beta2.GarageCluster, garagev1beta2.RemoteClusterConfig) {
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: "garage-system", UID: types.UID(uid)},
		Spec:       garagev1beta2.GarageClusterSpec{Zone: tiebreakLocalZone},
	}
	return cluster, garagev1beta2.RemoteClusterConfig{Name: "peer", Zone: tiebreakRemoteZone}
}

// tiebreakRemoteLayout is the peer site's own committed layout: its roles carry
// its cluster-uid tag.
func tiebreakRemoteLayout(version uint64, remoteUID string) *garage.ClusterLayout {
	return &garage.ClusterLayout{Version: version, Roles: []garage.LayoutNodeRole{
		tiebreakRole("aa01", tiebreakRemoteZone, "cluster:garage/garage-system", nodeClusterUIDTagPrefix+remoteUID, "tier:storage"),
		tiebreakRole("aa02", tiebreakRemoteZone, "cluster:garage/garage-system", nodeClusterUIDTagPrefix+remoteUID, "tier:storage"),
	}}
}

func TestRemoteSiteClusterUID(t *testing.T) {
	t.Parallel()
	uidTag := func(uid string) string { return nodeClusterUIDTagPrefix + uid }
	cases := []struct {
		name    string
		layout  *garage.ClusterLayout
		wantUID string
		wantOK  bool
	}{
		{"one site UID", tiebreakRemoteLayout(3, tiebreakLowUID), tiebreakLowUID, true},
		{"roles of other zones are ignored", &garage.ClusterLayout{Roles: []garage.LayoutNodeRole{
			tiebreakRole("aa01", tiebreakRemoteZone, uidTag(tiebreakLowUID)),
			tiebreakRole("bb01", tiebreakLocalZone, uidTag(tiebreakHighUID)),
		}}, tiebreakLowUID, true},
		{"two GarageClusters in one zone are ambiguous", &garage.ClusterLayout{Roles: []garage.LayoutNodeRole{
			tiebreakRole("aa01", tiebreakRemoteZone, uidTag(tiebreakLowUID)),
			tiebreakRole("aa02", tiebreakRemoteZone, uidTag(tiebreakHighUID)),
		}}, "", false},
		{"an untagged role makes the site unknown", &garage.ClusterLayout{Roles: []garage.LayoutNodeRole{
			tiebreakRole("aa01", tiebreakRemoteZone, uidTag(tiebreakLowUID)),
			tiebreakRole("aa02", tiebreakRemoteZone, "cluster:garage/garage-system"),
		}}, "", false},
		{"no role in the zone", &garage.ClusterLayout{Roles: []garage.LayoutNodeRole{
			tiebreakRole("bb01", tiebreakLocalZone, uidTag(tiebreakHighUID)),
		}}, "", false},
		{"nil layout", nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			uid, ok := remoteSiteClusterUID(tc.layout, tiebreakRemoteZone)
			if uid != tc.wantUID || ok != tc.wantOK {
				t.Fatalf("remoteSiteClusterUID = (%q, %v), want (%q, %v)", uid, ok, tc.wantUID, tc.wantOK)
			}
		})
	}
}

// tiebreakPeer is one configured remote site serving its own committed layout
// in its own zone.
func tiebreakPeer(name, zone string, version uint64, uid string) federatedRemoteLayout {
	return federatedRemoteLayout{
		remote: garagev1beta2.RemoteClusterConfig{Name: name, Zone: zone},
		layout: &garage.ClusterLayout{Version: version, Roles: []garage.LayoutNodeRole{
			tiebreakRole(name+"01", zone, "cluster:garage/garage-system", nodeClusterUIDTagPrefix+uid, "tier:storage"),
		}},
	}
}

func TestFederatedImportDesignatedImporter(t *testing.T) {
	t.Parallel()
	const (
		uidA = "aaaaaaaa-0000-4000-8000-000000000001"
		uidB = "bbbbbbbb-0000-4000-8000-000000000002"
		uidC = "cccccccc-0000-4000-8000-000000000003"
	)
	v := func(version uint64) *garage.ClusterLayout { return &garage.ClusterLayout{Version: version} }
	untagged := federatedRemoteLayout{
		remote: garagev1beta2.RemoteClusterConfig{Name: "legacy", Zone: "zone-legacy"},
		layout: &garage.ClusterLayout{Version: 9, Roles: []garage.LayoutNodeRole{
			tiebreakRole("ll01", "zone-legacy", "cluster:garage/garage-system"),
		}},
	}
	mixed := federatedRemoteLayout{
		remote: garagev1beta2.RemoteClusterConfig{Name: "mixed", Zone: "zone-mixed"},
		layout: &garage.ClusterLayout{Version: 9, Roles: []garage.LayoutNodeRole{
			tiebreakRole("mm01", "zone-mixed", nodeClusterUIDTagPrefix+uidA),
			tiebreakRole("mm02", "zone-mixed", nodeClusterUIDTagPrefix+uidB),
		}},
	}
	cases := []struct {
		name     string
		localUID string
		local    *garage.ClusterLayout
		peers    []federatedRemoteLayout
		want     string // "" = this site imports
	}{
		// Two sites, equal versions: the smaller UID imports.
		{"two sites equal version, peer has smaller UID", uidB, v(1), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA)}, "a"},
		{"two sites equal version, this site has smaller UID", uidA, v(1), []federatedRemoteLayout{tiebreakPeer("b", "zone-b", 1, uidB)}, ""},
		// Two sites, unequal versions: the higher version imports whatever the UIDs.
		{"smaller-UID site at v1 defers to v3 site", uidA, v(1), []federatedRemoteLayout{tiebreakPeer("b", "zone-b", 3, uidB)}, "b"},
		{"larger-UID site at v3 imports", uidB, v(3), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA)}, ""},
		// Three sites, equal versions: only the globally smallest UID imports.
		{"three sites: A imports", uidA, v(1), []federatedRemoteLayout{tiebreakPeer("b", "zone-b", 1, uidB), tiebreakPeer("c", "zone-c", 1, uidC)}, ""},
		{"three sites: B defers to A, not only to C", uidB, v(1), []federatedRemoteLayout{tiebreakPeer("c", "zone-c", 1, uidC), tiebreakPeer("a", "zone-a", 1, uidA)}, "a"},
		{"three sites: C defers to A", uidC, v(1), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA), tiebreakPeer("b", "zone-b", 1, uidB)}, "a"},
		// Three sites, unequal versions: the highest version imports.
		{"three sites: highest version imports", uidC, v(4), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA), tiebreakPeer("b", "zone-b", 2, uidB)}, ""},
		{"three sites: A defers to highest version B", uidA, v(1), []federatedRemoteLayout{tiebreakPeer("b", "zone-b", 4, uidB), tiebreakPeer("c", "zone-c", 2, uidC)}, "b"},
		{"three sites: version tie between peers goes to smaller UID", uidC, v(1), []federatedRemoteLayout{tiebreakPeer("b", "zone-b", 5, uidB), tiebreakPeer("a", "zone-a", 5, uidA)}, "a"},
		// Fallbacks: nothing that cannot be ranked is ever designated.
		{"untagged remote is ignored", uidB, v(1), []federatedRemoteLayout{untagged}, ""},
		{"mixed-UID remote is ignored", uidB, v(1), []federatedRemoteLayout{mixed}, ""},
		{"unreachable remote (absent) leaves this site importing", uidB, v(1), nil, ""},
		{"uncommitted remote is ignored", uidB, v(1), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 0, uidA)}, ""},
		{"nil remote layout is ignored", uidB, v(1), []federatedRemoteLayout{{remote: garagev1beta2.RemoteClusterConfig{Name: "a", Zone: "zone-a"}}}, ""},
		{"identical UID is not a peer", uidA, v(1), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 3, uidA)}, ""},
		{"uncommitted local layout keeps today's behavior", uidB, v(0), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA)}, ""},
		{"local cluster without UID keeps today's behavior", "", v(1), []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, uidA)}, ""},
		{"ranked remote still wins next to unrankable ones", uidC, v(1), []federatedRemoteLayout{untagged, mixed, tiebreakPeer("a", "zone-a", 1, uidA)}, "a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cluster, _ := tiebreakSite(tc.localUID)
			got, ok := federatedImportDesignatedImporter(cluster, tc.local, tc.peers)
			if (tc.want == "") != !ok || (ok && got.Name != tc.want) {
				t.Fatalf("federatedImportDesignatedImporter = (%q, %v), want %q", got.Name, ok, tc.want)
			}
		})
	}
}

func TestDeferFederatedImportToPeerIsBounded(t *testing.T) {
	t.Parallel()
	cluster, remote := tiebreakSite(tiebreakHighUID)
	local := &garage.ClusterLayout{Version: 1}
	peers := []federatedRemoteLayout{{remote: remote, layout: tiebreakRemoteLayout(1, tiebreakLowUID)}}
	start := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
	now := start
	r := &GarageClusterReconciler{federatedImportClock: func() time.Time { return now }}

	if deferred, waited, importer := r.deferFederatedImportToPeer(cluster, remote, local, peers); !deferred || waited != 0 || importer != remote.Name {
		t.Fatalf("first call = (%v, %s, %q), want a fresh deferral to %q", deferred, waited, importer, remote.Name)
	}
	now = start.Add(federatedImportDeferral - time.Second)
	if deferred, waited, _ := r.deferFederatedImportToPeer(cluster, remote, local, peers); !deferred ||
		waited != federatedImportDeferral-time.Second {
		t.Fatalf("within the bound = (%v, %s), want still deferred", deferred, waited)
	}
	now = start.Add(federatedImportDeferral)
	if deferred, _, _ := r.deferFederatedImportToPeer(cluster, remote, local, peers); deferred {
		t.Fatal("deferral outlived its bound; a peer that never imports would block this site forever")
	}

	// When the tie-break stops applying, the recorded deferral is cleared, so a
	// later need to defer starts a full new window instead of importing at once.
	if deferred, _, _ := r.deferFederatedImportToPeer(cluster, remote, local, nil); deferred {
		t.Fatal("deferred without a known remote layout")
	}
	now = start.Add(10 * federatedImportDeferral)
	if deferred, waited, _ := r.deferFederatedImportToPeer(cluster, remote, local, peers); !deferred || waited != 0 {
		t.Fatalf("after reset = (%v, %s), want a fresh deferral", deferred, waited)
	}

	// Deferrals are per GarageCluster and remote.
	other := remote
	other.Name = "another-peer"
	if deferred, waited, _ := r.deferFederatedImportToPeer(cluster, other, local, peers); !deferred || waited != 0 {
		t.Fatalf("second remote = (%v, %s), want its own fresh deferral", deferred, waited)
	}

	// A higher local version makes this site the importer and clears its deferral.
	if deferred, _, _ := r.deferFederatedImportToPeer(cluster, other, &garage.ClusterLayout{Version: 2}, peers); deferred {
		t.Fatal("a site holding the highest layout version deferred its import")
	}
}

func TestHighestFederatedRemoteLayout(t *testing.T) {
	t.Parallel()
	if _, ok := highestFederatedRemoteLayout(nil); ok {
		t.Fatal("no served layout reported a highest one")
	}
	served := []federatedRemoteLayout{
		tiebreakPeer("fresh", "zone-a", 0, tiebreakLowUID),
		tiebreakPeer("committed", "zone-b", 5, tiebreakHighUID),
		tiebreakPeer("also-five", "zone-c", 5, tiebreakLowUID),
		{remote: garagev1beta2.RemoteClusterConfig{Name: "nil"}},
	}
	best, ok := highestFederatedRemoteLayout(served)
	if !ok || best.remote.Name != "committed" {
		t.Fatalf("highest = (%q, %v), want the first v5 remote", best.remote.Name, ok)
	}
}

func TestWithFreshRemoteLayout(t *testing.T) {
	t.Parallel()
	cached := []federatedRemoteLayout{tiebreakPeer("a", "zone-a", 1, tiebreakLowUID), tiebreakPeer("b", "zone-b", 1, tiebreakHighUID)}
	fresh := &garage.ClusterLayout{Version: 7}
	out := withFreshRemoteLayout(cached, cached[0].remote, fresh)
	if len(out) != 2 || out[0].remote.Name != "b" || out[1].layout != fresh {
		t.Fatalf("fresh read did not replace the cached entry: %+v", out)
	}
	if out := withFreshRemoteLayout(cached, cached[0].remote, nil); len(out) != 1 || out[0].remote.Name != "b" {
		t.Fatalf("an unread remote kept a stale cached layout: %+v", out)
	}
}
