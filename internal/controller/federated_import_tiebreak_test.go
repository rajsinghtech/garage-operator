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

func TestFederatedImportPeerIsImporter(t *testing.T) {
	t.Parallel()
	committed := &garage.ClusterLayout{Version: 1}
	cases := []struct {
		name         string
		localUID     string
		local        *garage.ClusterLayout
		remoteLayout *garage.ClusterLayout
		want         bool
	}{
		{"lower-UID peer imports for both", tiebreakHighUID, committed, tiebreakRemoteLayout(1, tiebreakLowUID), true},
		{"higher-UID peer leaves the import to this site", tiebreakLowUID, committed, tiebreakRemoteLayout(1, tiebreakHighUID), false},
		{"uncommitted local layout keeps today's behavior", tiebreakHighUID, &garage.ClusterLayout{Version: 0}, tiebreakRemoteLayout(1, tiebreakLowUID), false},
		{"uncommitted remote layout keeps today's behavior", tiebreakHighUID, committed, tiebreakRemoteLayout(0, tiebreakLowUID), false},
		{"unknown remote layout keeps today's behavior", tiebreakHighUID, committed, nil, false},
		{"identical UID is not a peer", tiebreakLowUID, committed, tiebreakRemoteLayout(1, tiebreakLowUID), false},
		{"local cluster without UID keeps today's behavior", "", committed, tiebreakRemoteLayout(1, tiebreakLowUID), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cluster, remote := tiebreakSite(tc.localUID)
			if got := federatedImportPeerIsImporter(cluster, remote, tc.local, tc.remoteLayout); got != tc.want {
				t.Fatalf("federatedImportPeerIsImporter = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDeferFederatedImportToPeerIsBounded(t *testing.T) {
	t.Parallel()
	cluster, remote := tiebreakSite(tiebreakHighUID)
	local := &garage.ClusterLayout{Version: 1}
	remoteLayout := tiebreakRemoteLayout(1, tiebreakLowUID)
	start := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
	now := start
	r := &GarageClusterReconciler{federatedImportClock: func() time.Time { return now }}

	if deferred, waited := r.deferFederatedImportToPeer(cluster, remote, local, remoteLayout); !deferred || waited != 0 {
		t.Fatalf("first call = (%v, %s), want a fresh deferral", deferred, waited)
	}
	now = start.Add(federatedImportDeferral - time.Second)
	if deferred, waited := r.deferFederatedImportToPeer(cluster, remote, local, remoteLayout); !deferred ||
		waited != federatedImportDeferral-time.Second {
		t.Fatalf("within the bound = (%v, %s), want still deferred", deferred, waited)
	}
	now = start.Add(federatedImportDeferral)
	if deferred, _ := r.deferFederatedImportToPeer(cluster, remote, local, remoteLayout); deferred {
		t.Fatal("deferral outlived its bound; a peer that never imports would block this site forever")
	}

	// When the tie-break stops applying, the recorded deferral is cleared, so a
	// later need to defer starts a full new window instead of importing at once.
	if deferred, _ := r.deferFederatedImportToPeer(cluster, remote, local, nil); deferred {
		t.Fatal("deferred without a known remote layout")
	}
	now = start.Add(10 * federatedImportDeferral)
	if deferred, waited := r.deferFederatedImportToPeer(cluster, remote, local, remoteLayout); !deferred || waited != 0 {
		t.Fatalf("after reset = (%v, %s), want a fresh deferral", deferred, waited)
	}

	// Deferrals are per GarageCluster and remote.
	other := remote
	other.Name = "another-peer"
	if deferred, waited := r.deferFederatedImportToPeer(cluster, other, local, remoteLayout); !deferred || waited != 0 {
		t.Fatalf("second remote = (%v, %s), want its own fresh deferral", deferred, waited)
	}
}
