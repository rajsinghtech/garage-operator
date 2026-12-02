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
	"strings"
	"sync"
	"time"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// federatedImportDeferral bounds how long a site defers a federated import to
// the peer the tie-break designates. After it, the site imports itself, so a
// peer that never imports (one-directional federation, an operator that is
// down) cannot block the layout forever.
const federatedImportDeferral = 2 * time.Minute

// federatedImportDeferrals records, per GarageCluster and remote, when this
// operator process started deferring a federated import. Process memory is
// enough: after a restart the site simply defers once more, which is safe.
type federatedImportDeferrals struct {
	mu    sync.Mutex
	since map[string]time.Time
}

func (d *federatedImportDeferrals) begin(key string, now time.Time) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.since == nil {
		d.since = make(map[string]time.Time)
	}
	if started, ok := d.since[key]; ok {
		return started
	}
	d.since[key] = now
	return now
}

func (d *federatedImportDeferrals) clear(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.since, key)
}

func federatedImportDeferralKey(cluster *garagev1beta2.GarageCluster, remote garagev1beta2.RemoteClusterConfig) string {
	return cluster.Namespace + "/" + cluster.Name + "/" + remote.Name
}

// remoteSiteClusterUID returns the immutable cluster UID carried by every
// committed role of the remote site's zone, when exactly one is present.
// Roles without a cluster-uid tag (operators that predate the tag) and zones
// holding roles of several GarageClusters yield ok=false.
func remoteSiteClusterUID(layout *garage.ClusterLayout, zone string) (string, bool) {
	if layout == nil || zone == "" {
		return "", false
	}
	uid := ""
	for _, role := range layout.Roles {
		if role.Zone != zone {
			continue
		}
		roleUID := ""
		for _, tag := range role.Tags {
			if strings.HasPrefix(tag, nodeClusterUIDTagPrefix) {
				roleUID = strings.TrimPrefix(tag, nodeClusterUIDTagPrefix)
				break
			}
		}
		if roleUID == "" {
			return "", false
		}
		if uid != "" && uid != roleUID {
			return "", false
		}
		uid = roleUID
	}
	return uid, uid != ""
}

// federatedImportPeerIsImporter reports whether, of two sites that both hold a
// committed layout and import each other, the remote site is the one that
// imports: the site with the lexicographically smaller cluster UID.
//
// Garage applies a layout version against each process's local copy only, so
// two sites that each import the other's roles at the same moment commit two
// different layouts with the same version, and every process reports
// "Inconsistent layout histories" until a later version replaces both. Letting
// exactly one site import removes that race: the other site receives the
// merged layout through Garage's gossip as the next version on top of its own.
//
// The tie-break applies only when both layouts are committed and the remote
// site's UID is known; otherwise today's behavior is kept.
func federatedImportPeerIsImporter(
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
	local, remoteLayout *garage.ClusterLayout,
) bool {
	if cluster == nil || local == nil || remoteLayout == nil ||
		local.Version == 0 || remoteLayout.Version == 0 {
		return false
	}
	localUID := string(cluster.UID)
	remoteUID, ok := remoteSiteClusterUID(remoteLayout, remote.Zone)
	return ok && localUID != "" && remoteUID != localUID && remoteUID < localUID
}

// deferFederatedImportToPeer reports whether this reconcile should leave the
// import to the remote site, starting or continuing a bounded deferral. It
// returns false (import now) once the deferral has lasted
// federatedImportDeferral, and clears any deferral when the tie-break does not
// apply.
func (r *GarageClusterReconciler) deferFederatedImportToPeer(
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
	local, remoteLayout *garage.ClusterLayout,
) (deferred bool, waited time.Duration) {
	key := federatedImportDeferralKey(cluster, remote)
	if !federatedImportPeerIsImporter(cluster, remote, local, remoteLayout) {
		r.importDeferrals.clear(key)
		return false, 0
	}
	now := time.Now()
	if r.federatedImportClock != nil {
		now = r.federatedImportClock()
	}
	waited = now.Sub(r.importDeferrals.begin(key, now))
	return waited < federatedImportDeferral, waited
}
