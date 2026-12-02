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

// federatedImportDesignatedImporter picks, among this site and every remote
// site that serves a committed layout, the one site that imports for all of
// them: the highest layout version, and of equal versions the lexicographically
// smallest GarageCluster UID. It returns that remote and true when a remote is
// the importer, and false when this site imports (or the tie-break cannot be
// decided safely, which keeps the behavior from before the tie-break).
//
// Garage applies a layout version against each process's local copy only, so
// two sites that import at the same moment commit two different layouts with
// the same version, and every process reports "Inconsistent layout histories"
// until a later version replaces both. With exactly one importer, the others
// receive its merged layout through Garage's gossip: LayoutHistory::merge
// appends a version equal to current+1 or, when the incoming history no longer
// stores anything that old, replaces the local history. The importer must hold
// the highest version: a lower-version importer's merged layout would collide
// with versions the others already hold, and it would adopt their newer layout,
// which lacks its own roles.
//
// The decision is total across all configured remotes, not pairwise: with three
// committed sites a pairwise rule lets two sites import at once.
//
// This site takes part only when its layout is committed and its UID is known.
// A remote takes part only when it served a committed layout whose roles in its
// configured zone carry exactly one cluster-uid; unreachable, untagged, and
// mixed-UID remotes are ignored, so they can never be designated (and never
// block this site).
func federatedImportDesignatedImporter(
	cluster *garagev1beta2.GarageCluster,
	local *garage.ClusterLayout,
	peers []federatedRemoteLayout,
) (garagev1beta2.RemoteClusterConfig, bool) {
	if cluster == nil || local == nil || local.Version == 0 || cluster.UID == "" {
		return garagev1beta2.RemoteClusterConfig{}, false
	}
	localUID := string(cluster.UID)
	bestVersion, bestUID := local.Version, localUID
	var best garagev1beta2.RemoteClusterConfig
	remoteBest := false
	for _, peer := range peers {
		if peer.layout == nil || peer.layout.Version == 0 {
			continue
		}
		uid, ok := remoteSiteClusterUID(peer.layout, peer.remote.Zone)
		if !ok || uid == localUID {
			continue
		}
		version := peer.layout.Version
		if version > bestVersion || (version == bestVersion && uid < bestUID) {
			bestVersion, bestUID = version, uid
			best, remoteBest = peer.remote, true
		}
	}
	return best, remoteBest
}

// deferFederatedImportToPeer reports whether this reconcile should leave the
// import from remote to the designated importer, starting or continuing a
// bounded deferral. It returns false (import now) once the deferral has lasted
// federatedImportDeferral, and clears any deferral when this site is the
// importer or the tie-break does not apply.
func (r *GarageClusterReconciler) deferFederatedImportToPeer(
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
	local *garage.ClusterLayout,
	peers []federatedRemoteLayout,
) (deferred bool, waited time.Duration, importer string) {
	key := federatedImportDeferralKey(cluster, remote)
	designated, ok := federatedImportDesignatedImporter(cluster, local, peers)
	if !ok {
		r.importDeferrals.clear(key)
		return false, 0, ""
	}
	now := time.Now()
	if r.federatedImportClock != nil {
		now = r.federatedImportClock()
	}
	waited = now.Sub(r.importDeferrals.begin(key, now))
	return waited < federatedImportDeferral, waited, designated.Name
}
