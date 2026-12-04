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
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage table sync lost wake-up (garage v2.6.0).
//
// A node's sync tracker only advances when each table's SyncWorker finishes a
// full sync, and the full sync targets ack_map_min as it was when the sync
// started (sync_partitions, src/table/replication/sharded.rs:75-105 and
// fullcopy.rs:95-110; sync_table_until, src/rpc/layout/manager.rs:115-128).
// A sync that started before every node acknowledged the new version therefore
// completes at the old version, and the worker relies on the layout Notify to
// start another one once ack_map_min advances (check_add_full_sync,
// src/table/sync.rs:489-501). That Notify is fired with notify_waiters()
// (src/rpc/layout/manager.rs:313 and :328), which stores no permit, while the
// worker only waits on it from wait_for_work (src/table/sync.rs:580-597) after
// work() has returned Idle (src/util/background/worker.rs:184-227). A tracker
// update that lands in between is lost, and the sharded tables then sit until
// their 10-minute anti-entropy timer (ANTI_ENTROPY_INTERVAL,
// src/table/replication/sharded.rs:27). Meanwhile the old layout version stays
// Draining and the operator's settled-history gate blocks every layout change.
//
// The signature is exact enough to act on: every node has acknowledged the
// current version (minAck == currentVersion), a node that is up still reports
// sync < currentVersion, and every "<table> sync" worker on that node is Idle
// with an empty queue (so no full sync is running). Garage's "Tables" repair
// queues a full sync on an mpsc channel the worker always drains
// (src/api/admin/repair.rs:41-48, src/table/sync.rs:582-585), so it cannot be
// lost the same way. It covers the bucket, object, version, block_ref and key
// tables; mpu, the counter tables and bucket_alias/admin_token are not in
// that list upstream, so a stall in one of those still waits for the timer.
const (
	// tableSyncStallGrace is how long the signature must persist before the
	// nudge. Trackers gossip in well under a second; this only rules out a
	// worker that has not yet been scheduled after a legitimate notify.
	tableSyncStallGrace = 45 * time.Second
	// tableSyncNudgeInterval caps how often one node is nudged for the same
	// layout version. A Tables repair only queues a full-sync request
	// (src/api/admin/repair.rs:41-48, src/table/sync.rs:90-97) that the worker
	// reads after its current full sync (src/table/sync.rs:580-585); keep it rare.
	tableSyncNudgeInterval = 5 * time.Minute
	// tableSyncMaxNudgesPerVersion bounds the nudges for one node and one
	// layout version. After that the node is left to Garage's own 10-minute
	// anti-entropy timer, which is never worse than no nudge at all.
	tableSyncMaxNudgesPerVersion = 2
	tableSyncWorkerSuffix        = " sync"
	eventReasonTableSyncNudged   = "TableSyncNudged"
)

type tableSyncNudgeState struct {
	version   uint64
	firstSeen time.Time
	lastNudge time.Time
	nudges    int
}

// tableSyncNudger remembers, per GarageCluster and node, since when the
// stall signature has been observed. It is in memory on purpose: after an
// operator restart the grace period simply starts again.
type tableSyncNudger struct {
	mu       sync.Mutex
	clusters map[string]map[string]*tableSyncNudgeState // cluster UID -> node ID
}

var defaultTableSyncNudger = &tableSyncNudger{clusters: map[string]map[string]*tableSyncNudgeState{}}

// stalledTableSyncNodes returns the node IDs that show the lost wake-up
// signature described above, sorted.
func stalledTableSyncNodes(
	history *garage.LayoutHistoryResponse,
	status *garage.ClusterStatus,
	workers *garage.ListWorkersResponse,
) []string {
	if history == nil || status == nil || workers == nil {
		return nil
	}
	if len(history.GetDrainingVersions()) == 0 || len(history.UpdateTrackers) == 0 {
		return nil
	}
	// A full sync started now still targets an older version until every
	// node has acknowledged the current one; nudging before that is useless.
	if history.MinAck < history.CurrentVersion {
		return nil
	}
	up := make(map[string]bool, len(status.Nodes))
	for _, n := range status.Nodes {
		up[n.ID] = n.IsUp
	}
	var stalled []string
	for id, tracker := range history.UpdateTrackers {
		if tracker.Sync >= history.CurrentVersion || !up[id] {
			continue
		}
		if tableSyncWorkersIdle(workers.Success[id]) {
			stalled = append(stalled, id)
		}
	}
	sort.Strings(stalled)
	return stalled
}

// tableSyncWorkersIdle reports whether the node listed at least one table
// sync worker and every one of them is Idle with nothing queued.
func tableSyncWorkersIdle(list []garage.WorkerInfo) bool {
	found := false
	for i := range list {
		w := &list[i]
		if !strings.HasSuffix(w.Name, tableSyncWorkerSuffix) {
			continue
		}
		found = true
		if !w.State.IsIdle() || (w.QueueLength != nil && *w.QueueLength > 0) {
			return false
		}
	}
	return found
}

// due records one status pass's stalled nodes for a cluster and returns
// the ones to nudge now.
//
// The rate limit must survive the repair itself: a Tables repair makes the
// sync workers Busy, so the next pass may not see the signature, and if the
// tracker is held back by a table the repair does not cover (mpu, counters)
// the signature returns as soon as the workers go Idle again. lastNudge and
// the per-version count are therefore kept while a node is merely not stalled
// for a pass; only firstSeen (the grace period) restarts. Entries for an older
// layout version are dropped.
func (n *tableSyncNudger) due(clusterKey string, currentVersion uint64, stalled []string, now time.Time) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	nodes := n.clusters[clusterKey]
	if nodes == nil {
		if len(stalled) == 0 {
			return nil
		}
		nodes = map[string]*tableSyncNudgeState{}
		n.clusters[clusterKey] = nodes
	}
	for id, st := range nodes {
		if st.version != currentVersion {
			delete(nodes, id)
		}
	}
	live := make(map[string]bool, len(stalled))
	var out []string
	for _, id := range stalled {
		live[id] = true
		st := nodes[id]
		if st == nil {
			nodes[id] = &tableSyncNudgeState{version: currentVersion, firstSeen: now}
			continue
		}
		if st.firstSeen.IsZero() {
			st.firstSeen = now
			continue
		}
		if now.Sub(st.firstSeen) < tableSyncStallGrace {
			continue
		}
		if st.nudges >= tableSyncMaxNudgesPerVersion {
			continue
		}
		if !st.lastNudge.IsZero() && now.Sub(st.lastNudge) < tableSyncNudgeInterval {
			continue
		}
		st.lastNudge = now
		st.nudges++
		out = append(out, id)
	}
	for id, st := range nodes {
		if live[id] {
			continue
		}
		st.firstSeen = time.Time{}
		if st.nudges == 0 {
			delete(nodes, id)
		}
	}
	if len(nodes) == 0 {
		delete(n.clusters, clusterKey)
	}
	return out
}

// tableSyncRepairLauncher is the slice of the Garage client the nudge needs.
type tableSyncRepairLauncher interface {
	LaunchRepair(ctx context.Context, nodeID, repairType string) error
}

// nudgeStalledTableSync launches a Garage "Tables" repair on nodes that show
// the lost wake-up signature. It is best effort: failures are logged and the
// next status pass retries after tableSyncNudgeInterval.
func (r *GarageClusterReconciler) nudgeStalledTableSync(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	launcher tableSyncRepairLauncher,
	history *garage.LayoutHistoryResponse,
	status *garage.ClusterStatus,
	workers *garage.ListWorkersResponse,
	now time.Time,
) {
	if launcher == nil || history == nil {
		return
	}
	stalled := stalledTableSyncNodes(history, status, workers)
	due := defaultTableSyncNudger.due(string(cluster.UID)+"/"+cluster.Namespace+"/"+cluster.Name, history.CurrentVersion, stalled, now)
	log := logf.FromContext(ctx)
	for _, id := range due {
		if err := launcher.LaunchRepair(ctx, id, garagev1beta1.RepairTypeTables); err != nil {
			log.Info("Failed to nudge a stalled Garage table sync", "node", shortID(id), "error", err)
			continue
		}
		log.Info("Nudged a stalled Garage table sync with a Tables repair",
			"node", shortID(id), "currentVersion", history.CurrentVersion,
			"sync", history.UpdateTrackers[id].Sync)
		emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeNormal, eventReasonTableSyncNudged,
			"node %s finished its last table sync at layout v%d and its sync workers are idle although every node acknowledged v%d; "+
				"launched a Tables repair to restart the sync (Garage lost the layout-change wake-up)",
			shortID(id), history.UpdateTrackers[id].Sync, history.CurrentVersion)
	}
}
