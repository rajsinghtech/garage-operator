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
	"fmt"
	"regexp"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// MetadataHealthy (#604): a node whose metadata DB is corrupt keeps serving
// S3 through the other nodes' quorum, so nothing in Health, QuorumAtRisk or
// PeerUnreachable changes. The node's own background workers are what fail.
// All of this is read from the ListWorkers("*") response the status pass
// already fetches (observeBlockResyncStatus); no Admin call is added.
//
// Upstream Garage v2.6.0 references:
//   - WorkerInfoResp carries errors, consecutiveErrors and lastError
//     {message, secsAgo} per worker (src/api/admin/api.rs:1386-1400,
//     filled in src/api/admin/worker.rs:94-116).
//   - consecutive_errors grows by one on every failed work() and resets to 0
//     on the next success; a failure throttles the worker 1.5^(n-1) s, capped
//     at ~58 s (src/util/background/worker.rs:184-206).
//   - A local DB failure surfaces as util::Error::Db, displayed "DB error: "
//     (src/util/error.rs:30-31) around db::DbError "database error: "
//     (src/db/lib.rs:48-50) around the engine text, "Sqlite: ..."
//     (src/db/sqlite_adapter.rs:35-39), "LMDB: ..."
//     (src/db/lmdb_adapter.rs:66-70) or "fjall: ..." (src/db/fjall_adapter.rs:40-50).
//     A peer's DB error comes back wrapped as "Remote error: ..."
//     (src/util/error.rs:51-52, src/net/error.rs:31), so it is not this
//     node's DB.
//   - "Metadata snapshot worker" (src/model/snapshot.rs:114-116) reads the
//     whole DB on every snapshot; on failure it does not advance
//     next_snapshot, so it retries and its consecutiveErrors keeps climbing
//     (src/model/snapshot.rs:124-137). It exists only when
//     metadata_auto_snapshot_interval is set (src/model/garage.rs:310-324).
//   - "<table> Merkle" (src/table/merkle.rs:303-305) only reads and writes
//     the local DB (src/table/merkle.rs:83-115).
//   - "<table> sync" (src/table/sync.rs:526-528) returns an error only when
//     too many nodes of a partition failed (src/table/sync.rs:136-148,
//     src/table/sync.rs:537-559), and that quorum error lists each node's
//     error (src/rpc/rpc_helper.rs:754-767, src/util/error.rs:60-61). On a
//     healthy peer of a corrupt node the sync still reaches quorum, so it is
//     the corrupt node itself that reports "DB error" here.
//
// GetNodeStatistics only has counts (table items, queue lengths, resync
// errors; src/api/admin/api.rs:1283-1325) and GetNodeInfo only names the
// db_engine (src/api/admin/api.rs:1227-1228): neither reports DB health.
const (
	// metadataDBErrorThreshold is how many failures in a row naming this
	// node's own DB a worker must report. Ten failures take about 75 s of
	// backoff, which rules out a short "database is locked" burst.
	metadataDBErrorThreshold = 10
	// metadataWorkerErrorThreshold is how many failures in a row any other
	// error must reach on a local-only metadata worker (Merkle updater,
	// snapshot worker): about 11 minutes, so a manual snapshot that holds the
	// snapshot lock ("Cannot acquire lock") does not trip it.
	metadataWorkerErrorThreshold = 20

	metadataSnapshotWorkerName = "Metadata snapshot worker"
	merkleWorkerSuffix         = " Merkle"

	reasonMetadataHealthy        = "NoPersistentErrors"
	reasonMetadataDBErrors       = "DatabaseErrors"
	reasonMetadataWorkerErrors   = "WorkerErrors"
	reasonMetadataNotObserved    = "NotObserved"
	eventReasonMetadataUnhealthy = "MetadataUnhealthy"
	eventReasonMetadataRecovered = "MetadataHealthy"

	maxReportedMetadataNodes = 5
	maxMetadataErrorExcerpt  = 160
)

// remoteErrorPrefix matches the wrappers Garage puts around an error that
// came back from another node: util "Remote error: " and net
// "Remote error (<code>): ".
var remoteErrorPrefix = regexp.MustCompile(`Remote error(?: \([^)]*\))?: $`)

// metadataWorkerFailure is one failing metadata worker on one node.
type metadataWorkerFailure struct {
	worker      string
	consecutive uint64
	dbError     bool
	excerpt     string
}

type metadataNodeFailure struct {
	nodeID   string
	name     string
	failures []metadataWorkerFailure
}

// localDBErrorExcerpt returns the part of a worker error that reports this
// node's own DB ("DB error: ..." not preceded by a Remote error wrapper),
// cut at the end of that error. ok is false when every DB error in the
// message came from another node.
func localDBErrorExcerpt(message string) (string, bool) {
	const marker = "DB error: "
	offset := 0
	for {
		idx := strings.Index(message[offset:], marker)
		if idx < 0 {
			return "", false
		}
		at := offset + idx
		if !remoteErrorPrefix.MatchString(message[:at]) {
			excerpt := message[at:]
			// Inside a quorum error each node's error is a quoted list item.
			if end := strings.IndexAny(excerpt, "\"\n"); end >= 0 {
				excerpt = excerpt[:end]
			}
			return truncateMetadataExcerpt(excerpt), true
		}
		offset = at + len(marker)
	}
}

func truncateMetadataExcerpt(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxMetadataErrorExcerpt {
		return s[:maxMetadataErrorExcerpt] + "..."
	}
	return s
}

func isLocalMetadataWorker(name string) bool {
	return name == metadataSnapshotWorkerName || strings.HasSuffix(name, merkleWorkerSuffix)
}

// failingMetadataWorker classifies one worker. A worker is failing when it
// is still failing now (consecutiveErrors > 0 resets on success) and either
// its last error names this node's own DB, at metadataDBErrorThreshold, or
// it is a local-only metadata worker at metadataWorkerErrorThreshold.
func failingMetadataWorker(w *garage.WorkerInfo) (metadataWorkerFailure, bool) {
	if w.ConsecutiveErrors == 0 || w.LastError == nil {
		return metadataWorkerFailure{}, false
	}
	if excerpt, ok := localDBErrorExcerpt(w.LastError.Message); ok && w.ConsecutiveErrors >= metadataDBErrorThreshold {
		return metadataWorkerFailure{worker: w.Name, consecutive: w.ConsecutiveErrors, dbError: true, excerpt: excerpt}, true
	}
	if isLocalMetadataWorker(w.Name) && w.ConsecutiveErrors >= metadataWorkerErrorThreshold {
		return metadataWorkerFailure{
			worker: w.Name, consecutive: w.ConsecutiveErrors,
			excerpt: truncateMetadataExcerpt(w.LastError.Message),
		}, true
	}
	return metadataWorkerFailure{}, false
}

// metadataNodeFailures returns the nodes with failing metadata workers,
// sorted by display name then node ID, each node's workers sorted by name.
func metadataNodeFailures(workers *garage.ListWorkersResponse, clusterStatus *garage.ClusterStatus) []metadataNodeFailure {
	names := map[string]string{}
	if clusterStatus != nil {
		for i := range clusterStatus.Nodes {
			if h := clusterStatus.Nodes[i].Hostname; h != nil && *h != "" {
				names[clusterStatus.Nodes[i].ID] = *h
			}
		}
	}
	var out []metadataNodeFailure
	for nodeID, list := range workers.Success {
		var failures []metadataWorkerFailure
		for i := range list {
			if f, ok := failingMetadataWorker(&list[i]); ok {
				failures = append(failures, f)
			}
		}
		if len(failures) == 0 {
			continue
		}
		sort.Slice(failures, func(i, j int) bool {
			if failures[i].dbError != failures[j].dbError {
				return failures[i].dbError
			}
			return failures[i].worker < failures[j].worker
		})
		out = append(out, metadataNodeFailure{nodeID: nodeID, name: names[nodeID], failures: failures})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name != out[j].name {
			return out[i].name < out[j].name
		}
		return out[i].nodeID < out[j].nodeID
	})
	return out
}

func metadataNodeLabel(f metadataNodeFailure) string {
	if f.name != "" {
		return fmt.Sprintf("%s (%s)", f.name, shortID(f.nodeID))
	}
	return shortID(f.nodeID)
}

// metadataUnhealthyMessage is deliberately free of counters and ages: it
// must stay byte-identical while the failure persists, or every pass would
// rewrite status and re-emit the Warning event.
func metadataUnhealthyMessage(failures []metadataNodeFailure) string {
	parts := make([]string, 0, len(failures))
	for i, f := range failures {
		if i == maxReportedMetadataNodes {
			parts = append(parts, fmt.Sprintf("and %d more", len(failures)-i))
			break
		}
		first := f.failures[0]
		workers := make([]string, 0, len(f.failures))
		for _, w := range f.failures {
			workers = append(workers, w.worker)
		}
		parts = append(parts, fmt.Sprintf("%s: %s keep failing: %s",
			metadataNodeLabel(f), strings.Join(workers, ", "), first.excerpt))
	}
	noun := "node"
	if len(failures) != 1 {
		noun = "nodes"
	}
	return fmt.Sprintf("Garage metadata workers keep failing on %d %s; %s. A corrupt metadata DB "+
		"(for example \"database disk image is malformed\") needs recovery: see "+
		"docs/operations/troubleshooting.md#a-node-has-a-corrupt-metadata-db",
		len(failures), noun, strings.Join(parts, "; "))
}

// metadataHealthApplies mirrors FullyReplicated: only clusters that own
// storage report it. Edge gateways and connectTo handles leave it to the
// storage owner, which reads the same ListWorkers("*") answer.
func metadataHealthApplies(cluster *garagev1beta2.GarageCluster) bool {
	return cluster.HasStorageTier() && cluster.Spec.ConnectTo == nil
}

// applyMetadataHealthCondition sets MetadataHealthy from this pass's
// ListWorkers response (nil when it was not read). It never touches Ready.
//
//   - False/DatabaseErrors or False/WorkerErrors when any answering node has
//     failing metadata workers; a Warning event is emitted when the condition
//     turns False or its message changes.
//   - True/NoPersistentErrors when every node that can hold data answered
//     and none is failing.
//   - Unknown/NotObserved when ListWorkers was not read or a node that can
//     hold data did not answer. A previous False is kept rather than
//     downgraded: the failure was observed, and a corrupt DB does not heal
//     on its own.
func applyMetadataHealthCondition(
	recorder record.EventRecorder,
	cluster *garagev1beta2.GarageCluster,
	workers *garage.ListWorkersResponse,
	clusterStatus *garage.ClusterStatus,
	ignorableNodeIDs map[string]struct{},
) {
	if !metadataHealthApplies(cluster) {
		meta.RemoveStatusCondition(&cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
		return
	}
	previous := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	var previousCopy *metav1.Condition
	if previous != nil {
		c := *previous
		previousCopy = &c
	}
	set := func(status metav1.ConditionStatus, reason, message string) {
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionMetadataHealthy,
			Status:             status,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: cluster.Generation,
		})
	}
	notObserved := func(message string) {
		if previousCopy != nil && previousCopy.Status == metav1.ConditionFalse {
			return
		}
		set(metav1.ConditionUnknown, reasonMetadataNotObserved, message)
	}

	if workers == nil {
		notObserved("Garage Admin API ListWorkers was not read; metadata worker health cannot be observed")
		return
	}
	if failures := metadataNodeFailures(workers, clusterStatus); len(failures) > 0 {
		reason := reasonMetadataWorkerErrors
		for _, f := range failures {
			if f.failures[0].dbError {
				reason = reasonMetadataDBErrors
				break
			}
		}
		message := metadataUnhealthyMessage(failures)
		set(metav1.ConditionFalse, reason, message)
		if previousCopy == nil || previousCopy.Status != metav1.ConditionFalse || previousCopy.Message != message {
			emitLayoutEvent(recorder, cluster, corev1.EventTypeWarning, eventReasonMetadataUnhealthy, "%s", message)
		}
		return
	}
	var silent []string
	for nodeID := range workers.Error {
		if _, ignorable := ignorableNodeIDs[nodeID]; !ignorable {
			silent = append(silent, shortID(nodeID))
		}
	}
	if len(silent) > 0 {
		sort.Strings(silent)
		notObserved(fmt.Sprintf("Garage nodes did not answer ListWorkers: %s", strings.Join(silent, ", ")))
		return
	}
	set(metav1.ConditionTrue, reasonMetadataHealthy,
		"No Garage node reports persistent table sync, Merkle or metadata snapshot worker errors")
	if previousCopy != nil && previousCopy.Status == metav1.ConditionFalse {
		emitLayoutEvent(recorder, cluster, corev1.EventTypeNormal, eventReasonMetadataRecovered,
			"Garage metadata workers on every node are running without persistent errors again")
	}
}
