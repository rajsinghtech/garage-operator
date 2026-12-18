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
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func readBlockResyncObservation(ctx context.Context, garageClient *garage.Client) (*blockResyncObservation, error) {
	history, err := garageClient.GetClusterLayoutHistory(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading Garage layout history before storage-drain proof: %w", err)
	}
	if err := requireSettledLayoutHistoryResponse(history); err != nil {
		return nil, err
	}
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading Garage layout before storage-drain proof: %w", err)
	}
	status, err := garageClient.GetClusterStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading Garage cluster status before storage-drain proof: %w", err)
	}
	// Error counts come from the block resync workers' persistentErrors, the
	// same records ListBlockErrors would list. Listing them by hash on every
	// drain pass runs for minutes on a large error set and slows the resync
	// drain this proof waits for (#604).
	workers, err := listWorkersWithBackoff(ctx, garageClient)
	if err != nil {
		return nil, fmt.Errorf("reading Garage background workers before storage-drain proof: %w", err)
	}
	return blockResyncObservationFromResponses(history, layout, status, workers)
}

func blockResyncObservationFromResponses(
	history *garage.LayoutHistoryResponse,
	layout *garage.ClusterLayout,
	status *garage.ClusterStatus,
	workers *garage.ListWorkersResponse,
) (*blockResyncObservation, error) {
	if history == nil || layout == nil || status == nil || workers == nil {
		return nil, fmt.Errorf("garage returned incomplete layout, status, or worker evidence")
	}
	if err := requireSettledLayoutHistoryResponse(history); err != nil {
		return nil, err
	}
	if len(layout.StagedRoleChanges) > 0 || layout.StagedParameters != nil {
		return nil, fmt.Errorf("%w: Garage's global staging area is not empty during storage-drain proof", errLayoutMutationPending)
	}
	if layout.Version != history.CurrentVersion || status.LayoutVersion != history.CurrentVersion {
		return nil, fmt.Errorf(
			"garage layout snapshots disagree while proving block migration (history=%d layout=%d status=%d)",
			history.CurrentVersion, layout.Version, status.LayoutVersion,
		)
	}

	currentRoleNodeIDs := make([]string, 0, len(layout.Roles))
	storageNodeIDs := make([]string, 0, len(layout.Roles))
	currentRoleTags := make(map[string][]string, len(layout.Roles))
	for i := range layout.Roles {
		role := &layout.Roles[i]
		currentRoleNodeIDs = append(currentRoleNodeIDs, role.ID)
		currentRoleTags[role.ID] = append([]string(nil), role.Tags...)
		if role.Capacity != nil && *role.Capacity > 0 {
			storageNodeIDs = append(storageNodeIDs, role.ID)
		}
	}
	currentRoleNodeIDs = normalizedNodeIDs(currentRoleNodeIDs)
	storageNodeIDs = normalizedNodeIDs(storageNodeIDs)
	if len(storageNodeIDs) == 0 {
		return nil, fmt.Errorf("garage reports no current positive-capacity storage roles to receive object blocks")
	}
	statusStorageNodeIDs := make([]string, 0, len(status.Nodes))
	for i := range status.Nodes {
		node := &status.Nodes[i]
		if node.Role != nil && node.Role.Capacity != nil && *node.Role.Capacity > 0 {
			statusStorageNodeIDs = append(statusStorageNodeIDs, node.ID)
		}
	}
	statusStorageNodeIDs = normalizedNodeIDs(statusStorageNodeIDs)
	if !reflect.DeepEqual(statusStorageNodeIDs, storageNodeIDs) {
		return nil, fmt.Errorf("garage layout and status disagree on current storage membership")
	}

	observedNodes := make(map[string]blockResyncNodeObservation, len(status.Nodes))
	for i := range status.Nodes {
		node := &status.Nodes[i]
		evidence := observedNodes[node.ID]
		evidence.IsUp = node.IsUp
		observedNodes[node.ID] = evidence
	}
	for nodeID, nodeWorkers := range workers.Success {
		evidence := observedNodes[nodeID]
		evidence.WorkersObserved = true
		evidence.Workers = append([]garage.WorkerInfo(nil), nodeWorkers...)
		var resyncQueue, deferredQueue, persistentErrors uint64
		for i := range nodeWorkers {
			worker := &nodeWorkers[i]
			if worker.Name == blockResyncDeferredWorkerName {
				if worker.QueueLength != nil {
					deferredQueue += *worker.QueueLength
				}
				continue
			}
			if !isBlockResyncWorkerName(worker.Name) ||
				worker.QueueLength == nil || worker.PersistentErrors == nil {
				continue
			}
			if *worker.QueueLength > resyncQueue {
				resyncQueue = *worker.QueueLength
			}
			evidence.BlockErrorsObserved = true
			if *worker.PersistentErrors > persistentErrors {
				persistentErrors = *worker.PersistentErrors
			}
		}
		evidence.QueueLength = resyncQueue + deferredQueue
		evidence.ErrorCount += persistentErrors
		observedNodes[nodeID] = evidence
	}
	for nodeID, message := range workers.Error {
		evidence := observedNodes[nodeID]
		evidence.WorkersError = message
		observedNodes[nodeID] = evidence
	}

	observation := &blockResyncObservation{
		LayoutVersion:         history.CurrentVersion,
		CurrentRoleNodeIDs:    currentRoleNodeIDs,
		CurrentRoleTags:       currentRoleTags,
		CurrentStorageNodeIDs: storageNodeIDs,
		VerificationNodeIDs:   append([]string(nil), storageNodeIDs...),
		Nodes:                 observedNodes,
	}
	for _, nodeID := range storageNodeIDs {
		evidence := observation.Nodes[nodeID]
		if evidence.WorkersError != "" {
			return nil, fmt.Errorf("current storage node %s did not return worker state: %s", shortID(nodeID), evidence.WorkersError)
		}
		if !evidence.WorkersObserved {
			return nil, fmt.Errorf("current storage node %s is missing from Garage's ListWorkers response", shortID(nodeID))
		}
		if !evidence.BlockErrorsObserved {
			return nil, fmt.Errorf("current storage node %s reported no block resync persistent-error count", shortID(nodeID))
		}
		observation.QueueLength += evidence.QueueLength
		observation.ErrorCount += evidence.ErrorCount
	}
	return observation, nil
}

// scopeBlockResyncObservation binds the proof to both sides of the transfer:
// every current positive-capacity destination and every removed-but-live
// source. Garage's `node=*` Admin API includes processes that are either in the
// layout or currently up, so a source remains addressable after Apply while it
// scans its local blocks and pushes unique data to the new assignment.
func scopeBlockResyncObservation(
	proof *blockResyncProof,
	observation *blockResyncObservation,
) (*blockResyncObservation, error) {
	if proof == nil || observation == nil {
		return nil, fmt.Errorf("storage-drain proof or Garage observation is missing")
	}
	for _, nodeID := range normalizedNodeIDs(proof.UnavailableSourceNodeIDs) {
		if evidence, found := observation.Nodes[nodeID]; found && evidence.IsUp {
			return nil, fmt.Errorf(
				"acknowledged unavailable source %s is up again; discarded destination-only proof until the exact source is stopped or the drain is recovered manually",
				shortID(nodeID),
			)
		}
	}
	verificationNodeIDs := normalizedNodeIDs(append(
		append([]string(nil), observation.CurrentStorageNodeIDs...),
		storageDrainLiveSourceNodeIDs(proof)...,
	))
	if len(verificationNodeIDs) == 0 {
		return nil, fmt.Errorf("garage reports no source or destination process for storage-drain verification")
	}

	scoped := *observation
	scoped.VerificationNodeIDs = verificationNodeIDs
	scoped.QueueLength = 0
	scoped.ErrorCount = 0
	for _, nodeID := range verificationNodeIDs {
		evidence, found := observation.Nodes[nodeID]
		if !found {
			return nil, fmt.Errorf("verification node %s is missing from Garage cluster status and Admin API evidence", shortID(nodeID))
		}
		if !evidence.IsUp {
			return nil, fmt.Errorf("verification node %s is not up; a removed source must remain live until its local blocks have been offloaded", shortID(nodeID))
		}
		if evidence.WorkersError != "" {
			return nil, fmt.Errorf("verification node %s did not return worker state: %s", shortID(nodeID), evidence.WorkersError)
		}
		if !evidence.WorkersObserved {
			return nil, fmt.Errorf("verification node %s is missing from Garage's ListWorkers response", shortID(nodeID))
		}
		if !evidence.BlockErrorsObserved {
			return nil, fmt.Errorf("verification node %s reported no block resync persistent-error count", shortID(nodeID))
		}
		scoped.QueueLength += evidence.QueueLength
		scoped.ErrorCount += evidence.ErrorCount
	}
	return &scoped, nil
}

func maxWorkerID(workers []garage.WorkerInfo) uint64 {
	var maximum uint64
	for i := range workers {
		if workers[i].ID > maximum {
			maximum = workers[i].ID
		}
	}
	return maximum
}

func isBlockResyncWorkerName(name string) bool {
	ordinal, found := strings.CutPrefix(name, "Block resync worker #")
	if !found || ordinal == "" {
		return false
	}
	_, err := strconv.ParseUint(ordinal, 10, 64)
	return err == nil
}

// isBlockResyncDeferredWorkerPending reports whether Garage's deferred resync
// queue worker (src/block/resync_queue.rs:374-385) is still flushing or holds
// buffered hashes not yet visible in ResyncWorker.QueueLength.
func isBlockResyncDeferredWorkerPending(worker *garage.WorkerInfo) bool {
	if worker.Name != blockResyncDeferredWorkerName {
		return false
	}
	return !worker.State.IsIdle() || (worker.QueueLength != nil && *worker.QueueLength > 0)
}

func blockRepairWorker(workers []garage.WorkerInfo, id uint64) *garage.WorkerInfo {
	for i := range workers {
		if workers[i].ID == id && workers[i].Name == blockRepairWorkerName {
			return &workers[i]
		}
	}
	return nil
}

func newestBlockRepairWorkerAfter(workers []garage.WorkerInfo, baseline uint64) *garage.WorkerInfo {
	var newest *garage.WorkerInfo
	for i := range workers {
		worker := &workers[i]
		if worker.Name != blockRepairWorkerName || worker.ID <= baseline {
			continue
		}
		if newest == nil || worker.ID > newest.ID {
			newest = worker
		}
	}
	return newest
}

func newBlockResyncSnapshotProof(
	previous *blockResyncProof,
	observation *blockResyncObservation,
	requiresEmptyQueue bool,
) *blockResyncProof {
	next := &blockResyncProof{
		Actor:                    previous.Actor,
		TransactionID:            previous.TransactionID,
		TargetHash:               previous.TargetHash,
		StartedAt:                previous.StartedAt,
		RoleRemovalNodeIDs:       append([]string(nil), previous.RoleRemovalNodeIDs...),
		RemovedStorageNodeIDs:    append([]string(nil), previous.RemovedStorageNodeIDs...),
		UnavailableSourceNodeIDs: append([]string(nil), previous.UnavailableSourceNodeIDs...),
		LayoutVersion:            observation.LayoutVersion,
		VerificationNodeIDs:      append([]string(nil), observation.VerificationNodeIDs...),
		ManagedPodUIDs:           copyStringMap(previous.ManagedPodUIDs),
		RepairBaselines:          make(map[string]uint64, len(observation.VerificationNodeIDs)),
		RepairWorkerIDs:          make(map[string]uint64, len(observation.VerificationNodeIDs)),
		QueueLength:              observation.QueueLength,
		ErrorCount:               observation.ErrorCount,
		RequiresEmptyQueue:       requiresEmptyQueue,
	}
	for _, nodeID := range observation.VerificationNodeIDs {
		next.RepairBaselines[nodeID] = maxWorkerID(observation.Nodes[nodeID].Workers)
	}
	return next
}

// evaluateBlockResyncProgress is side-effect free. The caller persists Proof
// before launching any requested repair, closing the crash window between the
// worker-ID baseline and the external Admin API action.
func evaluateBlockResyncProgress(
	previous *blockResyncProof,
	observation *blockResyncObservation,
	now time.Time,
	quietPeriod time.Duration,
	requiresEmptyQueue bool,
) blockResyncDecision {
	if previous == nil {
		return blockResyncDecision{Message: "no durable storage-drain transaction exists"}
	}
	if previous.TargetHash != storageDrainProofTargetHash(previous) {
		return blockResyncDecision{Proof: resetBlockResyncEvidence(previous), Message: "storage-drain target hash is inconsistent"}
	}
	currentRoles := make(map[string]struct{}, len(observation.CurrentRoleNodeIDs))
	for _, nodeID := range observation.CurrentRoleNodeIDs {
		currentRoles[nodeID] = struct{}{}
	}
	for _, removedNodeID := range previous.RoleRemovalNodeIDs {
		if _, present := currentRoles[removedNodeID]; present {
			return blockResyncDecision{
				Proof: resetBlockResyncEvidence(previous),
				Message: fmt.Sprintf(
					"recorded removal target %s is present in the current Garage layout; it must be removed again before proof can continue",
					shortID(removedNodeID),
				),
			}
		}
	}
	snapshotChanges := make([]string, 0, 4)
	if previous.LayoutVersion != observation.LayoutVersion {
		snapshotChanges = append(snapshotChanges, fmt.Sprintf(
			"layout version changed from %d to %d", previous.LayoutVersion, observation.LayoutVersion,
		))
	}
	if !reflect.DeepEqual(previous.VerificationNodeIDs, observation.VerificationNodeIDs) {
		snapshotChanges = append(snapshotChanges, fmt.Sprintf(
			"verification membership changed from %v to %v",
			shortNodeIDs(previous.VerificationNodeIDs), shortNodeIDs(observation.VerificationNodeIDs),
		))
	}
	if len(previous.RepairBaselines) != len(observation.VerificationNodeIDs) {
		snapshotChanges = append(snapshotChanges, fmt.Sprintf(
			"repair-baseline cardinality changed from %d to %d",
			len(previous.RepairBaselines), len(observation.VerificationNodeIDs),
		))
	}
	if previous.RequiresEmptyQueue != requiresEmptyQueue {
		snapshotChanges = append(snapshotChanges, fmt.Sprintf(
			"queue-bound mode changed from %t to %t", previous.RequiresEmptyQueue, requiresEmptyQueue,
		))
	}
	if len(snapshotChanges) > 0 {
		return blockResyncDecision{
			Proof: newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
			Message: fmt.Sprintf(
				"recorded pre-Blocks-repair worker baselines for Garage layout version %d after %s",
				observation.LayoutVersion, strings.Join(snapshotChanges, "; "),
			),
		}
	}

	next := copyBlockResyncProof(previous)
	next.QueueLength = observation.QueueLength
	next.ErrorCount = observation.ErrorCount
	next.RequiresEmptyQueue = requiresEmptyQueue

	if next.RepairWorkerIDs == nil {
		next.RepairWorkerIDs = make(map[string]uint64, len(observation.VerificationNodeIDs))
	}

	adoptedWorker := false
	launchNodeIDs := make([]string, 0)
	for _, nodeID := range observation.VerificationNodeIDs {
		nodeWorkers := observation.Nodes[nodeID].Workers
		baseline, found := previous.RepairBaselines[nodeID]
		if !found {
			return blockResyncDecision{Proof: newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue), Message: "verification membership changed while recording block-repair baselines"}
		}
		workerID, recorded := previous.RepairWorkerIDs[nodeID]
		if !recorded {
			if currentMaximum := maxWorkerID(nodeWorkers); currentMaximum < baseline {
				return blockResyncDecision{
					Proof:   newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
					Message: fmt.Sprintf("verification node %s restarted before its repair worker was recorded; refreshing worker-ID baselines", shortID(nodeID)),
				}
			}
			if worker := newestBlockRepairWorkerAfter(nodeWorkers, baseline); worker != nil {
				next.RepairWorkerIDs[nodeID] = worker.ID
				adoptedWorker = true
				continue
			}
			launchNodeIDs = append(launchNodeIDs, nodeID)
			continue
		}

		worker := blockRepairWorker(nodeWorkers, workerID)
		if worker == nil {
			return blockResyncDecision{
				Proof:   newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
				Message: fmt.Sprintf("verification node %s restarted or lost repair worker %d; recording new baselines", shortID(nodeID), workerID),
			}
		}
		if worker.Errors > 0 {
			next.QuietSince = nil
			next.CompletedAt = nil
			if worker.State.IsDone() {
				return blockResyncDecision{
					Proof:   newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
					Message: fmt.Sprintf("block repair worker %d on verification node %s completed with %d error(s); a clean repair will be launched", workerID, shortID(nodeID), worker.Errors),
				}
			}
			return blockResyncDecision{Proof: next, Message: fmt.Sprintf("waiting for errored block repair worker %d on verification node %s to finish before retrying", workerID, shortID(nodeID))}
		}
		if !worker.State.IsDone() {
			next.QuietSince = nil
			next.CompletedAt = nil
			return blockResyncDecision{Proof: next, Message: fmt.Sprintf("waiting for block repair worker %d on verification node %s (state=%s)", workerID, shortID(nodeID), worker.State.State)}
		}
	}
	if adoptedWorker {
		return blockResyncDecision{Proof: next, Message: "recorded exact post-baseline block repair workers"}
	}
	if len(launchNodeIDs) > 0 {
		sort.Strings(launchNodeIDs)
		return blockResyncDecision{Proof: next, LaunchNodeIDs: launchNodeIDs, Message: "launching transaction-specific Blocks repair on removed sources and current destinations"}
	}

	allResyncIdle := true
	currentErrorBaselines := make(map[string]uint64)
	for _, nodeID := range observation.VerificationNodeIDs {
		nodeWorkers := observation.Nodes[nodeID].Workers
		foundEnabled := false
		for i := range nodeWorkers {
			worker := &nodeWorkers[i]
			if isBlockResyncDeferredWorkerPending(worker) {
				allResyncIdle = false
				continue
			}
			if !isBlockResyncWorkerName(worker.Name) ||
				worker.QueueLength == nil || worker.PersistentErrors == nil {
				continue
			}
			foundEnabled = true
			currentErrorBaselines[fmt.Sprintf("%s/%d", nodeID, worker.ID)] = *worker.PersistentErrors
			if !worker.State.IsIdle() {
				allResyncIdle = false
			}
		}
		if !foundEnabled {
			return blockResyncDecision{Proof: resetBlockResyncObservation(next), Message: fmt.Sprintf("verification node %s exposed no enabled block-resync worker with structured counters", shortID(nodeID))}
		}
	}
	if previous.ResyncErrorBaselines == nil {
		next.ResyncErrorBaselines = currentErrorBaselines
		quietSince := metav1.NewTime(now)
		next.QuietSince = &quietSince
		next.CompletedAt = nil
		return blockResyncDecision{Proof: next, Message: "recorded exact block-resync worker error baselines after all repair scans completed"}
	}
	if !reflect.DeepEqual(mapKeys(previous.ResyncErrorBaselines), mapKeys(currentErrorBaselines)) {
		return blockResyncDecision{
			Proof:   newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
			Message: "the exact enabled block-resync worker set changed; restarting a full repair transaction",
		}
	}
	for workerKey, currentErrors := range currentErrorBaselines {
		if currentErrors != previous.ResyncErrorBaselines[workerKey] {
			return blockResyncDecision{
				Proof:   newBlockResyncSnapshotProof(previous, observation, requiresEmptyQueue),
				Message: fmt.Sprintf("block-resync worker %s changed its persistent error counter; restarting a clean repair transaction", workerKey),
			}
		}
	}
	next.ResyncErrorBaselines = copyUint64Map(previous.ResyncErrorBaselines)

	if previous.QuietSince == nil {
		quietSince := metav1.NewTime(now)
		next.QuietSince = &quietSince
		next.CompletedAt = nil
		if quietPeriod > 0 {
			return blockResyncDecision{Proof: next, Message: fmt.Sprintf("all exact block repairs completed; waiting %s through Garage's delayed-resync interval", quietPeriod)}
		}
	} else {
		next.QuietSince = previous.QuietSince.DeepCopy()
		elapsed := now.Sub(previous.QuietSince.Time)
		if elapsed < quietPeriod {
			next.CompletedAt = nil
			return blockResyncDecision{Proof: next, Message: fmt.Sprintf("waiting %s more through Garage's delayed-resync interval", (quietPeriod - elapsed).Round(time.Second))}
		}
	}

	if next.ErrorCount > 0 {
		next.CompletedAt = nil
		return blockResyncDecision{Proof: next, Message: fmt.Sprintf("waiting for Garage block-resync errors to be repaired on removed sources and current destinations (errors=%d)", next.ErrorCount)}
	}
	if requiresEmptyQueue && observation.QueueLength > 0 {
		next.CompletedAt = nil
		return blockResyncDecision{Proof: next, Message: fmt.Sprintf("one or more verification nodes have no authoritative RPC-timeout bound; waiting for the block-resync queue to become empty (queue=%d)", observation.QueueLength)}
	}
	if !allResyncIdle {
		next.CompletedAt = nil
		return blockResyncDecision{Proof: next, Message: "delayed-resync interval elapsed; waiting for every exact enabled block-resync worker to become idle"}
	}
	if previous.CompletedAt == nil {
		completedAt := metav1.NewTime(now)
		next.CompletedAt = &completedAt
	} else {
		next.CompletedAt = previous.CompletedAt.DeepCopy()
	}
	return blockResyncDecision{
		Proof:   next,
		Ready:   true,
		Message: fmt.Sprintf("Garage repair workers completed cleanly and exact resync workers are idle/error-free after %s on layout version %d", quietPeriod, observation.LayoutVersion),
	}
}

func mapKeys(values map[string]uint64) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func effectiveBlockResyncQuietPeriod(configured time.Duration, cluster *garagev1beta2.GarageCluster) time.Duration {
	if configured < 0 {
		return 0
	}
	if configured > 0 {
		return configured
	}
	rpcTimeout := defaultGarageRPCTimeout
	if cluster != nil && cluster.Spec.Network.RPCTimeout != nil && cluster.Spec.Network.RPCTimeout.Duration > rpcTimeout {
		rpcTimeout = cluster.Spec.Network.RPCTimeout.Duration
	}
	quiet := 2 * rpcTimeout
	minimumKnownDelay := garageBlockGCDelay + RequeueAfterShort
	if quiet < minimumKnownDelay {
		return minimumKnownDelay
	}
	return quiet
}
