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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/storagecontract"
)

const (
	// Garage defaults rpc_timeout to five minutes. A delayed block-incref check
	// can be scheduled for twice that value.
	defaultGarageRPCTimeout = 5 * time.Minute
	// Upstream schedules block garbage collection at BLOCK_GC_DELAY + 10s.
	garageBlockGCDelay    = 610 * time.Second
	blockRepairWorkerName = "Block repair worker"
	// Garage v2.6.0 RepairWorker (src/block/repair.rs:126-145) and refcount
	// commits (src/block/resync.rs:169-202) enqueue blocks into DeferredWorker
	// (src/block/resync_queue.rs:21-24,376-385), which buffers them in RAM for
	// up to 2s before flushing into idxqueue. BlockResyncManager::queue_len()
	// only counts idxqueue (src/block/resync.rs:100-103), so resync workers can
	// look idle with queueLength=0 while deferred blocks are still pending.
	blockResyncDeferredWorkerName = "Block resync queue deferred worker"
)

type blockResyncNodeObservation struct {
	IsUp            bool
	WorkersObserved bool
	// BlockErrorsObserved is true when a block resync worker reported its
	// persistentErrors counter.
	BlockErrorsObserved bool
	WorkersError        string
	Workers             []garage.WorkerInfo
	QueueLength         uint64
	ErrorCount          uint64
}

type blockResyncObservation struct {
	LayoutVersion         uint64
	CurrentRoleNodeIDs    []string
	CurrentRoleTags       map[string][]string
	CurrentStorageNodeIDs []string
	VerificationNodeIDs   []string
	Nodes                 map[string]blockResyncNodeObservation
	// QueueLength includes future delayed work and is normally diagnostic only.
	QueueLength uint64
	// ErrorCount sums each node's persistent block-resync error count.
	ErrorCount uint64
}

type blockResyncProof struct {
	Actor                    storageDrainActor
	TransactionID            string
	TargetHash               string
	StartedAt                metav1.Time
	RoleRemovalNodeIDs       []string
	RemovedStorageNodeIDs    []string
	UnavailableSourceNodeIDs []string
	LayoutVersion            uint64
	VerificationNodeIDs      []string
	ManagedPodUIDs           map[string]string
	RepairBaselines          map[string]uint64
	RepairWorkerIDs          map[string]uint64
	ResyncErrorBaselines     map[string]uint64
	QueueLength              uint64
	ErrorCount               uint64
	RequiresEmptyQueue       bool
	QuietSince               *metav1.Time
	CompletedAt              *metav1.Time
}

type blockResyncDecision struct {
	Proof         *blockResyncProof
	LaunchNodeIDs []string
	Ready         bool
	Message       string
}

type storageDrainRevision struct {
	Exists          bool
	ActorAPIVersion string
	ActorKind       string
	ActorNamespace  string
	ActorName       string
	ActorUID        string
	TransactionID   string
	TargetHash      string
	IntentHash      string
	// ProofHash fingerprints the complete evolving storage-drain proof. Actor,
	// transaction, and target identify the authorization boundary, but they do
	// not change while worker baselines, repair IDs, or quiet-period evidence
	// advance. Including the proof itself in the compare-and-swap revision keeps
	// a stale same-actor reconcile from regressing already-persisted evidence
	// after a Kubernetes status-update conflict.
	ProofHash string
}

func normalizedNodeIDs(nodeIDs []string) []string {
	return storagecontract.NormalizeNodeIDs(nodeIDs)
}

func shortNodeIDs(nodeIDs []string) []string {
	result := make([]string, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		result = append(result, shortID(nodeID))
	}
	return result
}

func storageDrainTargetHash(roleRemovalNodeIDs, removedStorageNodeIDs []string, unavailableSourceNodeIDs ...[]string) string {
	return storagecontract.TargetHash(roleRemovalNodeIDs, removedStorageNodeIDs, unavailableSourceNodeIDs...)
}

func storageDrainProofTargetHash(proof *blockResyncProof) string {
	if proof == nil {
		return ""
	}
	return storageDrainTargetHash(
		proof.RoleRemovalNodeIDs, proof.RemovedStorageNodeIDs, proof.UnavailableSourceNodeIDs,
	)
}

func storageContractActor(actor storageDrainActor) storagecontract.Actor {
	return storagecontract.Actor{
		APIVersion: actor.APIVersion,
		Kind:       actor.Kind,
		Namespace:  actor.Namespace,
		Name:       actor.Name,
		UID:        string(actor.UID),
	}
}

func storageContractTerminalToken(proof *blockResyncProof) *storagecontract.TerminalToken {
	if proof == nil {
		return nil
	}
	var completedAt *time.Time
	if proof.CompletedAt != nil {
		completed := proof.CompletedAt.Time
		completedAt = &completed
	}
	return &storagecontract.TerminalToken{
		Actor:                    storageContractActor(proof.Actor),
		TransactionID:            proof.TransactionID,
		TargetHash:               proof.TargetHash,
		StartedAt:                proof.StartedAt.Time,
		CompletedAt:              completedAt,
		RoleRemovalNodeIDs:       proof.RoleRemovalNodeIDs,
		RemovedStorageNodeIDs:    proof.RemovedStorageNodeIDs,
		UnavailableSourceNodeIDs: proof.UnavailableSourceNodeIDs,
	}
}

func validateTerminalStorageDrain(
	proof *blockResyncProof,
	actor storageDrainActor,
	requiredRoleRemovalNodeIDs []string,
	requiredRemovedStorageNodeIDs []string,
) error {
	if err := storagecontract.ValidateTerminal(
		storageContractTerminalToken(proof),
		storageContractActor(actor),
		requiredRoleRemovalNodeIDs,
		requiredRemovedStorageNodeIDs,
	); err != nil {
		return fmt.Errorf("%w: %v", errLayoutMutationPending, err)
	}
	return nil
}

func copyUint64Map(input map[string]uint64) map[string]uint64 {
	if input == nil {
		return nil
	}
	result := make(map[string]uint64, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func copyStringMap(input map[string]string) map[string]string {
	if input == nil {
		return nil
	}
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func copyRequiredStringSlice(input []string) []string {
	result := make([]string, len(input))
	copy(result, input)
	return result
}

func sameStringMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func copyBlockResyncProof(previous *blockResyncProof) *blockResyncProof {
	if previous == nil {
		return nil
	}
	return &blockResyncProof{
		Actor:                    previous.Actor,
		TransactionID:            previous.TransactionID,
		TargetHash:               previous.TargetHash,
		StartedAt:                previous.StartedAt,
		RoleRemovalNodeIDs:       append([]string(nil), previous.RoleRemovalNodeIDs...),
		RemovedStorageNodeIDs:    append([]string(nil), previous.RemovedStorageNodeIDs...),
		UnavailableSourceNodeIDs: append([]string(nil), previous.UnavailableSourceNodeIDs...),
		LayoutVersion:            previous.LayoutVersion,
		VerificationNodeIDs:      append([]string(nil), previous.VerificationNodeIDs...),
		ManagedPodUIDs:           copyStringMap(previous.ManagedPodUIDs),
		RepairBaselines:          copyUint64Map(previous.RepairBaselines),
		RepairWorkerIDs:          copyUint64Map(previous.RepairWorkerIDs),
		ResyncErrorBaselines:     copyUint64Map(previous.ResyncErrorBaselines),
		QueueLength:              previous.QueueLength,
		ErrorCount:               previous.ErrorCount,
		RequiresEmptyQueue:       previous.RequiresEmptyQueue,
		QuietSince:               previous.QuietSince.DeepCopy(),
		CompletedAt:              previous.CompletedAt.DeepCopy(),
	}
}

func sameStorageDrainActor(left, right storageDrainActor) bool {
	return left.APIVersion == right.APIVersion && left.Kind == right.Kind &&
		left.Namespace == right.Namespace && left.Name == right.Name &&
		left.UID != "" && left.UID == right.UID
}

func storageDrainRemovalIntent(
	previous *blockResyncProof,
	actor storageDrainActor,
	roleRemovalNodeIDs []string,
	removedStorageNodeIDs []string,
	now time.Time,
) (*blockResyncProof, error) {
	if actor.UID == "" {
		return nil, fmt.Errorf("storage-drain actor %s %s/%s has no Kubernetes UID", actor.Kind, actor.Namespace, actor.Name)
	}
	combinedRoles := normalizedNodeIDs(roleRemovalNodeIDs)
	combinedStorage := normalizedNodeIDs(removedStorageNodeIDs)
	if previous == nil && len(combinedStorage) == 0 && actor.Kind != kindGarageCluster {
		return previous, nil
	}
	roleSet := make(map[string]struct{}, len(combinedRoles))
	for _, nodeID := range combinedRoles {
		roleSet[nodeID] = struct{}{}
	}
	for _, nodeID := range combinedStorage {
		if _, authorized := roleSet[nodeID]; !authorized {
			return nil, fmt.Errorf("positive-capacity storage target %s is missing from the authorized role-removal set", shortID(nodeID))
		}
	}
	if previous == nil {
		startedAt := metav1.NewTime(now)
		return &blockResyncProof{
			Actor:                 actor,
			TransactionID:         string(uuid.NewUUID()),
			TargetHash:            storageDrainTargetHash(combinedRoles, combinedStorage),
			StartedAt:             startedAt,
			RoleRemovalNodeIDs:    combinedRoles,
			RemovedStorageNodeIDs: combinedStorage,
		}, nil
	}
	if !sameStorageDrainActor(previous.Actor, actor) {
		return nil, fmt.Errorf(
			"%w: storage drain %s is owned by %s %s/%s UID %s",
			errLayoutMutationPending, previous.TransactionID, previous.Actor.Kind,
			previous.Actor.Namespace, previous.Actor.Name, previous.Actor.UID,
		)
	}
	combinedRoles = normalizedNodeIDs(append(append([]string(nil), previous.RoleRemovalNodeIDs...), combinedRoles...))
	combinedStorage = normalizedNodeIDs(append(append([]string(nil), previous.RemovedStorageNodeIDs...), combinedStorage...))
	combinedUnavailable := normalizedNodeIDs(previous.UnavailableSourceNodeIDs)
	if reflect.DeepEqual(previous.RoleRemovalNodeIDs, combinedRoles) &&
		reflect.DeepEqual(previous.RemovedStorageNodeIDs, combinedStorage) {
		return previous, nil
	}
	// Targets are monotonic within one transaction. Changing the target hash is
	// a compare-and-swap revision and invalidates every prior observation.
	return &blockResyncProof{
		Actor:                    previous.Actor,
		TransactionID:            previous.TransactionID,
		TargetHash:               storageDrainTargetHash(combinedRoles, combinedStorage, combinedUnavailable),
		StartedAt:                previous.StartedAt,
		RoleRemovalNodeIDs:       combinedRoles,
		RemovedStorageNodeIDs:    combinedStorage,
		UnavailableSourceNodeIDs: combinedUnavailable,
	}, nil
}

func resetBlockResyncObservation(previous *blockResyncProof) *blockResyncProof {
	next := copyBlockResyncProof(previous)
	if next == nil {
		return nil
	}
	next.QuietSince = nil
	next.CompletedAt = nil
	return next
}

func resetBlockResyncEvidence(previous *blockResyncProof) *blockResyncProof {
	if previous == nil {
		return nil
	}
	return &blockResyncProof{
		Actor:                    previous.Actor,
		TransactionID:            previous.TransactionID,
		TargetHash:               previous.TargetHash,
		StartedAt:                previous.StartedAt,
		RoleRemovalNodeIDs:       append([]string(nil), previous.RoleRemovalNodeIDs...),
		RemovedStorageNodeIDs:    append([]string(nil), previous.RemovedStorageNodeIDs...),
		UnavailableSourceNodeIDs: append([]string(nil), previous.UnavailableSourceNodeIDs...),
		ManagedPodUIDs:           copyStringMap(previous.ManagedPodUIDs),
	}
}

func blockResyncIntentIncludes(proof *blockResyncProof, nodeID string) bool {
	if proof == nil {
		return false
	}
	for _, removedNodeID := range proof.RemovedStorageNodeIDs {
		if canonicalGarageNodeID(removedNodeID) == canonicalGarageNodeID(nodeID) {
			return true
		}
	}
	return false
}

func storageDrainUnavailableSourceIncludes(proof *blockResyncProof, nodeID string) bool {
	if proof == nil {
		return false
	}
	for _, unavailableNodeID := range proof.UnavailableSourceNodeIDs {
		if canonicalGarageNodeID(unavailableNodeID) == canonicalGarageNodeID(nodeID) {
			return true
		}
	}
	return false
}

func storageDrainLiveSourceNodeIDs(proof *blockResyncProof) []string {
	if proof == nil {
		return nil
	}
	result := make([]string, 0, len(proof.RemovedStorageNodeIDs))
	for _, nodeID := range proof.RemovedStorageNodeIDs {
		if !storageDrainUnavailableSourceIncludes(proof, nodeID) {
			result = append(result, nodeID)
		}
	}
	return normalizedNodeIDs(result)
}

func storageDrainRoleIntentIncludes(proof *blockResyncProof, nodeID string) bool {
	if proof == nil {
		return false
	}
	for _, removedNodeID := range proof.RoleRemovalNodeIDs {
		if canonicalGarageNodeID(removedNodeID) == canonicalGarageNodeID(nodeID) {
			return true
		}
	}
	return false
}

func garageNodeStoresBlocks(node *garagev1beta1.GarageNode) bool {
	return node != nil && !node.Spec.Gateway && node.Spec.Capacity != nil && node.Spec.Capacity.Sign() > 0
}

func recordStorageDrainBlocked(
	ctx context.Context,
	kubeClient client.Client,
	cluster *garagev1beta2.GarageCluster,
	reason string,
	blocked error,
) error {
	if kubeClient == nil || cluster == nil || blocked == nil {
		return blocked
	}
	apply := func() {
		setStorageDrainCondition(cluster, metav1.ConditionFalse, reason, blocked.Error())
	}
	apply()
	if err := UpdateStatusWithRetry(ctx, kubeClient, cluster, apply); err != nil {
		return fmt.Errorf("%v; additionally failed to publish StorageDrainReady: %w", blocked, err)
	}
	return blocked
}

func storageDrainRevisionFromStatus(status *garagev1beta2.StorageDrainStatus) storageDrainRevision {
	if status == nil {
		return storageDrainRevision{}
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		// StorageDrainStatus contains only JSON-native Kubernetes API fields, so
		// this is defensive. A non-empty sentinel still fails the revision check
		// closed instead of silently reducing it to the authorization boundary.
		encoded = []byte("unmarshalable-storage-drain-status")
	}
	proofDigest := sha256.Sum256(encoded)
	return storageDrainRevision{
		Exists:          true,
		ActorAPIVersion: status.Actor.APIVersion,
		ActorKind:       status.Actor.Kind,
		ActorNamespace:  status.Actor.Namespace,
		ActorName:       status.Actor.Name,
		ActorUID:        status.Actor.UID,
		TransactionID:   status.TransactionID,
		TargetHash:      status.TargetHash,
		IntentHash:      storageDrainTargetHash(status.RoleRemovalNodeIDs, status.RemovedStorageNodeIDs, status.UnavailableSourceNodeIDs),
		ProofHash:       fmt.Sprintf("sha256:%x", proofDigest[:]),
	}
}

func sameStorageDrainRevision(left, right storageDrainRevision) bool {
	return left == right
}

func updateClusterStorageDrainProof(
	ctx context.Context,
	kubeClient client.Client,
	cluster *garagev1beta2.GarageCluster,
	expected storageDrainRevision,
	proof *blockResyncProof,
	message string,
) error {
	if kubeClient == nil {
		return fmt.Errorf("persisting Garage storage-drain safety proof: Kubernetes client is not configured")
	}
	originalUID := cluster.UID
	for attempt := 0; attempt < StatusUpdateMaxRetries; attempt++ {
		if originalUID != "" && cluster.UID != originalUID {
			return fmt.Errorf("refusing to update storage drain across GarageCluster recreation")
		}
		currentRevision := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
		if !sameStorageDrainRevision(currentRevision, expected) {
			return fmt.Errorf("%w: storage-drain revision changed from %+v to %+v", errLayoutMutationPending, expected, currentRevision)
		}
		cluster.Status.StorageDrain = v1beta2StorageDrainStatus(proof)
		conditionStatus := metav1.ConditionFalse
		reason := garagev1beta1.ReasonStorageDraining
		if proof == nil {
			conditionStatus = metav1.ConditionTrue
			reason = garagev1beta1.ReasonStorageDrainIdle
		} else if proof.CompletedAt != nil {
			conditionStatus = metav1.ConditionTrue
			reason = garagev1beta1.ReasonStorageDrainCompleted
		}
		// meta.SetStatusCondition preserves unrelated condition writers while this
		// field-scoped CAS owns only StorageDrainReady.
		setStorageDrainCondition(cluster, conditionStatus, reason, message)
		if err := kubeClient.Status().Update(ctx, cluster); err != nil {
			if !apierrors.IsConflict(err) || attempt == StatusUpdateMaxRetries-1 {
				return fmt.Errorf("persisting Garage storage-drain safety proof: %w", err)
			}
			if err := kubeClient.Get(ctx, client.ObjectKeyFromObject(cluster), cluster); err != nil {
				return fmt.Errorf("re-reading GarageCluster after storage-drain status conflict: %w", err)
			}
			continue
		}
		return nil
	}
	return fmt.Errorf("persisting Garage storage-drain safety proof exhausted retries")
}

func setStorageDrainCondition(
	cluster *garagev1beta2.GarageCluster,
	status metav1.ConditionStatus,
	reason, message string,
) {
	if cluster == nil {
		return
	}
	condition := metav1.Condition{
		Type:               garagev1beta1.ConditionStorageDrainReady,
		Status:             status,
		Reason:             reason,
		Message:            limitStatusConditionMessage(message),
		ObservedGeneration: cluster.Generation,
	}
	for i := range cluster.Status.Conditions {
		if cluster.Status.Conditions[i].Type == condition.Type {
			if cluster.Status.Conditions[i].Status == condition.Status {
				condition.LastTransitionTime = cluster.Status.Conditions[i].LastTransitionTime
			} else {
				condition.LastTransitionTime = metav1.Now()
			}
			cluster.Status.Conditions[i] = condition
			return
		}
	}
	condition.LastTransitionTime = metav1.Now()
	cluster.Status.Conditions = append(cluster.Status.Conditions, condition)
}

func clusterStorageDrainProof(status *garagev1beta2.StorageDrainStatus) *blockResyncProof {
	if status == nil {
		return nil
	}
	return &blockResyncProof{
		Actor: storageDrainActor{
			APIVersion: status.Actor.APIVersion,
			Kind:       status.Actor.Kind,
			Namespace:  status.Actor.Namespace,
			Name:       status.Actor.Name,
			UID:        types.UID(status.Actor.UID),
		},
		TransactionID:            status.TransactionID,
		TargetHash:               status.TargetHash,
		StartedAt:                status.StartedAt,
		RoleRemovalNodeIDs:       append([]string(nil), status.RoleRemovalNodeIDs...),
		RemovedStorageNodeIDs:    append([]string(nil), status.RemovedStorageNodeIDs...),
		UnavailableSourceNodeIDs: append([]string(nil), status.UnavailableSourceNodeIDs...),
		LayoutVersion:            status.LayoutVersion,
		VerificationNodeIDs:      append([]string(nil), status.VerificationNodeIDs...),
		ManagedPodUIDs:           copyStringMap(status.ManagedPodUIDs),
		RepairBaselines:          copyUint64Map(status.RepairBaselines),
		RepairWorkerIDs:          copyUint64Map(status.RepairWorkerIDs),
		ResyncErrorBaselines:     copyUint64Map(status.ResyncErrorBaselines),
		QueueLength:              status.QueueLength,
		ErrorCount:               status.ErrorCount,
		RequiresEmptyQueue:       status.RequiresEmptyQueue,
		QuietSince:               status.QuietSince.DeepCopy(),
		CompletedAt:              status.CompletedAt.DeepCopy(),
	}
}

func v1beta2StorageDrainStatus(proof *blockResyncProof) *garagev1beta2.StorageDrainStatus {
	if proof == nil {
		return nil
	}
	return &garagev1beta2.StorageDrainStatus{
		Actor: garagev1beta2.StorageDrainActorStatus{
			APIVersion: proof.Actor.APIVersion,
			Kind:       proof.Actor.Kind,
			Namespace:  proof.Actor.Namespace,
			Name:       proof.Actor.Name,
			UID:        string(proof.Actor.UID),
		},
		TransactionID: proof.TransactionID,
		TargetHash:    proof.TargetHash,
		StartedAt:     proof.StartedAt,
		// These are required array fields in both served CRD versions. Preserve
		// internal nil canonicalization while always emitting [] (never null) at
		// the Kubernetes API boundary, including gateway-only/role-only drains.
		RoleRemovalNodeIDs:       copyRequiredStringSlice(proof.RoleRemovalNodeIDs),
		RemovedStorageNodeIDs:    copyRequiredStringSlice(proof.RemovedStorageNodeIDs),
		UnavailableSourceNodeIDs: append([]string(nil), proof.UnavailableSourceNodeIDs...),
		LayoutVersion:            proof.LayoutVersion,
		VerificationNodeIDs:      append([]string(nil), proof.VerificationNodeIDs...),
		ManagedPodUIDs:           copyStringMap(proof.ManagedPodUIDs),
		RepairBaselines:          copyUint64Map(proof.RepairBaselines),
		RepairWorkerIDs:          copyUint64Map(proof.RepairWorkerIDs),
		ResyncErrorBaselines:     copyUint64Map(proof.ResyncErrorBaselines),
		QueueLength:              proof.QueueLength,
		ErrorCount:               proof.ErrorCount,
		RequiresEmptyQueue:       proof.RequiresEmptyQueue,
		QuietSince:               proof.QuietSince.DeepCopy(),
		CompletedAt:              proof.CompletedAt.DeepCopy(),
	}
}
