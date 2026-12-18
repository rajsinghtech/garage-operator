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
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func (r *GarageClusterReconciler) ensureClusterBlockResyncIntent(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	roleRemovalNodeIDs []string,
	removedStorageNodeIDs []string,
) error {
	return ensureClusterStorageDrainIntent(
		ctx, r.Client, r.safetyReader(), r.layoutMutationCoordinator(), cluster, layout,
		storageDrainActorForCluster(cluster), roleRemovalNodeIDs, removedStorageNodeIDs,
	)
}

// ensureCapacitylessGatewayRetirementIntent persists the exact gateway role
// IDs before Garage Apply. It reuses the role-only shape of StorageDrainStatus
// as a UID-bound crash-recovery record, but deliberately does not run storage
// health, peer, or block-resync gates because every target is capacity-less.
// The matching coordinator marker serializes this multi-reconcile retirement
// against every other writer to the same canonical layout key.
func (r *GarageClusterReconciler) ensureCapacitylessGatewayRetirementIntent(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	roleRemovalNodeIDs []string,
) error {
	if cluster == nil || cluster.UID == "" || cluster.DeletionTimestamp.IsZero() ||
		!cluster.HasGatewayTier() || cluster.HasStorageTier() || cluster.HasNodeLocalPools() {
		return fmt.Errorf("capacity-less gateway retirement intent requires a deleting gateway-only GarageCluster")
	}
	actor := storageDrainActorForCluster(cluster)
	previous := clusterStorageDrainProof(cluster.Status.StorageDrain)
	base := previous
	if base != nil && base.CompletedAt != nil {
		base = resetBlockResyncEvidence(base)
	}
	next, err := storageDrainRemovalIntent(base, actor, roleRemovalNodeIDs, nil, time.Now())
	if err != nil {
		return err
	}
	if next == nil || len(next.RoleRemovalNodeIDs) == 0 || len(next.RemovedStorageNodeIDs) != 0 {
		return fmt.Errorf("capacity-less gateway retirement did not produce an exact role-only intent")
	}

	owner, err := resolveGarageLayoutOwner(ctx, r.safetyReader(), cluster)
	if err != nil {
		return fmt.Errorf("resolving canonical Garage layout owner before recording gateway retirement: %w", err)
	}
	coordinator := r.layoutMutationCoordinator()
	key := layoutOwnerKey(owner)
	markerOwnerID := layoutRolloutOwnerID(owner)
	if previous == nil {
		if !coordinator.BeginStorageDrain(key, markerOwnerID, actor.UID, next.TransactionID, next.TargetHash) {
			return fmt.Errorf("%w: another storage-drain marker owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
		}
	} else if !coordinator.StorageDrainActorActive(
		key, markerOwnerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) && !coordinator.BeginStorageDrain(
		key, markerOwnerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) {
		return fmt.Errorf("%w: a different storage-drain revision owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
	}

	if previous == next {
		if !coordinator.ConfirmStorageDrain(key, markerOwnerID, actor.UID, next.TransactionID, next.TargetHash) {
			return fmt.Errorf("%w: durable gateway-retirement status lost its in-memory marker", errLayoutMutationPending)
		}
		return nil
	}
	expected := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
	if err := updateClusterStorageDrainProof(
		ctx, r.Client, cluster, expected, next,
		fmt.Sprintf("Capacity-less gateway retirement %s authorized %d exact role removal(s)", next.TransactionID, len(next.RoleRemovalNodeIDs)),
	); err != nil {
		if previous == nil {
			coordinator.EndStorageDrain(key, markerOwnerID, actor.UID, next.TransactionID, next.TargetHash)
		}
		return fmt.Errorf("recording capacity-less gateway retirement intent before Garage Apply: %w", err)
	}
	if previous != nil && previous.TargetHash != next.TargetHash {
		if !coordinator.AdvanceStorageDrain(
			key, markerOwnerID, actor.UID, next.TransactionID, previous.TargetHash, next.TargetHash,
		) {
			coordinator.EndStorageDrain(key, markerOwnerID, actor.UID, previous.TransactionID, previous.TargetHash)
			if !coordinator.BeginStorageDrain(key, markerOwnerID, actor.UID, next.TransactionID, next.TargetHash) {
				return fmt.Errorf("%w: persisted a new gateway-retirement target revision but could not advance its process marker", errLayoutMutationPending)
			}
		}
	}
	if !coordinator.ConfirmStorageDrain(key, markerOwnerID, actor.UID, next.TransactionID, next.TargetHash) {
		return fmt.Errorf("%w: persisted gateway-retirement intent lost its in-memory marker", errLayoutMutationPending)
	}
	return nil
}

func (r *GarageNodeReconciler) ensureNodeBlockResyncIntent(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	removedNodeIDs []string,
) error {
	return ensureClusterStorageDrainIntent(
		ctx, r.Client, r.nodeLocalPoolReader(), r.layoutMutationCoordinator(), cluster, layout,
		storageDrainActorForNode(node), removedNodeIDs, removedNodeIDs,
	)
}

func roleOnlyStorageDrainRemovalIntent(
	previous *blockResyncProof,
	actor storageDrainActor,
	roleRemovalNodeIDs []string,
	now time.Time,
) (*blockResyncProof, error) {
	if previous != nil {
		return storageDrainRemovalIntent(previous, actor, roleRemovalNodeIDs, nil, now)
	}
	if actor.UID == "" {
		return nil, fmt.Errorf("role-retirement actor %s %s/%s has no Kubernetes UID", actor.Kind, actor.Namespace, actor.Name)
	}
	roles := normalizedNodeIDs(roleRemovalNodeIDs)
	if len(roles) == 0 {
		return nil, fmt.Errorf("role-only retirement requires at least one exact Garage node ID")
	}
	startedAt := metav1.NewTime(now)
	return &blockResyncProof{
		Actor:              actor,
		TransactionID:      string(uuid.NewUUID()),
		TargetHash:         storageDrainTargetHash(roles, nil),
		StartedAt:          startedAt,
		RoleRemovalNodeIDs: roles,
	}, nil
}

// ensureCapacitylessGarageNodeRetirementIntent records a Manual or unified
// gateway GarageNode's exact role ID on the canonical layout owner before
// Apply. Unlike a storage drain this needs no health, peer, or block-resync
// proof, but it still needs a durable actor/target boundary so a restart cannot
// mistake an absent role for completed metadata retirement.
func (r *GarageNodeReconciler) ensureCapacitylessGarageNodeRetirementIntent(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	owner *garagev1beta2.GarageCluster,
	roleRemovalNodeIDs []string,
) error {
	if node == nil || owner == nil || !node.Spec.Gateway || node.UID == "" || owner.UID == "" {
		return fmt.Errorf("capacity-less GarageNode retirement requires a gateway actor and canonical layout owner")
	}
	actor := storageDrainActorForNode(node)
	previous := clusterStorageDrainProof(owner.Status.StorageDrain)
	base := previous
	if base != nil && base.CompletedAt != nil {
		base = resetBlockResyncEvidence(base)
	}
	next, err := roleOnlyStorageDrainRemovalIntent(base, actor, roleRemovalNodeIDs, time.Now())
	if err != nil {
		return err
	}
	if next == nil || len(next.RoleRemovalNodeIDs) == 0 || len(next.RemovedStorageNodeIDs) != 0 {
		return fmt.Errorf("capacity-less GarageNode retirement did not produce an exact role-only intent")
	}

	coordinator := r.layoutMutationCoordinator()
	key := layoutOwnerKey(owner)
	ownerID := layoutRolloutOwnerID(owner)
	if previous == nil {
		if !coordinator.BeginStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
			return fmt.Errorf("%w: another storage-drain marker owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
		}
	} else if !coordinator.StorageDrainActorActive(
		key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) && !coordinator.BeginStorageDrain(
		key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) {
		return fmt.Errorf("%w: a different storage-drain revision owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
	}
	if previous == next {
		if !coordinator.ConfirmStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
			return fmt.Errorf("%w: durable GarageNode retirement status lost its in-memory marker", errLayoutMutationPending)
		}
		return nil
	}
	expected := storageDrainRevisionFromStatus(owner.Status.StorageDrain)
	if err := updateClusterStorageDrainProof(
		ctx, r.Client, owner, expected, next,
		fmt.Sprintf("Capacity-less GarageNode retirement %s authorized %d exact role removal(s)", next.TransactionID, len(next.RoleRemovalNodeIDs)),
	); err != nil {
		if previous == nil {
			coordinator.EndStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash)
		}
		return fmt.Errorf("recording capacity-less GarageNode retirement intent before Garage Apply: %w", err)
	}
	if previous != nil && previous.TargetHash != next.TargetHash {
		if !coordinator.AdvanceStorageDrain(
			key, ownerID, actor.UID, next.TransactionID, previous.TargetHash, next.TargetHash,
		) {
			coordinator.EndStorageDrain(key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash)
			if !coordinator.BeginStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
				return fmt.Errorf("%w: persisted a new GarageNode role-retirement revision but could not advance its process marker", errLayoutMutationPending)
			}
		}
	}
	if !coordinator.ConfirmStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
		return fmt.Errorf("%w: persisted GarageNode retirement intent lost its in-memory marker", errLayoutMutationPending)
	}
	return nil
}

func (r *GarageNodeReconciler) ensureNodeLostSourceIntent(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	garageClient *garage.Client,
	lostNodeID string,
) error {
	if err := requireGarageNodeLostSourceUnavailable(ctx, r.nodeLocalPoolReader(), node, cluster, garageClient, lostNodeID); err != nil {
		return err
	}
	return ensureClusterStorageDrainIntent(
		ctx, r.Client, r.nodeLocalPoolReader(), r.layoutMutationCoordinator(), cluster, layout,
		storageDrainActorForNode(node), []string{lostNodeID}, []string{lostNodeID}, []string{lostNodeID},
	)
}

// recoverOrTransferStorageRolloutLostSource performs the only automatic escape
// from an exact managed-Pod handoff whose process is permanently lost. The
// administrator must atomically add drain=true and acknowledge-lost-source with
// the persisted pre-delete Garage ID. Under the canonical layout mutex, Garage
// must already report that ID down; the parent status then swaps rollout actor
// state for a destination-only storage-drain intent in one status update. The
// workload is deliberately fenced only on a later reconcile, after that new
// durable boundary is observable.
func (r *GarageNodeReconciler) recoverOrTransferStorageRolloutLostSource(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layoutOwner *garagev1beta2.GarageCluster,
) (bool, error) {
	if node == nil || cluster == nil || layoutOwner == nil {
		return false, nil
	}
	coordinator := r.layoutMutationCoordinator()
	key := layoutOwnerKey(layoutOwner)
	actor := storageDrainActorForNode(node)
	if cluster.Status.StorageRollout == nil {
		proof := clusterStorageDrainProof(layoutOwner.Status.StorageDrain)
		if proof == nil || !sameStorageDrainActor(proof.Actor, actor) ||
			!storageDrainUnavailableSourceIncludes(proof, node.Status.NodeID) {
			return false, nil
		}
		// Recover the status-swap -> PVC-release -> marker-swap crash tail. The
		// storage-drain marker is already durable/rehydrated, so clearing only this
		// source's rollout marker never opens an unprotected layout window.
		pvcReconciler := &GarageClusterReconciler{Client: r.Client, APIReader: r.APIReader}
		if err := pvcReconciler.releaseAllStorageRolloutPersistentVolumeClaims(ctx, cluster); err != nil {
			return true, fmt.Errorf("releasing stale rollout PVC protection after lost-source transfer: %w", err)
		}
		coordinator.EndNodeLocalPoolRollout(key, cluster.UID)
		return false, nil
	}
	record, err := nodeLocalPoolRolloutRecordForCluster(cluster)
	if err != nil {
		return true, fmt.Errorf("validating active storage rollout before lost-source transfer: %w", err)
	}
	if record == nil || !garageNodeAcknowledgesLostSource(node, record.GarageNodeID) {
		return false, nil
	}
	if cluster.UID != layoutOwner.UID || client.ObjectKeyFromObject(cluster) != client.ObjectKeyFromObject(layoutOwner) {
		return true, fmt.Errorf("%w: automatic lost-source transfer requires the rollout source to be the canonical in-cluster Garage layout owner", errLayoutMutationPending)
	}
	if !nodeLocalPoolRolloutCandidateMatches(cluster, node) || node.Status.NodeID != record.GarageNodeID ||
		string(node.UID) != record.GarageNodeUID {
		return true, fmt.Errorf("%w: lost-source request does not match the exact persisted rollout GarageNode UID and Garage ID", errLayoutMutationPending)
	}
	if !garageNodeStoresBlocks(node) {
		return true, fmt.Errorf("%w: only a positive-capacity storage rollout actor may transfer to destination-only recovery", errLayoutMutationPending)
	}
	if layoutOwner.Status.StorageDrain != nil {
		return true, fmt.Errorf("%w: a storage-drain transaction already exists while the rollout actor is still active", errLayoutMutationPending)
	}

	release, err := acquireLayoutMutationIgnoringNodeLocalPoolRollout(coordinator, layoutOwner)
	if err != nil {
		return true, err
	}
	defer release()

	freshNode := &garagev1beta1.GarageNode{}
	if err := r.nodeLocalPoolReader().Get(ctx, client.ObjectKeyFromObject(node), freshNode); err != nil {
		return true, fmt.Errorf("re-reading exact lost rollout actor under the layout mutex: %w", err)
	}
	if freshNode.UID != node.UID || freshNode.Generation != record.GarageNodeGeneration ||
		freshNode.Status.NodeID != record.GarageNodeID ||
		!garageNodeAcknowledgesLostSource(freshNode, record.GarageNodeID) {
		return true, fmt.Errorf("%w: lost rollout actor changed before durable storage-drain transfer", errLayoutMutationPending)
	}
	pvcReconciler := &GarageClusterReconciler{Client: r.Client, APIReader: r.APIReader}
	if err := pvcReconciler.requireStorageRolloutPersistentVolumeClaimProtection(ctx, cluster, *record); err != nil {
		return true, fmt.Errorf("%w: exact StatefulSet storage is unavailable before lost-source transfer: %v", errLayoutMutationPending, err)
	}
	if err := requireConsistentStorageDrain(layoutOwner); err != nil {
		return true, err
	}
	if factorMigrationActive(layoutOwner) {
		return true, fmt.Errorf("%w: replication-factor migration must finish before lost-source transfer", errLayoutMutationPending)
	}
	garageClient, err := r.lostSourceGarageClient(ctx, cluster)
	if err != nil {
		return true, fmt.Errorf("creating Garage client for lost rollout actor transfer: %w", err)
	}
	if err := requireGarageNodeLostSourceDown(ctx, freshNode, layoutOwner, garageClient, record.GarageNodeID); err != nil {
		return true, err
	}
	if err := requireSettledLayoutHistory(ctx, garageClient); err != nil {
		return true, fmt.Errorf("%w: lost-source transfer requires settled Garage layout history: %v", errLayoutMutationPending, err)
	}
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return true, fmt.Errorf("%w: reading Garage staging before lost-source transfer: %v", errLayoutMutationPending, err)
	}
	if err := requireExclusiveStagedLayoutChanges(layout, nil, nil, false); err != nil {
		return true, err
	}

	proof, err := storageDrainRemovalIntent(
		nil, actor, []string{record.GarageNodeID}, []string{record.GarageNodeID}, time.Now(),
	)
	if err != nil {
		return true, err
	}
	proof.UnavailableSourceNodeIDs = []string{record.GarageNodeID}
	proof.TargetHash = storageDrainProofTargetHash(proof)
	ownerID := layoutRolloutOwnerID(layoutOwner)
	if !coordinator.BeginStorageDrain(key, ownerID, actor.UID, proof.TransactionID, proof.TargetHash) {
		return true, fmt.Errorf("%w: another storage-drain marker owns the canonical Garage layout", errLayoutMutationPending)
	}
	drainDurable := false
	defer func() {
		if !drainDurable {
			coordinator.EndStorageDrain(key, ownerID, actor.UID, proof.TransactionID, proof.TargetHash)
		}
	}()

	expectedClusterUID := cluster.UID
	expectedGeneration := record.ClusterGeneration
	var updated *garagev1beta2.GarageCluster
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &garagev1beta2.GarageCluster{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), fresh); err != nil {
			return err
		}
		if fresh.UID != expectedClusterUID || fresh.Generation != expectedGeneration || fresh.Status.StorageDrain != nil {
			return fmt.Errorf("garageCluster UID, generation, or storage-drain state changed before lost-source transfer")
		}
		current, err := nodeLocalPoolRolloutRecordForCluster(fresh)
		if err != nil {
			return err
		}
		if current == nil || !equality.Semantic.DeepEqual(*current, *record) {
			return fmt.Errorf("storage rollout actor changed before lost-source transfer")
		}
		currentNode := &garagev1beta1.GarageNode{}
		if err := r.nodeLocalPoolReader().Get(ctx, client.ObjectKeyFromObject(freshNode), currentNode); err != nil {
			return err
		}
		if currentNode.UID != freshNode.UID || currentNode.Generation != record.GarageNodeGeneration ||
			currentNode.Status.NodeID != record.GarageNodeID ||
			!garageNodeAcknowledgesLostSource(currentNode, record.GarageNodeID) {
			return fmt.Errorf("exact GarageNode lost-source acknowledgment changed before status transfer")
		}
		if err := requireGarageNodeLostSourceDown(ctx, currentNode, fresh, garageClient, record.GarageNodeID); err != nil {
			return err
		}
		fresh.Status.StorageRollout = nil
		fresh.Status.StorageDrain = v1beta2StorageDrainStatus(proof)
		meta.SetStatusCondition(&fresh.Status.Conditions, metav1.Condition{
			Type: garagev1beta1.ConditionStorageRolloutReady, Status: metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonStorageRolloutWaiting,
			Message:            fmt.Sprintf("exact rollout actor %s UID %s was acknowledged permanently lost; ownership transferred to storage drain %s", shortID(record.GarageNodeID), record.GarageNodeUID, proof.TransactionID),
			ObservedGeneration: fresh.Generation,
		})
		setStorageDrainCondition(
			fresh, metav1.ConditionFalse, garagev1beta1.ReasonStorageDraining,
			fmt.Sprintf("destination-only recovery for exact unavailable rollout actor %s", shortID(record.GarageNodeID)),
		)
		if err := r.Status().Update(ctx, fresh); err != nil {
			return err
		}
		updated = fresh
		return nil
	})
	if err != nil {
		return true, fmt.Errorf("atomically transferring storage rollout actor to lost-source drain: %w", err)
	}
	drainDurable = true
	if !coordinator.ConfirmStorageDrain(key, ownerID, actor.UID, proof.TransactionID, proof.TargetHash) {
		return true, fmt.Errorf("%w: durable lost-source storage drain lost its in-memory marker", errLayoutMutationPending)
	}
	if updated != nil {
		adoptGarageClusterSnapshot(cluster, updated)
		adoptGarageClusterSnapshot(layoutOwner, updated)
	}
	if err := pvcReconciler.releaseStorageRolloutPersistentVolumeClaims(ctx, cluster, *record); err != nil {
		return true, fmt.Errorf("releasing rollout PVC protection after durable lost-source transfer: %w", err)
	}
	coordinator.EndNodeLocalPoolRollout(key, cluster.UID)
	return true, nil
}

// requireGarageNodeLostSourceDown is the non-destructive preflight for explicit
// lost-source recovery. Garage status is the identity authority: the operator
// must observe the exact acknowledged ID down before it may scale, deactivate,
// or delete a managed process. This prevents the acknowledgment itself from
// manufacturing the outage it claims already happened.
func requireGarageNodeLostSourceDown(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	lostNodeID string,
) error {
	if node == nil || cluster == nil || garageClient == nil || strings.TrimSpace(lostNodeID) == "" {
		return fmt.Errorf("%w: lost-source recovery requires the exact GarageNode, layout owner, Admin client, and node ID", errLayoutMutationPending)
	}
	lostNodeID = canonicalGarageNodeID(lostNodeID)
	knownNodeID, err := node.ResolvedGarageNodeID()
	if err != nil {
		return fmt.Errorf("%w: resolving the exact GarageNode identity for lost-source recovery: %v", errLayoutMutationPending, err)
	}
	if knownNodeID == "" || knownNodeID != lostNodeID {
		return fmt.Errorf("%w: lost-source recovery ID %s does not match the exact GarageNode identity %s", errLayoutMutationPending, shortID(lostNodeID), shortID(knownNodeID))
	}
	status, err := garageClient.GetClusterStatus(ctx)
	if err != nil {
		return fmt.Errorf("%w: checking whether acknowledged lost source %s is down: %v", errLayoutMutationPending, shortID(lostNodeID), err)
	}
	if status == nil {
		return fmt.Errorf("%w: Garage returned no cluster status while checking lost source %s", errLayoutMutationPending, shortID(lostNodeID))
	}
	for i := range status.Nodes {
		if canonicalGarageNodeID(status.Nodes[i].ID) == lostNodeID && status.Nodes[i].IsUp {
			return fmt.Errorf("%w: acknowledged lost source %s is still up in Garage cluster status", errLayoutMutationPending, shortID(lostNodeID))
		}
	}
	if node.Spec.External != nil {
		if effectiveStorageDrainUnverifiedPeersPolicy(cluster) != garagev1beta2.StorageDrainUnverifiedPeersAssumeConsistent {
			return fmt.Errorf(
				"%w: external lost-source recovery requires spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent in addition to Garage reporting %s down",
				errUnsafeLayoutRoleRemoval, shortID(lostNodeID),
			)
		}
	}
	return nil
}

// requireGarageNodeLostSourceUnavailable binds the irreversible, destination-
// only proof to both the exact Garage-down observation and physical absence of
// a managed process. A replacement Pod could reload the same metadata/node ID
// or create a second positive-capacity identity that this deletion would
// orphan; adopting or jointly draining such a replacement is intentionally
// outside this recovery transaction.
func requireGarageNodeLostSourceUnavailable(
	ctx context.Context,
	reader client.Reader,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	lostNodeID string,
) error {
	if err := requireGarageNodeLostSourceDown(ctx, node, cluster, garageClient, lostNodeID); err != nil {
		return err
	}
	if node.Spec.External != nil {
		return nil
	}
	absent, err := managedGarageNodePodAbsent(ctx, reader, node)
	if err != nil {
		return fmt.Errorf("%w: checking the managed process incarnation for lost source %s: %v", errLayoutMutationPending, shortID(lostNodeID), err)
	}
	if !absent {
		return fmt.Errorf(
			"%w: a managed Pod is still present for acknowledged lost source %s; stop or remove that workload before destination-only recovery so a replacement identity cannot be orphaned",
			errLayoutMutationPending, shortID(lostNodeID),
		)
	}
	return nil
}

func managedGarageNodePodAbsent(
	ctx context.Context,
	reader client.Reader,
	node *garagev1beta1.GarageNode,
) (bool, error) {
	if node == nil || node.Spec.External != nil || reader == nil {
		return false, nil
	}
	if isNodeLocalPoolBacked(node) {
		pods := &corev1.PodList{}
		if err := reader.List(ctx, pods,
			client.InNamespace(node.Namespace),
			client.MatchingLabels(map[string]string{
				labelCluster:       node.Spec.ClusterRef.Name,
				labelTier:          tierStorage,
				labelNodeLocalPool: node.Spec.NodeLocalPoolName,
			}),
		); err != nil {
			return false, err
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Spec.NodeName == node.Spec.KubernetesNodeName {
				return false, nil
			}
		}
		return true, nil
	}
	pod := &corev1.Pod{}
	err := reader.Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name + "-0"}, pod)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func ensureClusterStorageDrainIntent(
	ctx context.Context,
	kubeClient client.Client,
	reader client.Reader,
	coordinator *LayoutMutationCoordinator,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	actor storageDrainActor,
	roleRemovalNodeIDs []string,
	removedStorageNodeIDs []string,
	unavailableSourceNodeIDs ...[]string,
) error {
	previous := clusterStorageDrainProof(cluster.Status.StorageDrain)
	requestedUnavailable := []string(nil)
	if len(unavailableSourceNodeIDs) > 0 {
		requestedUnavailable = normalizedNodeIDs(unavailableSourceNodeIDs[0])
	}
	removedSet := make(map[string]struct{})
	for _, nodeID := range normalizedNodeIDs(removedStorageNodeIDs) {
		removedSet[nodeID] = struct{}{}
	}
	for _, nodeID := range requestedUnavailable {
		if _, removed := removedSet[nodeID]; !removed {
			return fmt.Errorf("unavailable source %s is not an exact positive-capacity removal target", shortID(nodeID))
		}
	}
	if len(normalizedNodeIDs(removedStorageNodeIDs)) == 0 && previous == nil {
		// Capacity-less role cleanup has no object blocks to migrate. Only an
		// explicitly prepared GarageCluster Drain needs a durable role-only proof
		// for DELETE admission; routine gateway finalization must be able to remove
		// its role without satisfying storage health/rollout prerequisites.
		if cluster == nil || cluster.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
			return nil
		}
	}
	if cluster == nil || cluster.UID == "" {
		return fmt.Errorf("recording storage-drain intent requires the layout-owner GarageCluster UID")
	}
	if err := requireConsistentStorageDrain(cluster); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, garagev1beta1.ReasonStorageDrainUnsupportedConsistency, err)
	}
	if reason, err := requireStorageDrainStartReady(cluster); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, reason, err)
	}
	if layout == nil {
		return fmt.Errorf("%w: Garage layout is unavailable while recording storage-drain intent", errUnsafeLayoutRoleRemoval)
	}
	assessment, err := assessStorageDrainPeers(
		ctx, reader, cluster, storageDrainRoleTagsFromLayout(layout),
		normalizedNodeIDsWithout(removedStorageNodeIDs, requestedUnavailable),
	)
	if err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, garagev1beta1.ReasonStorageDrainUnverifiedPeers, err)
	}
	next, err := storageDrainRemovalIntent(previous, actor, roleRemovalNodeIDs, removedStorageNodeIDs, time.Now())
	if err != nil {
		return err
	}
	combinedUnavailable := requestedUnavailable
	if previous != nil {
		combinedUnavailable = normalizedNodeIDs(append(append([]string(nil), previous.UnavailableSourceNodeIDs...), requestedUnavailable...))
	}
	if !reflect.DeepEqual(next.UnavailableSourceNodeIDs, combinedUnavailable) {
		if next == previous {
			next = resetBlockResyncEvidence(previous)
		}
		next.UnavailableSourceNodeIDs = combinedUnavailable
		next.TargetHash = storageDrainProofTargetHash(next)
	}
	statusUnchanged := next == previous && sameStringMap(previous.ManagedPodUIDs, assessment.ManagedPodUIDs)
	if next == previous && !statusUnchanged {
		next = resetBlockResyncEvidence(previous)
	}
	next.ManagedPodUIDs = copyStringMap(assessment.ManagedPodUIDs)
	key := layoutOwnerKey(cluster)
	ownerID := layoutRolloutOwnerID(cluster)
	expected := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
	if previous == nil {
		if !coordinator.BeginStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
			return fmt.Errorf("%w: another storage-drain marker owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
		}
	} else if !coordinator.StorageDrainActorActive(
		key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) && !coordinator.BeginStorageDrain(
		key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash,
	) {
		return fmt.Errorf("%w: a different storage-drain revision owns Garage layout %s/%s", errLayoutMutationPending, key.Namespace, key.Name)
	}
	if !statusUnchanged {
		if err := updateClusterStorageDrainProof(
			ctx, kubeClient, cluster, expected, next,
			fmt.Sprintf("Storage drain %s authorized %d role removal(s), including %d positive-capacity target(s)", next.TransactionID, len(next.RoleRemovalNodeIDs), len(next.RemovedStorageNodeIDs)),
		); err != nil {
			if previous == nil {
				coordinator.EndStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash)
			}
			return fmt.Errorf("recording storage-drain intent before Garage role removal: %w", err)
		}
	}
	if previous != nil && previous.TargetHash != next.TargetHash {
		if !coordinator.AdvanceStorageDrain(
			key, ownerID, actor.UID, next.TransactionID, previous.TargetHash, next.TargetHash,
		) {
			coordinator.EndStorageDrain(key, ownerID, actor.UID, previous.TransactionID, previous.TargetHash)
			if !coordinator.BeginStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
				return fmt.Errorf("%w: persisted a new storage-drain target revision but could not advance its process marker", errLayoutMutationPending)
			}
		}
	}
	if !coordinator.ConfirmStorageDrain(key, ownerID, actor.UID, next.TransactionID, next.TargetHash) {
		return fmt.Errorf("%w: persisted storage-drain intent lost its in-memory marker", errLayoutMutationPending)
	}
	return nil
}

func normalizedNodeIDsWithout(nodeIDs, excludedNodeIDs []string) []string {
	excluded := make(map[string]struct{}, len(excludedNodeIDs))
	for _, nodeID := range normalizedNodeIDs(excludedNodeIDs) {
		excluded[nodeID] = struct{}{}
	}
	result := make([]string, 0, len(nodeIDs))
	for _, nodeID := range normalizedNodeIDs(nodeIDs) {
		if _, skip := excluded[nodeID]; !skip {
			result = append(result, nodeID)
		}
	}
	return result
}

// completeRoleOnlyClusterDrain records the terminal prepared state for a site
// that owned no positive-capacity role. The caller holds the layout coordinator
// and has re-read a settled layout in which every exact RoleRemovalNodeID is
// absent. There are no source blocks to scan, but DELETE still needs a durable
// UID-bound admission token so preparation and termination remain two phases.
func completeRoleOnlyDrain(
	ctx context.Context,
	kubeClient client.Client,
	cluster *garagev1beta2.GarageCluster,
	actor storageDrainActor,
	layout *garage.ClusterLayout,
	message string,
) error {
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) ||
		len(proof.RemovedStorageNodeIDs) != 0 {
		return fmt.Errorf("%w: no exact role-only drain transaction belongs to this actor", errLayoutMutationPending)
	}
	if layout == nil {
		return fmt.Errorf("%w: Garage layout is unavailable while completing role-only site drain", errLayoutMutationPending)
	}
	currentRoles := make(map[string]struct{}, len(layout.Roles))
	for i := range layout.Roles {
		currentRoles[layout.Roles[i].ID] = struct{}{}
	}
	for _, nodeID := range proof.RoleRemovalNodeIDs {
		if _, present := currentRoles[nodeID]; present {
			return fmt.Errorf("%w: role-only drain target %s is still present in the settled Garage layout", errLayoutMutationPending, shortID(nodeID))
		}
	}
	next := copyBlockResyncProof(proof)
	next.LayoutVersion = layout.Version
	next.VerificationNodeIDs = nil
	next.RepairBaselines = nil
	next.RepairWorkerIDs = nil
	next.ResyncErrorBaselines = nil
	next.QueueLength = 0
	next.ErrorCount = 0
	next.RequiresEmptyQueue = false
	next.QuietSince = nil
	if next.CompletedAt == nil {
		completedAt := metav1.Now()
		next.CompletedAt = &completedAt
	}
	return updateClusterStorageDrainProof(
		ctx, kubeClient, cluster, storageDrainRevisionFromStatus(cluster.Status.StorageDrain), next,
		message,
	)
}

func completeRoleOnlyClusterDrain(
	ctx context.Context,
	kubeClient client.Client,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
) error {
	return completeRoleOnlyDrain(
		ctx, kubeClient, cluster, storageDrainActorForCluster(cluster), layout,
		"GarageCluster owns no positive-capacity source role and every exact role-removal target is absent from the settled layout; prepared deletion is complete",
	)
}

func completeRoleOnlyGarageNodeDrain(
	ctx context.Context,
	kubeClient client.Client,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
) error {
	return completeRoleOnlyDrain(
		ctx, kubeClient, cluster, storageDrainActorForNode(node), layout,
		"Capacity-less GarageNode role is absent and its normal metadata layout history settled; terminal role-retirement handoff is complete",
	)
}
