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
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func (r *GarageClusterReconciler) prepareGarageClusterDrain(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	if cluster == nil || !cluster.HasStorageTier() ||
		cluster.EffectiveDeletionPolicy() != garagev1beta2.DeletionPolicyDrain {
		return false, fmt.Errorf(
			"annotation %s requires a storage GarageCluster with explicit spec.deletionPolicy: Drain",
			garagev1beta1.AnnotationDrain,
		)
	}
	actor := storageDrainActorForCluster(cluster)
	if proof := clusterStorageDrainProof(cluster.Status.StorageDrain); proof != nil &&
		!sameStorageDrainActor(proof.Actor, actor) {
		return false, fmt.Errorf(
			"%w: storage-drain transaction %s is owned by %s %s/%s",
			errLayoutMutationPending, proof.TransactionID, proof.Actor.Kind,
			proof.Actor.Namespace, proof.Actor.Name,
		)
	}

	knownNodeIDs, err := r.collectGarageNodeIDs(ctx, cluster)
	if err != nil {
		return false, fmt.Errorf("building exact local identity inventory for prepared Drain: %w", err)
	}
	legacyStorageNodeIDs, err := r.collectLiveLegacyStorageNodeIDs(ctx, cluster)
	if err != nil {
		return false, fmt.Errorf("building exact legacy storage identity inventory for prepared Drain: %w", err)
	}
	for nodeID := range legacyStorageNodeIDs {
		knownNodeIDs[nodeID] = true
	}
	if err := r.removeNodesFromLayout(ctx, cluster, knownNodeIDs); err != nil {
		return false, err
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) || proof.CompletedAt == nil {
		return false, fmt.Errorf("%w: cluster-wide source-to-destination proof has not reached its terminal state", errLayoutMutationPending)
	}
	return true, nil
}

// prepareGarageNodeDeletionDrain requests and waits for the GarageNode
// controller's reversible prepare operation. It never removes a role and calls
// Delete in one parent reconcile: the drain annotation first keeps ordinary
// node reconciliation from re-adding the role, and DELETE admission later
// requires this exact actor's terminal proof.
func (r *GarageClusterReconciler) prepareGarageNodeDeletionDrain(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	node *garagev1beta1.GarageNode,
) error {
	if node == nil || node.Spec.Gateway {
		return nil
	}
	if node.Status.ParentDeletionRequestGeneration != cluster.Generation {
		apply := func() {
			node.Status.ParentDeletionRequestGeneration = cluster.Generation
		}
		apply()
		if err := UpdateStatusWithRetry(ctx, r.Client, node, apply); err != nil {
			return fmt.Errorf("recording parent-owned deletion intent for GarageNode %s: %w", node.Name, err)
		}
	}
	needsUpdate := false
	if node.Annotations == nil {
		node.Annotations = make(map[string]string)
	}
	if node.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
		node.Annotations[garagev1beta1.AnnotationDrain] = annotationTrue
		needsUpdate = true
	}
	if needsUpdate {
		if err := r.Update(ctx, node); err != nil {
			return fmt.Errorf("requesting reversible drain preparation for GarageNode %s: %w", node.Name, err)
		}
		return fmt.Errorf(
			"%w: requested reversible drain preparation for GarageNode %s; waiting for ConditionDrainPrepared=True",
			errLayoutMutationPending, node.Name,
		)
	}
	if garageNodePreparedWithoutLayout(node) {
		return nil
	}

	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil {
		return fmt.Errorf("resolving durable GarageNode identity before parent deletion handoff: %w", err)
	}
	if nodeID == "" {
		return fmt.Errorf("%w: waiting for GarageNode %s to prove that no identity-bearing process exists", errLayoutMutationPending, node.Name)
	}
	prepared, err := completedGarageNodeDrainAuthorizesFinalization(node, cluster)
	if err != nil {
		return fmt.Errorf("validating GarageNode %s terminal deletion handoff: %w", node.Name, err)
	}
	if !prepared {
		message := fmt.Sprintf("waiting for GarageNode %s to complete reversible source-to-destination drain preparation", node.Name)
		if condition := meta.FindStatusCondition(node.Status.Conditions, garagev1beta1.ConditionDrainPrepared); condition != nil && condition.Message != "" {
			message += ": " + condition.Message
		}
		return fmt.Errorf("%w: %s", errLayoutMutationPending, message)
	}
	return nil
}

func garageNodePreparedWithoutLayout(node *garagev1beta1.GarageNode) bool {
	if node == nil || node.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
		return false
	}
	// PreparedNotInLayout is reserved for an object that never acquired any
	// durable Garage identity and whose managed workload was proved absent. A
	// known ID can have a committed role even when one asynchronously updated
	// Admin endpoint temporarily omits it, so every non-empty identity must use
	// the full terminal storage-drain proof.
	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil || nodeID != "" {
		return false
	}
	condition := meta.FindStatusCondition(node.Status.Conditions, garagev1beta1.ConditionDrainPrepared)
	return condition != nil && condition.Status == metav1.ConditionTrue &&
		condition.Reason == garagev1beta1.ReasonNodeDrainPreparedNotInLayout &&
		condition.ObservedGeneration == node.Generation
}

// lostSourceGarageClient is the cluster-wide Admin client used for every
// acknowledged lost-source step. It never targets the lost slot's own Pod.
func (r *GarageNodeReconciler) lostSourceGarageClient(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (*garage.Client, error) {
	if r.lostSourceGarageClientGetter != nil {
		return r.lostSourceGarageClientGetter(ctx, cluster)
	}
	return GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
}

func garageNodeAcknowledgesLostSource(node *garagev1beta1.GarageNode, nodeID string) bool {
	return node != nil && node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue &&
		canonicalGarageNodeID(node.Annotations[garagev1beta1.AnnotationAcknowledgeLostSource]) == canonicalGarageNodeID(nodeID) &&
		canonicalGarageNodeID(nodeID) != ""
}

func unavailableNodeIDIncludes(nodeIDs []string, nodeID string) bool {
	nodeID = canonicalGarageNodeID(nodeID)
	for _, candidate := range nodeIDs {
		if canonicalGarageNodeID(candidate) == nodeID && nodeID != "" {
			return true
		}
	}
	return false
}

func (r *GarageNodeReconciler) managedGarageNodeProcessAbsent(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return false, nil
	}
	if isNodeLocalPoolBacked(node) {
		pods := &corev1.PodList{}
		if err := r.nodeLocalPoolReader().List(ctx, pods,
			client.InNamespace(node.Namespace),
			client.MatchingLabels(map[string]string{
				labelCluster:       cluster.Name,
				labelTier:          tierStorage,
				labelNodeLocalPool: node.Spec.NodeLocalPoolName,
			}),
		); err != nil {
			return false, err
		}
		for i := range pods.Items {
			if pods.Items[i].Spec.NodeName == node.Spec.KubernetesNodeName {
				return false, nil
			}
		}
		return true, nil
	}
	pod := &corev1.Pod{}
	err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name + "-0"}, pod)
	if apierrors.IsNotFound(err) {
		// A missing pod alone is not proof that this identity never existed: an
		// earlier process may have committed a Garage role before disappearing.
		// Only the absence of both the pod and its identity-bearing StatefulSet
		// proves that a managed process was never provisioned. Once an STS has
		// existed, status.nodeId (persisted before Apply) is the required identity
		// evidence; old-version ambiguity remains fail-closed.
		statefulSet := &appsv1.StatefulSet{}
		stsErr := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name}, statefulSet)
		if apierrors.IsNotFound(stsErr) {
			return true, nil
		}
		if stsErr != nil {
			return false, stsErr
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func (r *GarageNodeReconciler) preflightAndFenceManagedGarageNodeLostSource(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layoutOwner *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	nodeID string,
) (bool, error) {
	if err := requireGarageNodeLostSourceDown(ctx, node, layoutOwner, garageClient, nodeID); err != nil {
		return false, err
	}
	if err := r.requireManagedLostSourceReplacementUnassigned(ctx, node, cluster, garageClient, nodeID); err != nil {
		return false, err
	}
	return r.fenceManagedGarageNodeLostSource(ctx, node, cluster)
}

// requireManagedLostSourceReplacementUnassigned closes the dual-identity
// boundary for an in-place metadata wipe. Before fencing the current Pod, use
// its live IP-to-Garage-ID mapping to prove that any replacement identity has
// neither a committed nor staged role. If it already has a role, safely
// retiring both identities requires an explicit dual-source plan outside the
// single lost-source transaction.
func (r *GarageNodeReconciler) requireManagedLostSourceReplacementUnassigned(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	lostNodeID string,
) error {
	if node == nil || node.Spec.External != nil {
		return nil
	}
	absent, err := managedGarageNodePodAbsent(ctx, r.nodeLocalPoolReader(), node)
	if err != nil {
		return fmt.Errorf("%w: checking for a replacement process before lost-source fencing: %v", errLayoutMutationPending, err)
	}
	if absent {
		return nil
	}
	podIPs, err := r.getPodIPs(ctx, node, cluster)
	if err != nil {
		return fmt.Errorf("%w: identifying the current managed process before lost-source fencing: %v", errLayoutMutationPending, err)
	}
	currentNodeID, err := r.discoverNodeIDFromAdminAPI(ctx, garageClient, podIPs)
	if err != nil {
		return fmt.Errorf("%w: proving the current managed process has no replacement role before lost-source fencing: %v", errLayoutMutationPending, err)
	}
	if strings.TrimSpace(currentNodeID) == strings.TrimSpace(lostNodeID) {
		return nil
	}
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("%w: checking replacement identity %s before lost-source fencing: %v", errLayoutMutationPending, shortID(currentNodeID), err)
	}
	for i := range layout.Roles {
		if layout.Roles[i].ID == currentNodeID {
			return fmt.Errorf(
				"%w: current managed process serves replacement Garage identity %s, which already has a committed role; refusing to fence it as part of lost-source recovery for %s because both roles require an explicit dual-identity recovery plan",
				errUnsafeLayoutRoleRemoval, shortID(currentNodeID), shortID(lostNodeID),
			)
		}
	}
	for i := range layout.StagedRoleChanges {
		if layout.StagedRoleChanges[i].ID == currentNodeID {
			return fmt.Errorf(
				"%w: current managed process serves replacement Garage identity %s, which has a staged layout change; revert or complete the global staging transaction before lost-source recovery for %s",
				errLayoutMutationPending, shortID(currentNodeID), shortID(lostNodeID),
			)
		}
	}
	return nil
}

func (r *GarageNodeReconciler) prepareGarageNodeDrain(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	layoutOwner *garagev1beta2.GarageCluster,
) (bool, bool, error) {
	if node == nil || cluster == nil || layoutOwner == nil || node.Spec.Gateway {
		return false, false, fmt.Errorf("positive-capacity GarageNode drain preparation requires a node and canonical layout owner")
	}
	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil {
		return false, false, fmt.Errorf("resolving durable GarageNode identity before drain preparation: %w", err)
	}
	if nodeID == "" {
		absent, err := r.managedGarageNodeProcessAbsent(ctx, node, cluster)
		if err != nil {
			return false, false, fmt.Errorf("checking whether GarageNode %s has an identity-bearing process: %w", node.Name, err)
		}
		if absent {
			return true, true, nil
		}
		return false, false, fmt.Errorf("%w: GarageNode %s has a live or externally managed process but has not discovered its durable Garage node ID", errLayoutMutationPending, node.Name)
	}
	var garageClient *garage.Client
	if garageNodeAcknowledgesLostSource(node, nodeID) && node.Spec.External == nil {
		// #659: never the lost slot's own Pod. The fence below scales that
		// workload to zero, so the cluster Admin client (a proven peer behind the
		// shared Service, or one exact verified peer Pod) is the only authority.
		garageClient, err = r.lostSourceGarageClient(ctx, cluster)
		if err != nil {
			return false, false, fmt.Errorf("creating Garage client to preflight acknowledged lost source: %w", err)
		}
		fenced, err := r.preflightAndFenceManagedGarageNodeLostSource(
			ctx, node, cluster, layoutOwner, garageClient, nodeID,
		)
		if err != nil {
			return false, false, err
		}
		if !fenced {
			return false, false, fmt.Errorf(
				"%w: fencing the managed workload for acknowledged lost source %s before destination-only recovery",
				errLayoutMutationPending, shortID(nodeID),
			)
		}
	}
	actor := storageDrainActorForNode(node)
	if proof := clusterStorageDrainProof(layoutOwner.Status.StorageDrain); proof != nil &&
		sameStorageDrainActor(proof.Actor, actor) && proof.CompletedAt != nil {
		authorized, authorizeErr := completedGarageNodeDrainAuthorizesFinalization(node, layoutOwner)
		if authorizeErr != nil {
			return false, false, authorizeErr
		}
		if !authorized {
			return false, false, fmt.Errorf("%w: completed storage-drain token did not authorize this GarageNode", errLayoutMutationPending)
		}
		if unavailableNodeIDIncludes(proof.UnavailableSourceNodeIDs, nodeID) {
			if garageClient == nil {
				garageClient, err = r.lostSourceGarageClient(ctx, cluster)
				if err != nil {
					return false, false, fmt.Errorf("creating Garage client to revalidate completed lost-source recovery: %w", err)
				}
			}
			if err := requireGarageNodeLostSourceUnavailable(ctx, r.nodeLocalPoolReader(), node, layoutOwner, garageClient, nodeID); err != nil {
				return false, false, err
			}
			if err := r.requireBlockResyncQuiet(ctx, node, layoutOwner, garageClient); err != nil {
				return false, false, err
			}
		}
		return true, false, nil
	}

	if garageClient == nil {
		if node.Spec.External == nil {
			garageClient, err = r.exactManagedGarageNodeAdminClient(ctx, node, cluster, nodeID)
		} else {
			garageClient, err = GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
		}
		if err != nil {
			return false, false, fmt.Errorf("creating Garage client for reversible drain preparation: %w", err)
		}
	}
	captureAdminEndpoint(node, cluster, r.ClusterDomain)
	mutate := func() error {
		return r.finalize(ctx, node, layoutOwner, garageClient)
	}
	if storageDrainActorMatches(layoutOwner.Status.StorageDrain, actor) {
		err = runLayoutMutationIgnoringStorageDrain(
			ctx, r.layoutMutationCoordinator(), layoutOwner, actor, garageClient, mutate,
		)
	} else {
		err = runLayoutMutation(ctx, r.layoutMutationCoordinator(), layoutOwner, garageClient, mutate)
	}
	if err != nil {
		return false, false, err
	}
	proof := clusterStorageDrainProof(layoutOwner.Status.StorageDrain)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) || proof.CompletedAt == nil {
		return false, false, fmt.Errorf("%w: source-to-destination block proof has not reached its terminal state", errLayoutMutationPending)
	}
	authorized, authorizeErr := completedGarageNodeDrainAuthorizesFinalization(node, layoutOwner)
	if authorizeErr != nil {
		return false, false, authorizeErr
	}
	if !authorized {
		return false, false, fmt.Errorf("%w: terminal source-to-destination proof did not authorize this GarageNode", errLayoutMutationPending)
	}
	return true, false, nil
}

func setGarageNodeDrainPreparedCondition(
	ctx context.Context,
	kubeClient client.Client,
	node *garagev1beta1.GarageNode,
	status metav1.ConditionStatus,
	reason, message string,
) error {
	if kubeClient == nil || node == nil {
		return nil
	}
	apply := func() {
		meta.SetStatusCondition(&node.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionDrainPrepared,
			Status:             status,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: node.Generation,
		})
	}
	apply()
	return UpdateStatusWithRetry(ctx, kubeClient, node, apply)
}

func (r *GarageNodeReconciler) clearCompletedNodeStorageDrain(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	actor := storageDrainActorForNode(node)
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof == nil {
		return nil
	}
	if !sameStorageDrainActor(proof.Actor, actor) {
		return fmt.Errorf("%w: another actor owns status.storageDrain", errLayoutMutationPending)
	}
	if proof.CompletedAt == nil {
		return fmt.Errorf("%w: storage-drain proof is not complete", errLayoutMutationPending)
	}
	return clearCompletedStorageDrain(ctx, r.Client, r.layoutMutationCoordinator(), cluster, proof)
}

// completedGarageNodeDrainAuthorizesFinalization validates the durable handoff
// between reversible drain preparation and Kubernetes deletion. It deliberately
// does not require status.observedGeneration to equal metadata.generation: once
// DELETE has been accepted, ordinary reconciliation cannot refresh that status,
// and the terminal proof is bound to immutable Garage/Kubernetes identities
// rather than to mutable presentation status.
//
// A terminal proof is the point of no return. Its exact actor, target hash, and
// source-process fingerprint were persisted only after the role was absent and
// every required repair/resync observation completed. Re-proving those facts
// during finalization would incorrectly make the expected source teardown a new
// safety prerequisite.
func completedGarageNodeDrainAuthorizesFinalization(
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	if node == nil || cluster == nil {
		return false, nil
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	actor := storageDrainActorForNode(node)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) || proof.CompletedAt == nil {
		return false, nil
	}
	if node.Spec.Gateway {
		nodeID, err := node.ResolvedGarageNodeID()
		if err != nil {
			return false, fmt.Errorf("resolving durable gateway GarageNode identity from terminal role-retirement actor: %w", err)
		}
		if nodeID == "" {
			return false, fmt.Errorf("%w: terminal gateway role-retirement actor has no exact Garage node ID", errLayoutMutationPending)
		}
		if len(proof.RemovedStorageNodeIDs) != 0 {
			return false, fmt.Errorf("%w: gateway terminal proof unexpectedly authorizes positive-capacity removal", errLayoutMutationPending)
		}
		if err := validateTerminalStorageDrain(proof, actor, []string{nodeID}, nil); err != nil {
			return false, err
		}
		return true, nil
	}
	if node.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
		return false, fmt.Errorf("%w: terminal storage-drain actor no longer carries the immutable drain request", errLayoutMutationPending)
	}
	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil {
		return false, fmt.Errorf("resolving durable GarageNode identity from terminal drain actor: %w", err)
	}
	if nodeID == "" {
		return false, fmt.Errorf("%w: terminal storage-drain actor has no exact Garage node ID", errLayoutMutationPending)
	}
	if err := validateTerminalStorageDrain(proof, actor, []string{nodeID}, []string{nodeID}); err != nil {
		return false, err
	}

	if storageDrainUnavailableSourceIncludes(proof, nodeID) {
		if !garageNodeAcknowledgesLostSource(node, nodeID) {
			return false, fmt.Errorf("%w: unavailable-source proof is missing the exact immutable lost-source acknowledgement", errLayoutMutationPending)
		}
		return true, nil
	}
	if node.Spec.External == nil {
		// The exact Pod UID was a live pre-completion invariant. Preserve that
		// fingerprint in the terminal proof, but do not compare it with mutable
		// GarageNode status after the point of no return: a stale status writer or
		// same-disk Pod restart must not make an already-safe DELETE impossible.
		if strings.TrimSpace(proof.ManagedPodUIDs[nodeID]) == "" {
			return false, fmt.Errorf("%w: terminal storage-drain proof has no exact managed source Pod UID", errLayoutMutationPending)
		}
	}
	return true, nil
}

// completedGarageClusterDrainAuthorizesFinalization validates the same durable
// DELETE/finalizer handoff for a cluster-wide Drain. A valid terminal token is
// intentionally sufficient after admission: finalization must continue when
// the already-retired local Admin endpoint and source workloads disappear.
func completedGarageClusterDrainAuthorizesFinalization(
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	if cluster == nil {
		return false, nil
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	actor := storageDrainActorForCluster(cluster)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) || proof.CompletedAt == nil {
		return false, nil
	}
	if err := validateTerminalStorageDrain(proof, actor, nil, nil); err != nil {
		return false, err
	}
	return true, nil
}

func clearCompletedStorageDrain(
	ctx context.Context,
	kubeClient client.Client,
	coordinator *LayoutMutationCoordinator,
	cluster *garagev1beta2.GarageCluster,
	proof *blockResyncProof,
) error {
	if proof == nil || proof.CompletedAt == nil {
		return fmt.Errorf("%w: storage-drain proof is not complete", errLayoutMutationPending)
	}
	expected := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
	if err := updateClusterStorageDrainProof(
		ctx, kubeClient, cluster, expected, nil,
		fmt.Sprintf("Storage drain %s completed", proof.TransactionID),
	); err != nil {
		return err
	}
	coordinator.EndStorageDrain(
		layoutOwnerKey(cluster), layoutRolloutOwnerID(cluster), proof.Actor.UID, proof.TransactionID, proof.TargetHash,
	)
	return nil
}

// abortStorageDrain clears an incomplete transaction only after its caller has
// proved that the target role is still present and Garage's staging area no
// longer contains the attempted removal. That invariant makes a failed prepare
// reversible: replacement capacity/spec changes are not held behind a drain
// lock for a role that never left the layout.
func abortStorageDrain(
	ctx context.Context,
	kubeClient client.Client,
	coordinator *LayoutMutationCoordinator,
	cluster *garagev1beta2.GarageCluster,
	proof *blockResyncProof,
	message string,
) error {
	if proof == nil {
		return nil
	}
	expected := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
	if err := updateClusterStorageDrainProof(ctx, kubeClient, cluster, expected, nil, message); err != nil {
		return err
	}
	coordinator.EndStorageDrain(
		layoutOwnerKey(cluster), layoutRolloutOwnerID(cluster), proof.Actor.UID, proof.TransactionID, proof.TargetHash,
	)
	return nil
}

func (r *GarageNodeReconciler) recoverNodeDrainApplyFailure(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	intended []garage.NodeRoleChange,
	cause error,
) error {
	if node == nil || cluster == nil || len(intended) != 1 {
		return cause
	}
	fresh, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf(
			"%w: Garage returned an error while applying removal and the committed role could not be re-read; keeping the live node and durable transaction for recovery: %v (re-read: %v)",
			errLayoutMutationPending, cause, err,
		)
	}
	targetPresent := false
	for i := range fresh.Roles {
		if fresh.Roles[i].ID == intended[0].ID {
			targetPresent = true
			break
		}
	}
	if !targetPresent {
		// The HTTP response may have been lost after Garage committed Apply. Do
		// not revert or clear the durable intent; the next reconcile resumes the
		// block proof while the source remains live.
		return fmt.Errorf(
			"%w: Garage removal appears committed despite an Apply error; keeping the durable transaction and continuing proof: %v",
			errLayoutMutationPending, cause,
		)
	}
	if err := requireExclusiveStagedLayoutChanges(fresh, intended, nil, false); err != nil {
		return fmt.Errorf(
			"%w: target role is still present after Apply failed, but Garage's global staging area is no longer exclusively owned; keeping the node live for explicit recovery: %v (apply: %v)",
			errLayoutMutationPending, err, cause,
		)
	}
	if len(fresh.StagedRoleChanges) > 0 || fresh.StagedParameters != nil {
		if err := garageClient.RevertClusterLayout(ctx); err != nil {
			return fmt.Errorf(
				"%w: target role is still present but reverting its failed staged removal failed; keeping the node live: %v (apply: %v)",
				errLayoutMutationPending, err, cause,
			)
		}
	}
	verified, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("%w: verifying reverted Garage drain preparation: %v", errLayoutMutationPending, err)
	}
	targetPresent = false
	for i := range verified.Roles {
		if verified.Roles[i].ID == intended[0].ID {
			targetPresent = true
			break
		}
	}
	if !targetPresent || len(verified.StagedRoleChanges) > 0 || verified.StagedParameters != nil {
		return fmt.Errorf(
			"%w: failed drain preparation did not return to an exact role-present, staging-empty state; keeping the node live for explicit recovery",
			errLayoutMutationPending,
		)
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof != nil && sameStorageDrainActor(proof.Actor, storageDrainActorForNode(node)) {
		if err := abortStorageDrain(
			ctx, r.Client, r.layoutMutationCoordinator(), cluster, proof,
			fmt.Sprintf("Reverted failed storage-drain preparation for GarageNode %s while its role remained active", node.Name),
		); err != nil {
			return fmt.Errorf("%w: reverted Garage staging but could not release the durable drain transaction: %v", errLayoutMutationPending, err)
		}
	}
	return fmt.Errorf("reverted failed GarageNode drain preparation while the role remained live: %w", cause)
}

func (r *GarageClusterReconciler) recoverClusterDrainApplyFailure(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	intended []garage.NodeRoleChange,
	cause error,
) error {
	if cluster == nil || len(intended) == 0 {
		return cause
	}
	fresh, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf(
			"%w: Garage returned an error while applying the site removal and committed roles could not be re-read; keeping every process live and the transaction durable: %v (re-read: %v)",
			errLayoutMutationPending, cause, err,
		)
	}
	present := make(map[string]struct{}, len(fresh.Roles))
	for i := range fresh.Roles {
		present[fresh.Roles[i].ID] = struct{}{}
	}
	for i := range intended {
		if _, stillPresent := present[intended[i].ID]; !stillPresent {
			return fmt.Errorf(
				"%w: Garage site removal appears committed despite an Apply error; keeping the durable transaction and continuing proof: %v",
				errLayoutMutationPending, cause,
			)
		}
	}
	if err := requireExclusiveStagedLayoutChanges(fresh, intended, nil, false); err != nil {
		return fmt.Errorf(
			"%w: all target roles remain after Apply failed, but Garage's staging area is no longer exclusively owned; keeping site processes live: %v (apply: %v)",
			errLayoutMutationPending, err, cause,
		)
	}
	if len(fresh.StagedRoleChanges) > 0 || fresh.StagedParameters != nil {
		if err := garageClient.RevertClusterLayout(ctx); err != nil {
			return fmt.Errorf("%w: reverting failed staged site removal: %v (apply: %v)", errLayoutMutationPending, err, cause)
		}
	}
	verified, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("%w: verifying reverted Garage site drain preparation: %v", errLayoutMutationPending, err)
	}
	present = make(map[string]struct{}, len(verified.Roles))
	for i := range verified.Roles {
		present[verified.Roles[i].ID] = struct{}{}
	}
	for i := range intended {
		if _, stillPresent := present[intended[i].ID]; !stillPresent {
			return fmt.Errorf("%w: a site role disappeared while verifying failed-Apply recovery", errLayoutMutationPending)
		}
	}
	if len(verified.StagedRoleChanges) > 0 || verified.StagedParameters != nil {
		return fmt.Errorf("%w: Garage staging was not empty after reverting failed site drain preparation", errLayoutMutationPending)
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof != nil && sameStorageDrainActor(proof.Actor, storageDrainActorForCluster(cluster)) {
		if err := abortStorageDrain(
			ctx, r.Client, r.layoutMutationCoordinator(), cluster, proof,
			fmt.Sprintf("Reverted failed prepared Drain for GarageCluster %s/%s while every role remained active", cluster.Namespace, cluster.Name),
		); err != nil {
			return fmt.Errorf("%w: reverted Garage staging but could not release the site drain transaction: %v", errLayoutMutationPending, err)
		}
	}
	return fmt.Errorf("reverted failed GarageCluster drain preparation while every role remained live: %w", cause)
}

// recoverOrphanedStorageDrain clears the narrow crash window in which a
// deleting GarageNode successfully releases its finalizer and then disappears
// before status.storageDrain can be cleared. CompletedAt is the durable point
// of no return: it was written only after the exact target had left the layout
// and source/destination repair-resync evidence completed. Once the actor finalizer is
// gone, its pod may already be disappearing, so trying to re-prove against that
// expected teardown would itself make recovery impossible. An incomplete
// orphan remains fail-closed because no surviving Kubernetes object is
// authorized to re-remove a target.
func (r *GarageClusterReconciler) recoverOrphanedStorageDrain(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof == nil {
		return false, nil
	}
	if cluster.Status.StorageRollout == nil {
		if err := r.releaseAllStorageRolloutPersistentVolumeClaims(ctx, cluster); err != nil {
			return true, fmt.Errorf("releasing stale rollout PVC protection behind durable storage drain: %w", err)
		}
	}
	if proof.Actor.Kind != kindGarageNode {
		return true, nil
	}

	actorNode := &garagev1beta1.GarageNode{}
	err := r.Get(ctx, types.NamespacedName{Namespace: proof.Actor.Namespace, Name: proof.Actor.Name}, actorNode)
	actorOwnsFinalizer := false
	if err == nil && actorNode.UID == proof.Actor.UID {
		for _, finalizer := range actorNode.Finalizers {
			if finalizer == garageNodeFinalizer {
				actorOwnsFinalizer = true
				break
			}
		}
		if actorOwnsFinalizer {
			if proof.CompletedAt != nil && actorNode.DeletionTimestamp.IsZero() &&
				actorNode.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue &&
				actorNode.Status.ParentDeletionRequestGeneration == cluster.Generation {
				for _, lostNodeID := range proof.UnavailableSourceNodeIDs {
					if !blockResyncIntentIncludes(proof, lostNodeID) {
						continue
					}
					garageClient, clientErr := GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
					if clientErr != nil {
						return true, fmt.Errorf("revalidating completed lost-source drain before automatic GarageNode deletion: %w", clientErr)
					}
					if unavailableErr := requireGarageNodeLostSourceUnavailable(
						ctx, r.safetyReader(), actorNode, cluster, garageClient, lostNodeID,
					); unavailableErr != nil {
						return true, unavailableErr
					}
					if proofErr := requireClusterStorageDrainSafety(
						ctx, r.Client, r.safetyReader(), r.layoutMutationCoordinator(), cluster,
						proof.Actor, garageClient, r.blockResyncObservationGetter, r.blockRepairLauncher,
						r.clusterHealthGetter, r.blockResyncQuietPeriod,
					); proofErr != nil {
						return true, proofErr
					}
				}
				// The status handoff distinguishes a parent-owned Auto/node-local-pool
				// scale-down from a user's prepare-only drain and cannot be forged or
				// removed through ordinary metadata updates. The terminal proof was
				// persisted before this DELETE, so admission can verify the exact
				// actor, targets, and CompletedAt without a deletionTimestamp race.
				if err := r.Delete(ctx, actorNode); err != nil && !apierrors.IsNotFound(err) {
					return true, fmt.Errorf("deleting automatically prepared GarageNode %s/%s: %w", actorNode.Namespace, actorNode.Name, err)
				}
			}
			return true, nil
		}
	} else if err != nil && !apierrors.IsNotFound(err) {
		return true, fmt.Errorf("checking storage-drain actor before recovery: %w", err)
	}

	if proof.CompletedAt == nil {
		message := fmt.Sprintf(
			"Storage drain %s is orphaned: GarageNode %s/%s UID %s no longer owns its finalizer before terminal proof; manual recovery is required",
			proof.TransactionID, proof.Actor.Namespace, proof.Actor.Name, proof.Actor.UID,
		)
		apply := func() {
			setStorageDrainCondition(cluster, metav1.ConditionFalse, garagev1beta1.ReasonStorageDraining, message)
		}
		apply()
		if err := UpdateStatusWithRetry(ctx, r.Client, cluster, apply); err != nil {
			return true, err
		}
		return true, nil
	}

	if err := clearCompletedStorageDrain(ctx, r.Client, r.layoutMutationCoordinator(), cluster, proof); err != nil {
		return true, err
	}
	return false, nil
}
