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
	stderrors "errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// attemptOrphanedFinalize tries a best-effort layout removal when the parent
// GarageCluster CR has already been deleted. Returns nil when there is nothing
// to do (no captured endpoint, no node ID, or remote token secret already
// gone). Returns an error on a real RPC failure so the caller can log it, but
// the caller MUST release the finalizer regardless — we never block teardown
// on this best-effort cleanup.
func (r *GarageNodeReconciler) attemptOrphanedFinalize(ctx context.Context, node *garagev1beta1.GarageNode) error {
	if node.Status.NodeID == "" {
		return nil
	}
	if node.Status.ClusterAdminEndpoint == "" || node.Status.ClusterAdminTokenSecretRef == nil {
		// No captured endpoint to call. For unified clusters this is fine —
		// the cluster finalizer already removed the layout entry. For edge
		// gateways this means we never reached a successful reconcile that
		// captured the endpoint; a manual `garage layout remove` is needed.
		return nil
	}

	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      node.Status.ClusterAdminTokenSecretRef.Name,
		Namespace: node.Namespace,
	}, secret); err != nil {
		if errors.IsNotFound(err) {
			// Secret is already gone — we can't authenticate to the remote
			// admin API. Nothing more to do.
			return nil
		}
		return fmt.Errorf("get admin token secret %s: %w", node.Status.ClusterAdminTokenSecretRef.Name, err)
	}
	tokenKey := node.Status.ClusterAdminTokenSecretRef.Key
	if tokenKey == "" {
		tokenKey = DefaultAdminTokenKey
	}
	tokenData, ok := secret.Data[tokenKey]
	if !ok || len(tokenData) == 0 {
		return fmt.Errorf("admin token secret %s missing key %q", secret.Name, tokenKey)
	}

	// The captured endpoint came from spec.connectTo.adminApiEndpoint. Apply the
	// same endpoint check as the other connectTo client paths before sending the
	// token; cleanup is best-effort, so skip rather than fail teardown.
	if err := garageconfig.ValidateAdminAPIEndpoint(node.Status.ClusterAdminEndpoint, "status.clusterAdminEndpoint"); err != nil {
		logf.FromContext(ctx).V(1).Info("Skipping orphaned GarageNode layout cleanup: captured admin endpoint is not valid",
			"node", node.Name, "error", err.Error())
		return nil
	}

	cctx, cancel := context.WithTimeout(ctx, finalizeOrphanedTimeout)
	defer cancel()

	client := garage.NewClient(node.Status.ClusterAdminEndpoint, string(tokenData))
	syntheticCluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{
		Name:      node.Spec.ClusterRef.Name,
		Namespace: node.Namespace,
	}}
	return runLayoutMutation(cctx, r.layoutMutationCoordinator(), syntheticCluster, client, func() error {
		return r.removeNodeFromExternalLayout(cctx, node, client)
	})
}

// removeNodeFromExternalLayout stages and applies a layout removal for the
// node against an arbitrary admin client. Mirrors the relevant logic in
// finalize() but without the "last storage node" / gateway-specific
// skip-dead-nodes guard rails — when called from the orphaned path, the
// parent cluster is already gone and the remote cluster will reconcile
// independently.
func (r *GarageNodeReconciler) removeNodeFromExternalLayout(ctx context.Context, node *garagev1beta1.GarageNode, garageClient *garage.Client) error {
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("get cluster layout: %w", err)
	}

	inLayout := false
	for _, role := range layout.Roles {
		if role.ID == node.Status.NodeID {
			inLayout = true
			break
		}
	}
	if !inLayout {
		return nil
	}

	updates := []garage.NodeRoleChange{{ID: node.Status.NodeID, Remove: true}}
	if _, err := stageAndApplyExclusiveLayout(ctx, garageClient, layout, updates, nil, func() error {
		if err := garageClient.UpdateClusterLayout(ctx, updates); err != nil {
			return fmt.Errorf("stage node removal: %w", err)
		}
		return nil
	}); err != nil {
		if garage.IsReplicationConstraint(err) {
			// Best-effort cleanup; admin will need to add capacity or
			// reduce replication to actually drop this entry.
			return nil
		}
		return fmt.Errorf("apply layout removal: %w", err)
	}
	return nil
}

// captureAdminEndpoint stores the resolved admin endpoint + token reference
// on the GarageNode status so a delete-time finalizer can still attempt a
// layout removal against an external cluster after the parent GarageCluster
// CR has been deleted. For unified clusters this captures the in-cluster svc
// FQDN; the captured value is still useful for diagnostics (e.g. `kubectl
// describe garagenode`) even when no orphaned-finalize attempt fires.
func captureAdminEndpoint(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster, clusterDomain string) {
	// Edge-gateway: layout lives on the external storage cluster.
	if cluster.HasGatewayTier() && cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.AdminAPIEndpoint != "" {
		if cluster.Spec.ConnectTo.AdminTokenSecretRef == nil {
			return
		}
		node.Status.ClusterAdminEndpoint = cluster.Spec.ConnectTo.AdminAPIEndpoint
		ref := *cluster.Spec.ConnectTo.AdminTokenSecretRef
		node.Status.ClusterAdminTokenSecretRef = &ref
		return
	}
	// Unified / storage-only: layout lives on the local cluster admin.
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.AdminTokenSecretRef != nil {
		adminPort := getAdminPort(cluster)
		node.Status.ClusterAdminEndpoint = "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, clusterDomain)
		ref := *cluster.Spec.Admin.AdminTokenSecretRef
		node.Status.ClusterAdminTokenSecretRef = &ref
	}
}

// removeStaleNodeRole drops a node_id's role from the layout. reconcileNode
// calls it automatically only when a managed gateway's discovered identity no
// longer matches status.NodeID: neither the old nor replacement role stores
// blocks, so that transition is safe. A positive-capacity identity replacement
// is held unassigned earlier and must use the explicit lost-source workflow.
// The storage branches below remain as a defensive boundary for in-flight
// upgrade/recovery state and fail closed unless normal source/destination proof
// can identify a live source or the administrator acknowledges one is lost.
func (r *GarageNodeReconciler) removeStaleNodeRole(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	garageClient *garage.Client,
	staleNodeID string,
	layoutOwner *garagev1beta2.GarageCluster,
) error {
	log := logf.FromContext(ctx)
	if layoutOwner == nil {
		return fmt.Errorf("canonical Garage layout owner is required")
	}

	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("get cluster layout: %w", err)
	}

	var staleRole *garage.LayoutRole
	storageNodeCount := 0
	for i := range layout.Roles {
		role := &layout.Roles[i]
		if role.Capacity != nil && *role.Capacity > 0 {
			storageNodeCount++
		}
		if role.ID == staleNodeID {
			staleRole = role
		}
	}
	if staleRole == nil {
		proof := clusterStorageDrainProof(layoutOwner.Status.StorageDrain)
		if node.Spec.Gateway && proof != nil && sameStorageDrainActor(proof.Actor, storageDrainActorForNode(node)) {
			if len(proof.RemovedStorageNodeIDs) != 0 || !storageDrainRoleIntentIncludes(proof, staleNodeID) {
				return fmt.Errorf("%w: gateway identity retirement has an invalid durable role-only target", errLayoutMutationPending)
			}
			if err := requireCapacitylessGatewayRetirementSettled(ctx, garageClient); err != nil {
				return err
			}
			if proof.CompletedAt == nil {
				if err := completeRoleOnlyGarageNodeDrain(ctx, r.Client, node, layoutOwner, layout); err != nil {
					return err
				}
			}
		}
		if blockResyncIntentIncludes(proof, staleNodeID) || garageNodeStoresBlocks(node) {
			// The spec/status identity is a backwards-compatible fallback for an
			// operator upgrade that observes an already-removed role. New removals
			// always persist this exact intent before Apply below.
			if err := r.ensureNodeBlockResyncIntent(ctx, node, layoutOwner, layout, []string{staleNodeID}); err != nil {
				return fmt.Errorf("%w: recording stale storage identity removal: %v", errLayoutMutationPending, err)
			}
			if err := waitForStorageRoleDrain(ctx, garageClient, staleNodeID); err != nil {
				return fmt.Errorf("%w: waiting for stale storage identity layout history: %v", errLayoutMutationPending, err)
			}
			if err := r.requireBlockResyncQuiet(ctx, node, layoutOwner, garageClient); err != nil {
				return fmt.Errorf("%w: waiting for stale storage identity block migration: %v", errLayoutMutationPending, err)
			}
		}
		return nil
	}

	if layoutWritesBlocked(ctx) {
		return newAwaitingLayoutWriterError(garagev1beta1.ReasonPendingRoleRemoval,
			"stale layout role %s of GarageNode %s must be removed by the layout writer site",
			shortID(staleNodeID), node.Name)
	}
	isStorageNode := staleRole.Capacity != nil && *staleRole.Capacity > 0
	if isStorageNode && storageNodeCount <= 1 {
		log.Info("Refusing to remove last storage node role even though it is stale",
			"staleNodeID", staleNodeID, "storageNodes", storageNodeCount)
		return fmt.Errorf("%w: stale node %s is the last positive-capacity storage role", errUnsafeLayoutRoleRemoval, staleNodeID)
	}
	if isStorageNode {
		if err := r.ensureNodeBlockResyncIntent(ctx, node, layoutOwner, layout, []string{staleNodeID}); err != nil {
			return err
		}
		if err := requireStorageDrainAuthorizedTargets(
			layoutOwner, storageDrainActorForNode(node), []string{staleNodeID}, []string{staleNodeID},
		); err != nil {
			return err
		}
	} else if node.Spec.Gateway {
		if err := r.ensureCapacitylessGarageNodeRetirementIntent(ctx, node, layoutOwner, []string{staleNodeID}); err != nil {
			return err
		}
		if err := requireStorageDrainAuthorizedTargets(
			layoutOwner, storageDrainActorForNode(node), []string{staleNodeID}, nil,
		); err != nil {
			return err
		}
	}

	updates := []garage.NodeRoleChange{{ID: staleNodeID, Remove: true}}
	var beforeApply func(*garage.ClusterLayout) error
	if isStorageNode {
		beforeApply = func(staged *garage.ClusterLayout) error {
			return requireStorageDrainBeforeApply(
				ctx, r.Client, r.nodeLocalPoolReader(), layoutOwner, garageClient, staged, r.clusterHealthGetter,
			)
		}
	}
	if _, err := stageAndApplyExclusiveLayoutWithCheck(ctx, garageClient, layout, updates, nil, func() error {
		if err := garageClient.UpdateClusterLayout(ctx, updates); err != nil {
			return fmt.Errorf("stage stale role removal: %w", err)
		}
		return nil
	}, beforeApply); err != nil {
		if garage.IsReplicationConstraint(err) {
			log.Info("Cannot remove stale node role yet: would violate replication constraints; will retry",
				"staleNodeID", staleNodeID, "storageNodes", storageNodeCount)
			return fmt.Errorf("%w: stale role removal would violate replication constraints", errUnsafeLayoutRoleRemoval)
		}
		return fmt.Errorf("apply stale role removal: %w", err)
	}
	log.Info("Removed stale node role from layout", "staleNodeID", staleNodeID)

	// Surviving current members normally converge this removal without help;
	// Garage prunes old history from their sync acknowledgements. If another
	// current/down peer or pre-existing version blocks progress, however, the
	// recovery API is global. Automatic reconciliation must wait instead of
	// force-ACKing unrelated peers; an administrator may use the explicit
	// annotation after assessing the whole layout.
	return fmt.Errorf(
		"%w: removed stale role %s; waiting for normal layout convergence or the explicit cluster-wide skip-dead-nodes recovery annotation",
		errLayoutMutationPending, staleNodeID,
	)
}

func (r *GarageNodeReconciler) finalize(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
) error {
	log := logf.FromContext(ctx)

	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil {
		return fmt.Errorf("resolving durable GarageNode identity before finalization: %w", err)
	}
	if nodeID == "" {
		return nil
	}

	log.Info("Removing node from layout", "nodeID", nodeID)

	// Get current layout
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}

	// Check if node is in layout
	inLayout := false
	var nodeRole *garage.LayoutRole
	storageNodeCount := 0
	for i, role := range layout.Roles {
		if role.Capacity != nil && *role.Capacity > 0 {
			storageNodeCount++
		}
		if canonicalGarageNodeID(role.ID) == nodeID {
			inLayout = true
			nodeRole = &layout.Roles[i]
		}
	}

	if !inLayout {
		proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
		if node.Spec.Gateway && proof != nil && sameStorageDrainActor(proof.Actor, storageDrainActorForNode(node)) {
			if len(proof.RemovedStorageNodeIDs) != 0 || !storageDrainRoleIntentIncludes(proof, nodeID) {
				return fmt.Errorf("%w: gateway retirement has an invalid durable role-only target", errLayoutMutationPending)
			}
			if err := requireCapacitylessGatewayRetirementSettled(ctx, garageClient); err != nil {
				return err
			}
			if proof.CompletedAt == nil {
				if err := completeRoleOnlyGarageNodeDrain(ctx, r.Client, node, cluster, layout); err != nil {
					return err
				}
			}
			log.Info("Gateway node role is absent and its metadata layout history settled", "nodeID", nodeID)
			return nil
		}
		if blockResyncIntentIncludes(proof, nodeID) || garageNodeStoresBlocks(node) {
			var intentErr error
			if garageNodeAcknowledgesLostSource(node, nodeID) {
				intentErr = r.ensureNodeLostSourceIntent(ctx, node, cluster, layout, garageClient, nodeID)
			} else {
				intentErr = r.ensureNodeBlockResyncIntent(ctx, node, cluster, layout, []string{nodeID})
			}
			if intentErr != nil {
				return intentErr
			}
			if err := waitForStorageRoleDrain(ctx, garageClient, nodeID); err != nil {
				return err
			}
			if err := r.requireBlockResyncQuiet(ctx, node, cluster, garageClient); err != nil {
				return err
			}
		}
		log.Info("Node role is absent and surviving storage nodes completed the block-resync quiet period")
		return nil
	}

	if layoutWritesBlocked(ctx) {
		// A Follower never removes a role. Hold the finalizer (and so the workload)
		// until the layout writer site has removed it; once the role is gone the
		// read-only path above proves layout history and block migration settled.
		return newAwaitingLayoutWriterError(garagev1beta1.ReasonPendingRoleRemoval,
			"GarageNode %s (%s) still holds a layout role; the layout writer site must remove it",
			node.Name, shortID(nodeID))
	}
	isStorageNode := nodeRole != nil && nodeRole.Capacity != nil && *nodeRole.Capacity > 0
	if isStorageNode && garageNodeAcknowledgesLostSource(node, nodeID) {
		if err := requireGarageNodeLostSourceUnavailable(ctx, r.nodeLocalPoolReader(), node, cluster, garageClient, nodeID); err != nil {
			return err
		}
		for i := range layout.StagedRoleChanges {
			if layout.StagedRoleChanges[i].Remove && canonicalGarageNodeID(layout.StagedRoleChanges[i].ID) == nodeID {
				// #659: a hand-staged removal is the documented first half of
				// dead-node recovery. The operator never applies a staging area it
				// did not write (it may hold unrelated changes), so name the exact
				// remaining step.
				return fmt.Errorf(
					"%w: removal of lost source %s is staged but not applied; review it with `garage layout show` and run `garage layout apply --version %d`, then the operator will verify surviving destinations",
					errLayoutMutationPending, shortID(nodeID), layout.Version+1,
				)
			}
		}
		return fmt.Errorf(
			"%w: lost source %s is still present in the Garage layout; first use Garage's explicit dead-node recovery to remove/apply that exact role and settle layout history, then the operator will verify surviving destinations",
			errLayoutMutationPending, shortID(nodeID),
		)
	}
	if isStorageNode && storageNodeCount <= 1 {
		log.Info("Cannot remove last storage node from layout; retaining GarageNode finalizer",
			"nodeID", nodeID, "storageNodes", storageNodeCount)
		return fmt.Errorf("%w: node %s is the last positive-capacity storage role", errUnsafeLayoutRoleRemoval, nodeID)
	}
	if isStorageNode {
		if err := r.ensureNodeBlockResyncIntent(ctx, node, cluster, layout, []string{nodeID}); err != nil {
			return err
		}
		if err := requireStorageDrainAuthorizedTargets(
			cluster, storageDrainActorForNode(node), []string{nodeID}, []string{nodeID},
		); err != nil {
			return err
		}
	} else if node.Spec.Gateway {
		if err := r.ensureCapacitylessGarageNodeRetirementIntent(ctx, node, cluster, []string{nodeID}); err != nil {
			return err
		}
		if err := requireStorageDrainAuthorizedTargets(
			cluster, storageDrainActorForNode(node), []string{nodeID}, nil,
		); err != nil {
			return err
		}
	}

	// Stage removal
	updates := []garage.NodeRoleChange{{
		ID:     nodeID,
		Remove: true,
	}}

	var beforeApply func(*garage.ClusterLayout) error
	if isStorageNode {
		beforeApply = func(staged *garage.ClusterLayout) error {
			return requireStorageDrainBeforeApply(
				ctx, r.Client, r.nodeLocalPoolReader(), cluster, garageClient, staged, r.clusterHealthGetter,
			)
		}
	}
	if _, err := stageAndApplyExclusiveLayoutWithCheck(ctx, garageClient, layout, updates, nil, func() error {
		if err := garageClient.UpdateClusterLayout(ctx, updates); err != nil {
			return fmt.Errorf("failed to stage node removal: %w", err)
		}
		return nil
	}, beforeApply); err != nil {
		recoveredErr := r.recoverNodeDrainApplyFailure(ctx, node, cluster, garageClient, updates, err)
		if stderrors.Is(recoveredErr, errLayoutMutationPending) {
			return recoveredErr
		}
		if garage.IsReplicationConstraint(err) {
			log.Info("Cannot remove node: would violate replication constraints; retaining GarageNode finalizer. "+
				"Add enough in-layout storage nodes or reduce the replication factor to continue.",
				"nodeID", nodeID, "storageNodes", storageNodeCount)
			return fmt.Errorf("%w: Garage rejected removal of node %s: %v", errUnsafeLayoutRoleRemoval, nodeID, recoveredErr)
		}
		return fmt.Errorf("failed to apply layout removal: %w", recoveredErr)
	}

	// Re-read the committed version. ApplyStagedLayoutChanges does not surface
	// the version it applied, and a concurrent writer may have advanced it past
	// our local target (V+2), so layout.Version+1 is an unreliable guess. The
	// re-read is the only authoritative source of the current version.
	appliedVersion, ok := reReadLayoutVersion(ctx, garageClient)
	if ok {
		log.Info("Removed node from layout", "version", appliedVersion)
	} else {
		log.Info("Removed node from layout (could not re-read committed version)")
	}

	// Applying a storage role removal creates a new current layout, but Garage
	// keeps the previous version active while metadata assignments synchronize.
	// Historical versions may still serve object blocks after those trackers
	// clear, so retain the finalizer, activation label, and pod until every
	// current storage node also reports a durable zero block-resync window.
	if isStorageNode {
		if err := waitForStorageRoleDrain(ctx, garageClient, nodeID); err != nil {
			return err
		}
		if err := r.requireBlockResyncQuiet(ctx, node, cluster, garageClient); err != nil {
			return err
		}
	}

	if node.Spec.Gateway {
		if err := requireCapacitylessGatewayRetirementSettled(ctx, garageClient); err != nil {
			return err
		}
		return fmt.Errorf("%w: gateway role is absent and layout history settled; recording the durable terminal handoff on the next reconcile", errLayoutMutationPending)
	}

	return nil
}

func waitForStorageRoleDrain(ctx context.Context, garageClient *garage.Client, nodeID string) error {
	history, err := garageClient.GetClusterLayoutHistory(ctx)
	if err != nil {
		return fmt.Errorf("checking layout-history drain for storage node %s: %w", nodeID, err)
	}
	if _, stillActive := history.UpdateTrackers[nodeID]; stillActive {
		return fmt.Errorf(
			"%w: storage node %s remains in an active older layout version (current version %d)",
			errLayoutRoleDraining,
			nodeID,
			history.CurrentVersion,
		)
	}
	if len(history.GetDrainingVersions()) > 0 && history.UpdateTrackers == nil {
		// Current supported Garage versions return updateTrackers whenever more
		// than one layout version is active. If that evidence is unavailable,
		// fail closed instead of assuming the removed storage identity is safe.
		return fmt.Errorf(
			"%w: Garage reports draining layout versions but no update trackers while checking storage node %s",
			errLayoutRoleDraining,
			nodeID,
		)
	}
	return nil
}

// reReadLayoutVersion re-reads the cluster layout to obtain the authoritative
// current version after an apply, retrying once on transient error. The bool
// reports whether a version was obtained; callers MUST NOT fall back to a
// guessed version (e.g. local+1) for skip-dead-nodes, because a concurrent
// writer may have advanced the version past the local target.
func reReadLayoutVersion(ctx context.Context, garageClient *garage.Client) (uint64, bool) {
	for attempt := 0; attempt < 2; attempt++ {
		if cur, err := garageClient.GetClusterLayout(ctx); err == nil {
			return cur.Version, true
		}
	}
	return 0, false
}
