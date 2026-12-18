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
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func (r *GarageNodeReconciler) reconcileNode(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	layoutOwner *garagev1beta2.GarageCluster,
) error {
	// Tests and already-exclusive callers write inline. Production Reconcile
	// passes a runner that acquires the coordinator only for the write.
	return r.reconcileNodeWithLayoutLock(ctx, node, cluster, garageClient, layoutOwner, func(mutate func() error) error {
		return mutate()
	})
}

func (r *GarageNodeReconciler) reconcileNodeWithLayoutLock(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	layoutOwner *garagev1beta2.GarageCluster,
	lockAndMutate func(func() error) error,
) error {
	log := logf.FromContext(ctx)
	if layoutOwner == nil {
		return fmt.Errorf("canonical Garage layout owner is required")
	}
	if lockAndMutate == nil {
		lockAndMutate = func(mutate func() error) error { return mutate() }
	}

	// Discover or use the provided node ID. If a previously reconciled node is
	// currently offline, discovery from its pod is impossible; retain the
	// observed status ID so layout-only metadata (notably rpc-address) can still
	// be repaired through another healthy cluster admin endpoint. A live
	// discovery always wins, so replacing a pod's persisted identity is still
	// detected rather than masked by stale status.
	recoveryNodeID := canonicalGarageNodeID(node.Annotations[garagev1beta1.AnnotationNodeLocalPoolRecoveryNodeID])
	var layout *garage.ClusterLayout
	var managedIdentity *managedPodIdentity
	usingObservedNodeID := false
	nodeID := canonicalGarageNodeID(node.Spec.NodeID)
	if nodeID != "" && node.Spec.External == nil && recoveryNodeID == "" {
		var liveNodeID string
		var err error
		if r.managedNodeIDGetter != nil {
			liveNodeID, err = r.managedNodeIDGetter(ctx, node, cluster)
		} else {
			managedIdentity, err = r.discoverNodeIdentityDirect(ctx, node, cluster)
			if err == nil {
				liveNodeID = managedIdentity.nodeID
			}
		}
		if err != nil {
			return fmt.Errorf("verifying managed spec.nodeId against the exact live process: %w", err)
		}
		liveNodeID = canonicalGarageNodeID(liveNodeID)
		if !isValidGarageNodeID(liveNodeID) {
			return fmt.Errorf("managed Garage process reported invalid node ID %q while verifying spec.nodeId", liveNodeID)
		}
		if liveNodeID != nodeID {
			return fmt.Errorf(
				"%w: managed spec.nodeId pins identity %s, but the exact live process reports %s; refusing every layout and status mutation",
				errLayoutMutationPending, shortID(nodeID), shortID(liveNodeID),
			)
		}
		nodeID = liveNodeID
	}
	if recoveryNodeID != "" {
		if !isNodeLocalPoolBacked(node) {
			return fmt.Errorf("annotation %s is only valid on an internal node-local-pool GarageNode", garagev1beta1.AnnotationNodeLocalPoolRecoveryNodeID)
		}
		if node.Spec.NodeID != "" {
			return fmt.Errorf("node-local-pool recovery requires live process discovery; spec.nodeId must be empty")
		}
		podIPs, err := r.getPodIPs(ctx, node, cluster)
		if err != nil {
			return fmt.Errorf("reading node-local-pool Pod addresses for identity recovery: %w", err)
		}
		liveIdentity, err := r.discoverNodeLocalPoolRecoveryNodeIdentity(ctx, node, cluster)
		if err != nil {
			return fmt.Errorf("discovering the node-local-pool process identity directly: %w", err)
		}
		managedIdentity = liveIdentity
		liveNodeID := liveIdentity.nodeID
		liveNodeID = canonicalGarageNodeID(liveNodeID)
		if !isValidGarageNodeID(liveNodeID) {
			return fmt.Errorf("node-local-pool process reported invalid Garage node ID %q", liveNodeID)
		}
		if !strings.EqualFold(liveNodeID, recoveryNodeID) &&
			!nodeLocalIdentityReplacementRequested(cluster, node, recoveryNodeID) {
			return fmt.Errorf(
				"%w: node-local pool %q on Kubernetes Node %q is pinned to Garage identity %s, but its live HostPath process reports %s; refusing to persist or assign the replacement identity",
				errLayoutMutationPending,
				node.Spec.NodeLocalPoolName,
				node.Spec.KubernetesNodeName,
				shortID(recoveryNodeID),
				shortID(liveNodeID),
			)
		}
		nodeID = liveNodeID

		// A directly reached cold process might not yet be visible to the
		// cluster-wide Admin endpoint. Reconnect the exact pinned identity before
		// asking that endpoint to prove its committed role.
		observedNodeID, observedErr := r.discoverNodeIDFromAdminAPI(ctx, garageClient, podIPs)
		if observedErr != nil || !strings.EqualFold(observedNodeID, liveNodeID) {
			if err := r.connectNodeToCluster(ctx, garageClient, liveNodeID, liveIdentity.podIP, cluster); err != nil {
				return fmt.Errorf("connecting pinned node-local-pool identity %s to the cluster: %w", shortID(liveNodeID), err)
			}
		}

		layout, err = garageClient.GetClusterLayout(ctx)
		if err != nil {
			return fmt.Errorf("reading committed Garage layout before node-local-pool recovery: %w", err)
		}
		expectedZone := r.effectiveNodeZone(ctx, node, cluster)
		if err := validatePinnedNodeLocalPoolRecoveryRole(
			cluster, layout, recoveryNodeID, node.Spec.NodeLocalPoolName,
			node.Spec.KubernetesNodeName, expectedZone,
		); err != nil {
			if !nodeLocalIdentityReplacementRequested(cluster, node, recoveryNodeID) {
				return fmt.Errorf(
					"%w: Garage identity %s is not the committed local role for node-local pool %q on Kubernetes Node %q: %v; refusing to create or repair a role from retained HostPath data",
					errLayoutMutationPending,
					shortID(liveNodeID),
					node.Spec.NodeLocalPoolName,
					node.Spec.KubernetesNodeName,
					err,
				)
			}
		}
	} else if nodeID == "" {
		// The cluster-wide status endpoint is useful for connectivity, but it is
		// not an authoritative identity source: a replacement Pod can reuse an IP
		// while Garage still reports the previous process. Query GetNodeInfo(self)
		// on the exact ownership-proven Pod first and use the peer list only to
		// decide whether that authenticated identity needs to be connected.
		var identity *managedPodIdentity
		var discoverErr error
		if isNodeLocalPoolBacked(node) {
			identity, discoverErr = r.discoverNodeLocalPoolRecoveryNodeIdentity(ctx, node, cluster)
		} else {
			identity, discoverErr = r.discoverNodeIdentityDirect(ctx, node, cluster)
		}
		discovered := ""
		if discoverErr == nil {
			discovered = canonicalGarageNodeID(identity.nodeID)
			if !isValidGarageNodeID(discovered) {
				return fmt.Errorf("managed Garage process reported invalid node ID %q", discovered)
			}
		}
		var (
			usedObserved bool
			err          error
		)
		nodeID, usedObserved, err = nodeIDFromDiscovery(discovered, discoverErr, node.Status.NodeID)
		if err != nil {
			return fmt.Errorf("failed to discover node ID: %w", err)
		}
		if usedObserved {
			if err := r.validateManagedObservedIdentityFallback(ctx, node, cluster); err != nil {
				return fmt.Errorf(
					"%w: refusing stale status.nodeId fallback after direct managed-process discovery failed: %v (direct discovery: %v)",
					errLayoutMutationPending, err, discoverErr,
				)
			}
			usingObservedNodeID = true
			log.Info("Node unavailable; using previously observed node ID for layout reconciliation", "nodeID", nodeID)
		} else {
			managedIdentity = identity
			podIPs, err := r.getPodIPs(ctx, node, cluster)
			if err != nil {
				return fmt.Errorf("reading managed Pod addresses after direct identity discovery: %w", err)
			}
			observedNodeID, observedErr := r.discoverNodeIDFromAdminAPI(ctx, garageClient, podIPs)
			if observedErr != nil || canonicalGarageNodeID(observedNodeID) != discovered {
				log.Info("Connecting exact managed identity to cluster", "nodeID", discovered, "podIP", identity.podIP)
				if err := r.connectNodeToCluster(ctx, garageClient, discovered, identity.podIP, cluster); err != nil {
					return fmt.Errorf("connecting exact managed identity %s to the cluster: %w", shortID(discovered), err)
				}
			}
		}
	}

	if nodeID == "" {
		return fmt.Errorf("node ID not found and could not be discovered")
	}

	nodeID = canonicalGarageNodeID(nodeID)
	previousNodeID := canonicalGarageNodeID(node.Status.NodeID)
	identityChanged := previousNodeID != "" && previousNodeID != nodeID
	if err := r.validateGarageNodeIdentityOwner(ctx, node, cluster, nodeID); err != nil {
		return err
	}

	// Read and validate an existing role before persisting a first observation.
	// Otherwise copied HostPath metadata can turn another member's identity into
	// durable status and a later reconciliation may mistake its pool/node tags
	// for ordinary repairable drift.
	if layout == nil {
		var err error
		layout, err = garageClient.GetClusterLayout(ctx)
		if err != nil {
			return fmt.Errorf("failed to get cluster layout before validating Garage identity ownership: %w", err)
		}
	}
	var existingRole *garage.LayoutRole
	var previousRole *garage.LayoutRole
	for i := range layout.Roles {
		role := &layout.Roles[i]
		if canonicalGarageNodeID(role.ID) == nodeID {
			existingRole = role
		}
		if identityChanged && canonicalGarageNodeID(role.ID) == previousNodeID {
			previousRole = role
		}
	}
	if isNodeLocalPoolBacked(node) && existingRole != nil {
		expectedZone := r.effectiveNodeZone(ctx, node, cluster)
		if err := validatePinnedNodeLocalPoolRecoveryRole(
			cluster, layout, nodeID, node.Spec.NodeLocalPoolName, node.Spec.KubernetesNodeName, expectedZone,
		); err != nil {
			return fmt.Errorf(
				"IdentityCollision: discovered Garage identity %s is already committed to a different owner than node-local pool %q on Kubernetes Node %q: %w",
				shortID(nodeID), node.Spec.NodeLocalPoolName, node.Spec.KubernetesNodeName, err,
			)
		}
	}
	if previousNodeID == "" {
		// Persist discovery in a separate reconciliation boundary before any
		// Garage layout mutation. Besides letting sibling reconcilers authorize a
		// staged bootstrap role, this closes a deletion-safety crash window: a
		// role must never be committed while the owning GarageNode still has an
		// empty durable status.nodeId that could later be mistaken for a process
		// which never joined the layout.
		observedPodUID := ""
		if managedIdentity != nil {
			if err := r.revalidateManagedPodIdentity(ctx, node, cluster, managedIdentity); err != nil {
				return fmt.Errorf("%w: revalidating the exact managed Pod before persisting its first Garage identity: %v", errLayoutMutationPending, err)
			}
			observedPodUID = string(managedIdentity.podUID)
		}
		apply := func() {
			node.Status.NodeID = nodeID
			if observedPodUID != "" {
				node.Status.ObservedPodUID = observedPodUID
			}
		}
		apply()
		markGarageNodeObservationWritten(ctx)
		if err := UpdateStatusWithRetry(ctx, r.Client, node, apply); err != nil {
			return fmt.Errorf("persisting first discovered Garage node ID before layout mutation: %w", err)
		}
		return fmt.Errorf("%w: persisted Garage node identity %s before its first layout mutation", errLayoutMutationPending, shortID(nodeID))
	}

	desiredRole, err := r.desiredGarageNodeRoleChange(ctx, node, cluster, nodeID)
	if err != nil {
		return err
	}
	capacity := desiredRole.Capacity
	desiredTags := desiredRole.Tags
	zone := desiredRole.Zone
	node.Status.Zone = zone
	if identityChanged {
		previousStoresBlocks := previousRole != nil && previousRole.Capacity != nil && *previousRole.Capacity > 0
		desiredStoresBlocks := capacity != nil && *capacity > 0
		if previousStoresBlocks || desiredStoresBlocks {
			if nodeLocalIdentityReplacementRequested(cluster, node, previousNodeID) {
				return lockAndMutate(func() error {
					fresh, err := garageClient.GetClusterLayout(ctx)
					if err != nil {
						return fmt.Errorf("re-reading Garage layout before node-local identity replacement: %w", err)
					}
					return r.swapNodeLocalIdentity(ctx, node, cluster, layoutOwner, garageClient,
						fresh, managedIdentity, previousNodeID, nodeID, desiredRole)
				})
			}
			// A replacement process is already running, but status.nodeId is the
			// durable owner of the unavailable source. Applying a role for the new
			// identity before the old one is retired would create two data-bearing
			// identities behind one GarageNode; a crash or blocked drain could then
			// orphan the replacement role. Keep the replacement unassigned and retain
			// the exact old identity so the administrator can invoke the normal
			// destination-only lost-source workflow. That workflow fences this process
			// before the old role is removed and the GarageNode is deleted/recreated.
			if err := r.invalidateManagedGarageNodeIdentityObservation(ctx, node); err != nil {
				return fmt.Errorf("invalidating stale managed-pod identity evidence: %w", err)
			}
			return fmt.Errorf(
				"%w: GarageNode %s discovered replacement storage identity %s while status still owns %s; refusing to assign the replacement before the previous positive-capacity identity is retired: atomically set %s=%q and %s=%s, then follow the lost-source drain and delete workflow",
				errLayoutMutationPending, node.Name, shortID(nodeID), shortID(previousNodeID),
				garagev1beta1.AnnotationDrain, annotationTrue,
				garagev1beta1.AnnotationAcknowledgeLostSource, previousNodeID,
			)
		}
	}
	if existingRole != nil {
		existingStoresBlocks := existingRole.Capacity != nil && *existingRole.Capacity > 0
		desiredStoresBlocks := capacity != nil && *capacity > 0
		if existingStoresBlocks != desiredStoresBlocks {
			return fmt.Errorf(
				"refusing to convert GarageNode %s identity %s between storage and gateway roles in place; delete and drain the old identity, then create a distinct node in the other tier",
				node.Name, shortID(nodeID),
			)
		}
	}
	// Check if update is needed. This first pass is a read; the coordinator is
	// taken only if a stage or apply is required.
	needsUpdate, updateReason := garageNodeCommittedRoleNeedsUpdate(
		existingRole, zone, capacity, desiredTags, string(cluster.UID), layoutWritesBlocked(ctx),
	)
	if needsUpdate {
		switch updateReason {
		case "node not in layout":
			log.Info("Node not in layout, will add", "nodeID", nodeID)
		case "tags changed":
			log.Info("Tag drift detected on node",
				"nodeID", nodeID,
				"existingTags", existingRole.Tags,
				"desiredTags", desiredTags)
		}
	}

	if needsUpdate && existingRole == nil &&
		node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue {
		// #696: a drain-requested node is leaving the layout. During a storage
		// rollout prepare boundary the drain branch in Reconcile falls through
		// to this ordinary path so the StatefulSet can publish its rollout
		// acknowledgment; it must never (re)assign a role that drain preparation
		// or an administrator already removed. Garage reports only the current
		// committed version's roles here (upstream src/api/admin/layout.rs:29-48,
		// Garage v2.6.0), so an absent role really is absent from the layout.
		return fmt.Errorf(
			"%w: GarageNode %s (%s) has %s=%q and holds no committed Garage layout role; refusing to assign one while it is draining",
			errLayoutMutationPending, node.Name, shortID(nodeID), garagev1beta1.AnnotationDrain, annotationTrue,
		)
	}
	if needsUpdate && layoutWritesBlocked(ctx) {
		// A layout Follower never stages or applies a role, not even for its own
		// nodes: Garage's staging area is last-writer-wins across sites, so a stage
		// here could wipe the writer's staged changes. The writer site assigns the
		// role from a GarageNode declared with spec.external.
		if existingRole == nil {
			return newAwaitingLayoutWriterError(garagev1beta1.ReasonNodesWithoutRole,
				"GarageNode %s (%s) holds no layout role; the layout writer site must assign it (declare it as an external GarageNode there)",
				node.Name, shortID(nodeID))
		}
		return newAwaitingLayoutWriterError(garagev1beta1.ReasonNodesWithoutRole,
			"GarageNode %s (%s) layout role differs from its spec (%s); the layout writer site must update it",
			node.Name, shortID(nodeID), updateReason)
	}
	if !needsUpdate && !identityChanged {
		node.Status.NodeID = nodeID
		return nil
	}

	// Re-read the committed layout under the coordinator before any stage or
	// apply. Garage's staging area is a single LWW map and Apply requires
	// version == current+1, then clears staging (upstream
	// src/rpc/layout/history.rs:273-292 and src/api/admin/layout.rs:173-238,
	// v2.6.0). A stale peek must not write.
	return lockAndMutate(func() error {
		fresh, err := garageClient.GetClusterLayout(ctx)
		if err != nil {
			return fmt.Errorf("re-reading Garage layout under the layout coordinator: %w", err)
		}
		layout = fresh
		existingRole = nil
		previousRole = nil
		for i := range layout.Roles {
			role := &layout.Roles[i]
			if canonicalGarageNodeID(role.ID) == nodeID {
				existingRole = role
			}
			if identityChanged && canonicalGarageNodeID(role.ID) == previousNodeID {
				previousRole = role
			}
		}
		if existingRole != nil {
			existingStoresBlocks := existingRole.Capacity != nil && *existingRole.Capacity > 0
			desiredStoresBlocks := capacity != nil && *capacity > 0
			if existingStoresBlocks != desiredStoresBlocks {
				return fmt.Errorf(
					"refusing to convert GarageNode %s identity %s between storage and gateway roles in place; delete and drain the old identity, then create a distinct node in the other tier",
					node.Name, shortID(nodeID),
				)
			}
		}
		gatewayReplacement := identityChanged && node.Spec.Gateway
		needsUpdate, updateReason := garageNodeCommittedRoleNeedsUpdate(
			existingRole, zone, capacity, desiredTags, string(cluster.UID), layoutWritesBlocked(ctx),
		)
		if needsUpdate && existingRole == nil &&
			node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue {
			return fmt.Errorf(
				"%w: GarageNode %s (%s) has %s=%q and holds no committed Garage layout role; refusing to assign one while it is draining",
				errLayoutMutationPending, node.Name, shortID(nodeID), garagev1beta1.AnnotationDrain, annotationTrue,
			)
		}
		if needsUpdate && layoutWritesBlocked(ctx) {
			if existingRole == nil {
				return newAwaitingLayoutWriterError(garagev1beta1.ReasonNodesWithoutRole,
					"GarageNode %s (%s) holds no layout role; the layout writer site must assign it (declare it as an external GarageNode there)",
					node.Name, shortID(nodeID))
			}
			return newAwaitingLayoutWriterError(garagev1beta1.ReasonNodesWithoutRole,
				"GarageNode %s (%s) layout role differs from its spec (%s); the layout writer site must update it",
				node.Name, shortID(nodeID), updateReason)
		}
		if !needsUpdate && !identityChanged {
			node.Status.NodeID = nodeID
			return nil
		}
		if gatewayReplacement {
			if err := r.ensureCapacitylessGarageNodeRetirementIntent(
				ctx, node, layoutOwner, []string{previousNodeID},
			); err != nil {
				return err
			}
			if err := requireStorageDrainAuthorizedTargets(
				layoutOwner, storageDrainActorForNode(node), []string{previousNodeID}, nil,
			); err != nil {
				return err
			}
		}
		if needsUpdate {
			if storageDrainActorMatches(layoutOwner.Status.StorageDrain, storageDrainActorForNode(node)) && !gatewayReplacement {
				return fmt.Errorf(
					"%w: the active storage-drain actor may only remove its recorded target; wait for status.storageDrain to clear before adding or updating this GarageNode role",
					errLayoutMutationPending,
				)
			}
			log.Info("Updating node in layout", "nodeID", nodeID, "zone", zone, "reason", updateReason)
			if managedIdentity != nil {
				if err := r.revalidateManagedPodIdentity(ctx, node, cluster, managedIdentity); err != nil {
					return fmt.Errorf("%w: revalidating the exact managed Pod before layout mutation: %v", errLayoutMutationPending, err)
				}
			} else if usingObservedNodeID {
				if err := r.validateManagedObservedIdentityFallback(ctx, node, cluster); err != nil {
					return fmt.Errorf("%w: revalidating observed managed identity before layout mutation: %v", errLayoutMutationPending, err)
				}
			}

			if len(layout.StagedRoleChanges) > 0 {
				alreadyStaged := false
				for _, staged := range layout.StagedRoleChanges {
					if staged.ID == nodeID {
						alreadyStaged = true
						break
					}
				}
				if alreadyStaged {
					log.Info("Node already has staged changes, adding to existing staged layout")
				} else {
					log.Info("Adding to existing staged layout changes", "existingStagedCount", len(layout.StagedRoleChanges))
				}
			}

			// A federated site still at layout version 0 joins the remote site's
			// committed layout instead of committing a conflicting version 1.
			if err := awaitFederatedSharedLayout(ctx, r.Client, cluster, layout); err != nil {
				return err
			}

			updatesToStage := []garage.NodeRoleChange{desiredRole}
			var intended []garage.NodeRoleChange
			if gatewayReplacement {
				// Commit the replacement assignment and old capacity-less role removal
				// as one Garage layout version. This avoids an intermediate current
				// layout that contains both identities and could be permanently held by
				// the already-dead predecessor.
				if previousRole != nil {
					updatesToStage = append(updatesToStage, garage.NodeRoleChange{ID: previousNodeID, Remove: true})
				}
				intended = append([]garage.NodeRoleChange(nil), updatesToStage...)
			} else {
				intended, err = r.garageNodeStagingIntent(ctx, cluster, layout, desiredRole, garageClient)
				if err != nil {
					return err
				}
			}
			_, err = stageAndApplyExclusiveLayout(ctx, garageClient, layout, intended, nil, func() error {
				if err := garageClient.UpdateClusterLayout(ctx, updatesToStage); err != nil {
					return fmt.Errorf("failed to update layout: %w", err)
				}
				return nil
			})
			if err != nil {
				if gatewayReplacement {
					return fmt.Errorf("%w: combined gateway identity replacement has a durable exact target but Garage Apply did not confirm: %v", errLayoutMutationPending, err)
				}
				if garage.IsReplicationConstraint(err) {
					return fmt.Errorf("%w: Garage is waiting for enough staged storage roles to satisfy replication constraints", errLayoutMutationPending)
				}
				return err
			}

			log.Info("Applied layout update", "nodeID", nodeID, "zone", zone, "gatewayIdentityReplacement", gatewayReplacement)
			// One successful Apply is the only topology mutation this critical
			// section may perform. A later reconcile re-acquires the coordinator and
			// proves the resulting layout history settled before handling identity
			// cleanup or another node's drift.
			return fmt.Errorf("%w: applied layout role for GarageNode %s", errLayoutMutationPending, node.Name)
		}

		// Capacity-less identities (gateways) can be replaced automatically: neither
		// role stores blocks, so assigning the replacement above and then removing the
		// stale role cannot bypass a data-migration proof. Positive-capacity identity
		// changes returned through the explicit lost-source gate above.
		if identityChanged {
			if managedIdentity != nil {
				if err := r.revalidateManagedPodIdentity(ctx, node, cluster, managedIdentity); err != nil {
					return fmt.Errorf("%w: revalidating the exact managed Pod before stale gateway-role removal: %v", errLayoutMutationPending, err)
				}
			}
			log.Info("Gateway identity changed; replacement assigned, removing stale layout role",
				nodeValue, node.Name, "previousNodeID", previousNodeID, "newNodeID", nodeID)
			if err := r.removeStaleNodeRole(ctx, node, garageClient, previousNodeID, layoutOwner); err != nil {
				return fmt.Errorf("removing stale node role %s after assigning replacement identity: %w", previousNodeID, err)
			}
		}

		node.Status.NodeID = nodeID
		return nil
	})
}

func garageNodeCommittedRoleNeedsUpdate(
	existing *garage.LayoutRole,
	zone string,
	capacity *uint64,
	desiredTags []string,
	clusterUID string,
	follower bool,
) (bool, string) {
	if existing == nil {
		return true, "node not in layout"
	}
	if existing.Zone != zone {
		return true, "zone changed"
	}
	if (existing.Capacity == nil) != (capacity == nil) {
		return true, "capacity changed"
	}
	if capacity != nil && existing.Capacity != nil && *existing.Capacity != *capacity {
		return true, "capacity changed"
	}
	tagsDrifted := !tagSetEqual(existing.Tags, desiredTags) &&
		!legacyRoleOnlyMissingClusterUID(existing.Tags, desiredTags, clusterUID)
	if follower {
		isRPCAddress := func(tag string) bool { return strings.HasPrefix(tag, nodeRPCAddressTagPrefix) }
		existingTags := withoutSiteIdentityTags(existing.Tags)
		if !slices.ContainsFunc(desiredTags, isRPCAddress) {
			existingTags = slices.DeleteFunc(existingTags, isRPCAddress)
		}
		tagsDrifted = !tagSetEqual(existingTags, withoutSiteIdentityTags(desiredTags))
	}
	if tagsDrifted {
		return true, "tags changed"
	}
	return false, ""
}

func (r *GarageNodeReconciler) validateGarageNodeIdentityOwner(

	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	nodeID string,
) error {
	if node == nil || cluster == nil || nodeID == "" {
		return nil
	}
	if r.Client == nil && r.APIReader == nil {
		// Some narrow unit tests exercise layout math without a Kubernetes
		// client. Production reconciliation always supplies at least one reader.
		return nil
	}
	siblings := &garagev1beta1.GarageNodeList{}
	if err := r.nodeLocalPoolReader().List(ctx, siblings, client.InNamespace(node.Namespace)); err != nil {
		return fmt.Errorf("listing GarageNodes before claiming identity %s: %w", shortID(nodeID), err)
	}
	for i := range siblings.Items {
		sibling := &siblings.Items[i]
		if sibling.Name == node.Name || sibling.Spec.ClusterRef.Name != cluster.Name ||
			(sibling.Spec.ClusterRef.Namespace != "" && sibling.Spec.ClusterRef.Namespace != cluster.Namespace) {
			continue
		}
		siblingNodeID, err := sibling.ResolvedGarageNodeID()
		if err != nil {
			return fmt.Errorf("resolving sibling GarageNode %s/%s identity before claiming %s: %w",
				sibling.Namespace, sibling.Name, shortID(nodeID), err)
		}
		if canonicalGarageNodeID(siblingNodeID) != nodeID {
			continue
		}
		return fmt.Errorf(
			"IdentityCollision: Garage identity %s is already claimed by GarageNode %s/%s; refusing to let GarageNode %s/%s persist or mutate the same identity",
			shortID(nodeID), sibling.Namespace, sibling.Name, node.Namespace, node.Name,
		)
	}
	return nil
}

// invalidateManagedGarageNodeIdentityObservation clears the durable binding
// between a Pod UID and status.nodeId as soon as direct discovery proves that
// the same managed process now serves a different Garage identity. A later
// storage-drain peer scan must not mistake the replacement Pod for a live
// source of blocks owned by the old ID.
func (r *GarageNodeReconciler) invalidateManagedGarageNodeIdentityObservation(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
) error {
	if node == nil || (node.Status.ObservedPodUID == "" && !node.Status.Connected && node.Status.ObservedGeneration == 0) {
		return nil
	}
	apply := func() {
		node.Status.ObservedPodUID = ""
		node.Status.Connected = false
		node.Status.ObservedGeneration = 0
	}
	apply()
	markGarageNodeObservationWritten(ctx)
	return UpdateStatusWithRetry(ctx, r.Client, node, apply)
}

// legacyRoleOnlyMissingClusterUID prevents a controller upgrade from creating
// a no-op layout version solely to stamp every pre-feature role. Federated
// sites do not share a Kubernetes lock and Garage's staging area has no CAS, so
// simultaneous automatic retags would collide globally. New roles always get
// the UID, and a legacy role picks it up whenever another real role change is
// applied.
func legacyRoleOnlyMissingClusterUID(existingTags, desiredTags []string, clusterUID string) bool {
	if clusterUID == "" {
		return false
	}
	for _, tag := range existingTags {
		if strings.HasPrefix(tag, "cluster-uid:") {
			return false
		}
	}
	expectedUIDTag := "cluster-uid:" + clusterUID
	withoutUID := make([]string, 0, len(desiredTags))
	foundDesiredUID := false
	for _, tag := range desiredTags {
		if tag == expectedUIDTag {
			foundDesiredUID = true
			continue
		}
		withoutUID = append(withoutUID, tag)
	}
	return foundDesiredUID && tagSetEqual(existingTags, withoutUID)
}

func (r *GarageNodeReconciler) desiredGarageNodeRoleChange(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	nodeID string,
) (garage.NodeRoleChange, error) {
	var capacity *uint64
	if !node.Spec.Gateway {
		if node.Spec.Capacity == nil {
			return garage.NodeRoleChange{}, fmt.Errorf("capacity is required for non-gateway nodes")
		}
		// Check the sign before converting: uint64 of a negative Quantity wraps
		// to ~1.8e19 bytes, which passes Garage's only check (capacity >= 1024,
		// garage v2.6.0 src/api/admin/layout.rs:197-199) and would hand this
		// node a capacity that dominates partition assignment.
		if node.Spec.Capacity.Sign() <= 0 || node.Spec.Capacity.Value() < 1024 {
			return garage.NodeRoleChange{}, fmt.Errorf("capacity must be at least 1024 bytes (1 KiB), got %s", node.Spec.Capacity.String())
		}
		nodeCapacity := uint64(node.Spec.Capacity.Value())
		capacity = &nodeCapacity
	}
	rpcPublicAddr, err := r.effectiveNodeRPCPublicAddr(ctx, node, cluster)
	if err != nil {
		return garage.NodeRoleChange{}, fmt.Errorf("resolving node RPC public address: %w", err)
	}
	operatorTags := []string{
		fmt.Sprintf("cluster:%s/%s", cluster.Name, cluster.Namespace),
	}
	if cluster.UID != "" {
		operatorTags = append(operatorTags, nodeClusterUIDTagPrefix+string(cluster.UID))
	}
	if node.Spec.Gateway {
		operatorTags = append(operatorTags, "tier:"+tierGateway)
	} else {
		operatorTags = append(operatorTags, "tier:"+tierStorage)
	}
	if isNodeLocalPoolBacked(node) {
		operatorTags = append(operatorTags,
			nodeLocalPoolLayoutTagPrefix+node.Spec.NodeLocalPoolName,
			"kubernetes-node:"+node.Spec.KubernetesNodeName,
		)
	}
	return garage.NodeRoleChange{
		ID:       nodeID,
		Zone:     r.effectiveNodeZone(ctx, node, cluster),
		Capacity: capacity,
		Tags:     desiredNodeRoleTags(node.Spec.Tags, rpcPublicAddr, operatorTags...),
	}, nil
}

// garageNodeStagingIntent admits only exact, live sibling GarageNode role
// assignments left staged by an earlier replication-factor bootstrap attempt.
// Removals, unknown IDs, and drift are owned by other operations and block
// Apply instead of being committed opportunistically. The one exception is a
// federated peer site's own bootstrap role (see federatedBootstrapStagedRole),
// admitted only before any layout is committed and only for a live RPC peer.
func (r *GarageNodeReconciler) garageNodeStagingIntent(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	desired garage.NodeRoleChange,
	garageClient *garage.Client,
) ([]garage.NodeRoleChange, error) {
	intended := []garage.NodeRoleChange{desired}
	if len(layout.StagedRoleChanges) == 0 {
		return intended, nil
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := r.nodeLocalPoolReader().List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, fmt.Errorf("listing GarageNodes to validate staged layout ownership: %w", err)
	}
	byID := make(map[string]*garagev1beta1.GarageNode)
	for i := range nodes.Items {
		node := &nodes.Items[i]
		if node.Spec.ClusterRef.Name != cluster.Name ||
			(node.Spec.ClusterRef.Namespace != "" && node.Spec.ClusterRef.Namespace != cluster.Namespace) ||
			!node.DeletionTimestamp.IsZero() {
			continue
		}
		// Garage emits lowercase hex node IDs (hex::encode, Garage v2.6.0
		// src/api/admin/layout.rs:29-63) but hex::decode accepts either case on
		// input (:187), and a spec.nodeId admitted before the defaulter
		// canonicalized it (or with the webhook disabled) may still be
		// uppercase. Key by the canonical ID like every other GarageNode
		// identity reader.
		id := canonicalGarageNodeID(node.Status.NodeID)
		if id == "" {
			id = canonicalGarageNodeID(node.Spec.NodeID)
		}
		if id != "" {
			byID[id] = node
		}
	}
	seen := map[string]bool{desired.ID: true}
	var peers map[string]bool // live RPC-mesh peers, fetched at most once
	livePeer := func(id string) bool {
		if peers == nil {
			peers = map[string]bool{}
			if garageClient == nil {
				return false
			}
			status, err := garageClient.GetClusterStatus(ctx)
			if err != nil || status == nil {
				return false
			}
			for _, n := range status.Nodes {
				if n.IsUp {
					peers[canonicalGarageNodeID(n.ID)] = true
				}
			}
		}
		return peers[canonicalGarageNodeID(id)]
	}
	for i := range layout.StagedRoleChanges {
		staged := layout.StagedRoleChanges[i]
		if staged.ID == desired.ID {
			continue
		}
		node := byID[canonicalGarageNodeID(staged.ID)]
		// Bootstrap only (no layout committed yet), and only for a node that is
		// a live peer in this Garage's RPC mesh, which requires the shared RPC
		// secret: a role staged through the Admin API for an arbitrary ID never
		// qualifies.
		if node == nil && !staged.Remove && layout.Version == 0 && livePeer(staged.ID) {
			if role, ok := federatedBootstrapStagedRole(cluster, staged); ok {
				// Another site's operator staged its own GarageNode role and
				// Garage gossiped it here before this GarageNode staged its role.
				// It is exactly what this cluster's federated import would stage
				// for that remote, so commit it together with the local role.
				// Refusing it deadlocks a below-replication-factor bootstrap: the
				// import has nothing left to stage, and the remote site cannot
				// import this node because it never gets a role.
				if !seen[role.ID] {
					intended = append(intended, role)
					seen[role.ID] = true
				}
				continue
			}
		}
		if node == nil || staged.Remove {
			return nil, fmt.Errorf("%w: staged node %s is not an assignable live GarageNode owned by this cluster", errLayoutMutationPending, shortID(staged.ID))
		}
		expected, err := r.desiredGarageNodeRoleChange(ctx, node, cluster, staged.ID)
		if err != nil || !sameStagedRoleChange(staged, expected) {
			return nil, fmt.Errorf("%w: staged role for GarageNode %s does not match its desired operator state", errLayoutMutationPending, node.Name)
		}
		if !seen[expected.ID] {
			intended = append(intended, expected)
			seen[expected.ID] = true
		}
	}
	return intended, nil
}

// federatedBootstrapStagedRole matches a staged role assignment that another
// federated site's operator staged for one of its own GarageNodes. The role must
// sit in the zone of a configured spec.remoteClusters entry, carry another
// GarageCluster's immutable cluster-uid tag, and equal exactly what
// addRemoteNodesToLayout would stage for that remote (same zone, tags, and
// capacity). Removals, untagged or locally owned roles, and anything the import
// would rewrite stay refused.
func federatedBootstrapStagedRole(cluster *garagev1beta2.GarageCluster, staged garage.NodeRoleChange) (garage.NodeRoleChange, bool) {
	if cluster == nil || cluster.UID == "" || staged.Remove || staged.Zone == "" {
		return garage.NodeRoleChange{}, false
	}
	foreignUID := false
	for _, tag := range staged.Tags {
		if !strings.HasPrefix(tag, nodeClusterUIDTagPrefix) {
			continue
		}
		if tag == nodeClusterUIDTagPrefix+string(cluster.UID) {
			return garage.NodeRoleChange{}, false
		}
		if strings.TrimPrefix(tag, nodeClusterUIDTagPrefix) != "" {
			foreignUID = true
		}
	}
	if !foreignUID {
		return garage.NodeRoleChange{}, false
	}
	for _, remote := range cluster.Spec.RemoteClusters {
		if remote.Zone == "" || remote.Zone != staged.Zone {
			continue
		}
		imported := garage.NodeRoleChange{
			ID:       staged.ID,
			Zone:     remote.Zone,
			Tags:     remoteImportTags(remote, cluster.Namespace, staged.Capacity, staged.Tags),
			Capacity: staged.Capacity,
		}
		if sameStagedRoleChange(staged, imported) {
			return imported, true
		}
	}
	return garage.NodeRoleChange{}, false
}

// withoutSiteIdentityTags drops the cluster: and cluster-uid: tags that name
// the site which wrote a role.
func withoutSiteIdentityTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !strings.HasPrefix(tag, "cluster:") && !strings.HasPrefix(tag, nodeClusterUIDTagPrefix) {
			out = append(out, tag)
		}
	}
	return out
}

// desiredNodeRoleTags returns a fresh tag slice with one canonical set of
// operator-owned metadata. Reserved values from specTags are discarded even if
// admission was bypassed, so a GarageNode cannot forge another site's UID,
// tier, pool membership, or RPC address in Garage's replicated layout.
func desiredNodeRoleTags(specTags []string, rpcPublicAddr string, operatorTags ...string) []string {
	desired := make([]string, 0, len(specTags)+len(operatorTags)+1)
	desired = append(desired, operatorTags...)
	desired = append(desired, userNodeLayoutTags(specTags)...)
	if addr := strings.TrimSpace(rpcPublicAddr); addr != "" {
		desired = append(desired, nodeRPCAddressTagPrefix+addr)
	}
	return desired
}

// nodeIDFromDiscovery falls back only when live discovery failed. This keeps
// offline nodes reconcilable without masking a changed identity once the pod is
// available again.
func nodeIDFromDiscovery(discovered string, discoverErr error, observed string) (string, bool, error) {
	if discoverErr == nil {
		return canonicalGarageNodeID(discovered), false, nil
	}
	observed = canonicalGarageNodeID(observed)
	if observed == "" {
		return "", false, discoverErr
	}
	return observed, true, nil
}

// daemonSetPodForNode returns the storage DaemonSet pod scheduled on the
// Kubernetes node this node-local-pool-backed GarageNode represents. Pods are
// matched by the storage-tier labels the cluster-owned DaemonSet stamps on
// its template ({labelCluster, labelTier=storage}), the DaemonSet controller
// reference, and spec.nodeName.
func (r *GarageNodeReconciler) daemonSetPodForNode(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) (*corev1.Pod, error) {
	if node.Spec.KubernetesNodeName == "" {
		return nil, fmt.Errorf("node-local-pool-backed node %s has no spec.kubernetesNodeName", node.Name)
	}
	if node.Spec.NodeLocalPoolName == "" {
		return nil, fmt.Errorf("node-local-pool-backed node %s has no spec.nodeLocalPoolName", node.Name)
	}
	daemonSet := &appsv1.DaemonSet{}
	daemonSetKey := types.NamespacedName{
		Name:      storageDaemonSetName(cluster, node.Spec.NodeLocalPoolName),
		Namespace: cluster.Namespace,
	}
	if err := r.nodeLocalPoolReader().Get(ctx, daemonSetKey, daemonSet); err != nil {
		return nil, fmt.Errorf("getting storage DaemonSet for pool %q: %w", node.Spec.NodeLocalPoolName, err)
	}
	if !metav1.IsControlledBy(daemonSet, cluster) {
		return nil, fmt.Errorf(
			"storage DaemonSet %s is not controlled by GarageCluster %s/%s",
			daemonSet.Name,
			cluster.Namespace,
			cluster.Name,
		)
	}
	pods := &corev1.PodList{}
	if err := r.nodeLocalPoolReader().List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(map[string]string{
			labelCluster:       cluster.Name,
			labelTier:          tierStorage,
			labelNodeLocalPool: node.Spec.NodeLocalPoolName,
		}),
	); err != nil {
		return nil, fmt.Errorf("listing storage DaemonSet pods: %w", err)
	}
	var active *corev1.Pod
	for i := range pods.Items {
		pod := &pods.Items[i]
		if !isStorageDaemonSetPodForPoolUID(cluster, node.Spec.NodeLocalPoolName, daemonSet.UID, pod) ||
			pod.Spec.NodeName != node.Spec.KubernetesNodeName ||
			!pod.DeletionTimestamp.IsZero() {
			continue
		}
		if active == nil || active.CreationTimestamp.Before(&pod.CreationTimestamp) {
			active = pod
		}
	}
	if active != nil {
		return active, nil
	}
	return nil, fmt.Errorf("%w for node-local pool %q on Kubernetes node %q", errManagedPodAbsent, node.Spec.NodeLocalPoolName, node.Spec.KubernetesNodeName)
}

func (r *GarageNodeReconciler) statefulSetPodForNode(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
) (*corev1.Pod, error) {
	statefulSet := &appsv1.StatefulSet{}
	key := types.NamespacedName{Name: node.Name, Namespace: node.Namespace}
	if err := r.nodeLocalPoolReader().Get(ctx, key, statefulSet); err != nil {
		return nil, fmt.Errorf("getting GarageNode StatefulSet %s: %w", node.Name, err)
	}
	if !metav1.IsControlledBy(statefulSet, node) {
		return nil, fmt.Errorf("StatefulSet %s is not controlled by GarageNode %s", statefulSet.Name, node.Name)
	}
	pod := &corev1.Pod{}
	if err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{
		Name: node.Name + "-0", Namespace: node.Namespace,
	}, pod); err != nil {
		return nil, fmt.Errorf("getting GarageNode pod %s-0: %w", node.Name, err)
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil || owner.Kind != kindStatefulSet || owner.UID != statefulSet.UID {
		return nil, fmt.Errorf("pod %s is not controlled by the current StatefulSet %s", pod.Name, statefulSet.Name)
	}
	return pod, nil
}

// effectiveNodeZone resolves the layout zone for a GarageNode.
//
// Without spec.zoneFrom this is just spec.zone. With it, the zone is a property
// of *where the pod landed*, so it can only be read once the pod is scheduled:
// look up the pod, follow spec.nodeName to the Kubernetes Node, and take the
// configured label's value.
//
// A node must always have a zone — Garage's layout role requires one. Before
// the first successful resolution, failures fall back to spec.zone. After a
// zone has been observed, transient workload gaps retain status.zone so an
// OnDelete Pod replacement cannot manufacture two needless layout versions by
// flipping to spec.zone and back:
//
//   - Pod absent/not scheduled or Kubernetes Node temporarily unreadable: keep
//     the last observed zone, or spec.zone when there is no observation yet.
//   - Label absent on the Kubernetes Node: the cluster does not express that
//     topology any more; deliberately fall back to spec.zone.
//
// Re-resolution on every reconcile is deliberate: if a pod moves to a Kubernetes
// Node in a different failure domain, the layout should say so. Upstream
// minimizes the resulting churn (minimize_rebalance_load in ../garage
// src/rpc/layout/version.rs), so a single node's zone change reassigns only the
// partitions it must.
func (r *GarageNodeReconciler) effectiveNodeZone(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) string {
	log := logf.FromContext(ctx)

	src := node.Spec.ZoneFrom
	if src == nil || src.NodeLabel == "" {
		return node.Spec.Zone
	}
	// External nodes have no pod in this cluster (the webhook rejects the
	// combination, but a CR predating that validation could still exist).
	if node.Spec.External != nil {
		return node.Spec.Zone
	}

	fallback := func(reason string, err error, retainObserved bool) string {
		zone := node.Spec.Zone
		if retainObserved && node.Status.Zone != "" {
			zone = node.Status.Zone
		}
		log.V(1).Info("zoneFrom unresolved, using fallback zone",
			nodeValue, node.Name, "nodeLabel", src.NodeLabel, "zone", zone,
			"reason", reason, "error", err)
		return zone
	}

	var pod *corev1.Pod
	if isNodeLocalPoolBacked(node) {
		dsPod, err := r.daemonSetPodForNode(ctx, node, cluster)
		if err != nil {
			return fallback("node-local-pool pod not found", err, true)
		}
		pod = dsPod
	} else {
		podName := node.Name + "-0"
		pod = &corev1.Pod{}
		if err := r.Get(ctx, types.NamespacedName{Name: podName, Namespace: cluster.Namespace}, pod); err != nil {
			return fallback("pod not found", err, true)
		}
	}
	if pod.Spec.NodeName == "" {
		return fallback("pod not scheduled", nil, true)
	}

	k8sNode := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: pod.Spec.NodeName}, k8sNode); err != nil {
		return fallback("kubernetes node not readable", err, true)
	}
	zone := k8sNode.Labels[src.NodeLabel]
	if zone == "" {
		return fallback("label not set on kubernetes node", nil, false)
	}
	return zone
}

// getPodIPs returns all IP addresses assigned to the node's pod.
// The first element is the primary IP (pod.Status.PodIP). On dual-stack clusters
// additional IPs (IPv4 or IPv6) are appended from pod.Status.PodIPs.
func (r *GarageNodeReconciler) managedPodForNode(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (*corev1.Pod, error) {
	if node.Spec.External != nil {
		return nil, fmt.Errorf("external nodes have no operator-managed Pod")
	}
	if isNodeLocalPoolBacked(node) {
		pod, err := r.daemonSetPodForNode(ctx, node, cluster)
		if err != nil {
			return nil, err
		}
		if err := r.repairNodeLocalPoolPodNodeLabel(ctx, pod); err != nil {
			return nil, err
		}
		return pod, nil
	}
	return r.statefulSetPodForNode(ctx, node)
}

// reconcileNodeLocalPoolPodNodeLabel repairs the routing label on the exact
// current DaemonSet Pod for this GarageNode. A missing Pod is a normal
// workload gap and remains the caller's responsibility; any other read or
// patch error is surfaced so the next reconcile retries it.
func (r *GarageNodeReconciler) reconcileNodeLocalPoolPodNodeLabel(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	pod, err := r.daemonSetPodForNode(ctx, node, cluster)
	if err != nil {
		return err
	}
	return r.repairNodeLocalPoolPodNodeLabel(ctx, pod)
}

func (r *GarageNodeReconciler) repairNodeLocalPoolPodNodeLabel(ctx context.Context, pod *corev1.Pod) error {
	changed, err := ensureNodeLocalPoolPodNodeLabel(ctx, r.Client, pod)
	if err != nil {
		return fmt.Errorf("patching Pod %s/%s node-local routing label: %w", pod.Namespace, pod.Name, err)
	}
	if changed {
		logf.FromContext(ctx).Info("Repaired node-local-pool Pod routing label",
			"pod", pod.Name, "kubernetesNode", pod.Spec.NodeName)
	}
	return nil
}

func (r *GarageNodeReconciler) getPodIPs(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) ([]string, error) {
	if node.Spec.External != nil {
		return nil, fmt.Errorf("external nodes must have nodeId specified")
	}
	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		return nil, err
	}
	return managedPodIPs(pod)
}

func managedPodIPs(pod *corev1.Pod) ([]string, error) {
	if pod == nil {
		return nil, fmt.Errorf("managed Pod is missing")
	}
	if !pod.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("managed Pod %s is deleting", pod.Name)
	}
	if pod.Status.Phase != corev1.PodRunning {
		return nil, fmt.Errorf("managed Pod %s is not running (phase: %s)", pod.Name, pod.Status.Phase)
	}
	if pod.Status.PodIP == "" {
		return nil, fmt.Errorf("pod %s has no IP address yet", pod.Name)
	}

	seen := map[string]bool{pod.Status.PodIP: true}
	ips := []string{pod.Status.PodIP}
	for _, pip := range pod.Status.PodIPs {
		if pip.IP != "" && !seen[pip.IP] {
			seen[pip.IP] = true
			ips = append(ips, pip.IP)
		}
	}
	return ips, nil
}

func (r *GarageNodeReconciler) discoverNodeIDFromAdminAPI(ctx context.Context, garageClient *garage.Client, podIPs []string) (string, error) {
	log := logf.FromContext(ctx)

	status, err := garageClient.GetClusterStatus(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to get cluster status: %w", err)
	}

	if id, ok := findNodeByIPs(status.Nodes, podIPs); ok {
		log.Info("Discovered node ID from Admin API", "nodeID", id, "podIPs", podIPs)
		return id, nil
	}

	return "", fmt.Errorf("no node found with IPs %v in cluster status (cluster has %d nodes)", podIPs, len(status.Nodes))
}

// extractIPFromAddress extracts the IP address from an address string.
// Handles both IPv4 (ip:port) and IPv6 ([ip]:port) formats.

type managedPodIdentity struct {
	nodeID         string
	podIP          string
	podUID         types.UID
	dbEngine       string
	garageFeatures []string
}

func (r *GarageNodeReconciler) discoverNodeLocalPoolRecoveryNodeIdentity(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (*managedPodIdentity, error) {
	if r.nodeLocalPoolRecoveryNodeIDGetter != nil {
		pod, err := r.managedPodForNode(ctx, node, cluster)
		if err != nil {
			return nil, err
		}
		podIPs, err := managedPodIPs(pod)
		if err != nil {
			return nil, err
		}
		nodeID, err := r.nodeLocalPoolRecoveryNodeIDGetter(ctx, node, cluster, podIPs)
		if err != nil {
			return nil, err
		}
		return &managedPodIdentity{nodeID: nodeID, podIP: podIPs[0], podUID: pod.UID}, nil
	}
	return r.discoverNodeIdentityDirect(ctx, node, cluster)
}

// discoverNodeIdentityDirect resolves one exact owned Pod, uses that same
// object's primary IP and mounted startup token to query Garage's process-local
// identity, then re-resolves the managed Pod and requires its UID and selected
// IP to be unchanged. This closes Pod replacement and IP-reuse races across the
// network call.
func (r *GarageNodeReconciler) discoverNodeIdentityDirect(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (*managedPodIdentity, error) {
	log := logf.FromContext(ctx)
	// The caller already owns an exact GarageNode identity. Resolve its exact
	// StatefulSet/DaemonSet Pod by controller UID and use that Pod's mounted
	// Secret reference. Re-listing by mutable IP and a cluster-wide label can
	// authenticate against a different incarnation that reused the address.
	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		return nil, fmt.Errorf("resolving exact managed Pod: %w", err)
	}
	podIPs, err := managedPodIPs(pod)
	if err != nil {
		return nil, err
	}
	adminToken, err := mountedStaticAdminToken(ctx, r.nodeLocalPoolReader(), pod)
	if err != nil {
		return nil, fmt.Errorf("failed to get exact Pod startup admin token: %w", err)
	}

	adminPort := getAdminPort(cluster)
	directEndpoint := adminEndpoint(podIPs[0], adminPort)
	directClient := garage.NewClient(directEndpoint, adminToken)

	info, err := directClient.GetSelfNodeInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get self node info from pod directly: %w", err)
	}
	freshPod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		return nil, fmt.Errorf("re-resolving exact managed Pod after identity response: %w", err)
	}
	if freshPod.UID != pod.UID {
		return nil, fmt.Errorf("managed Pod changed UID from %s to %s while its Garage identity was queried", pod.UID, freshPod.UID)
	}
	freshIPs, err := managedPodIPs(freshPod)
	if err != nil {
		return nil, err
	}
	selectedIPStillOwned := false
	for _, ip := range freshIPs {
		if ip == podIPs[0] {
			selectedIPStillOwned = true
			break
		}
	}
	if !selectedIPStillOwned {
		return nil, fmt.Errorf("managed Pod %s no longer owns queried IP %s", pod.Name, podIPs[0])
	}
	log.Info("Discovered node ID from exact direct Pod self response", "nodeID", info.NodeID, "podIP", podIPs[0], "podUID", pod.UID)
	identity := &managedPodIdentity{
		nodeID:         info.NodeID,
		podIP:          podIPs[0],
		podUID:         pod.UID,
		dbEngine:       info.DBEngine,
		garageFeatures: append([]string(nil), info.GarageFeatures...),
	}
	// The end-of-pass observation reuses this proof instead of re-probing.
	recordGarageNodeIdentityProof(ctx, node, identity)
	return identity, nil
}

// validateManagedObservedIdentityFallback permits an offline status.nodeId only
// when Kubernetes proves that no current owned Pod exists, or when the current
// Pod is the exact UID whose identity was previously observed. Read, ownership,
// and UID ambiguity fail closed because a replacement can reuse both the
// predecessor's stable Pod name and its IP address.
func (r *GarageNodeReconciler) validateManagedObservedIdentityFallback(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		if errors.IsNotFound(err) || stderrors.Is(err, errManagedPodAbsent) {
			return nil
		}
		return fmt.Errorf("current managed Pod presence or ownership is ambiguous: %w", err)
	}
	observedPodUID := strings.TrimSpace(node.Status.ObservedPodUID)
	if observedPodUID == "" {
		return fmt.Errorf("current managed Pod %s/%s has UID %s, but status.observedPodUid is empty", pod.Namespace, pod.Name, pod.UID)
	}
	if string(pod.UID) != observedPodUID {
		return fmt.Errorf(
			"current managed Pod %s/%s has replacement UID %s, not previously authenticated UID %s",
			pod.Namespace, pod.Name, pod.UID, observedPodUID,
		)
	}
	return nil
}

// revalidateManagedPodIdentity closes the interval between a direct self query
// and a durable status or Garage layout write. The same owned Pod UID must
// still own the exact IP used for that process-local query.
func (r *GarageNodeReconciler) revalidateManagedPodIdentity(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	identity *managedPodIdentity,
) error {
	if identity == nil || identity.podUID == "" || identity.podIP == "" {
		return fmt.Errorf("direct managed-process identity has no complete Pod UID/IP binding")
	}
	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		return err
	}
	if pod.UID != identity.podUID {
		return fmt.Errorf("managed Pod changed UID from %s to %s after direct identity discovery", identity.podUID, pod.UID)
	}
	podIPs, err := managedPodIPs(pod)
	if err != nil {
		return err
	}
	for _, podIP := range podIPs {
		if podIP == identity.podIP {
			return nil
		}
	}
	return fmt.Errorf("managed Pod %s/%s UID %s no longer owns directly queried IP %s", pod.Namespace, pod.Name, pod.UID, identity.podIP)
}

// connectNodeToCluster connects a new node to the cluster by calling ConnectNode.
// This allows the cluster to discover the new node.
func (r *GarageNodeReconciler) connectNodeToCluster(ctx context.Context, garageClient *garage.Client, nodeID, podIP string, cluster *garagev1beta2.GarageCluster) error {
	rpcPort := getRPCPort(cluster)

	nodeAddr := rpcAddr(podIP, rpcPort)
	result, err := garageClient.ConnectNode(ctx, nodeID, nodeAddr)
	if err != nil {
		return err
	}
	if !result.Success && result.Error != nil {
		return fmt.Errorf("failed to connect node: %s", *result.Error)
	}
	return nil
}
