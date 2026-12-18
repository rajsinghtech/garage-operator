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
	"sort"
	"strings"
	"time"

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

func effectiveStorageDrainConsistencyMode(cluster *garagev1beta2.GarageCluster) string {
	if cluster == nil || cluster.Spec.Replication == nil || cluster.Spec.Replication.ConsistencyMode == "" {
		return consistencyModeConsistent
	}
	return strings.ToLower(cluster.Spec.Replication.ConsistencyMode)
}

// requireConsistentStorageDrain enforces the only upstream mode whose layout
// history is a durable data-migration barrier. In degraded and dangerous
// modes LayoutHelper discards the old active version before every registered
// sharded table (including block_ref) has reached quorum-safe convergence.
// The Admin API exposes no alternative transaction generation that could make
// an automatic positive-capacity removal safe in those modes.
func requireConsistentStorageDrain(cluster *garagev1beta2.GarageCluster) error {
	mode := effectiveStorageDrainConsistencyMode(cluster)
	if mode == consistencyModeConsistent {
		return nil
	}
	return fmt.Errorf(
		"%w: automatic positive-capacity drain requires spec.replication.consistencyMode: consistent; Garage mode %q discards historical layouts before block_ref migration is a durable quorum barrier. Roll every Garage process and federated site to consistent, wait for managed storage rollout and cluster health to converge, then retry",
		errUnsafeLayoutRoleRemoval, mode,
	)
}

// requireStorageDrainStartReady closes the desired-vs-running configuration
// race. A spec update renders consistent mode immediately, but OnDelete storage
// pods keep the old Garage process until the parent-controlled rollout has
// replaced every exact pod. The generation-bound condition is durable proof of
// that local handoff; live health is a second conservative start gate. External
// and federated peers remain an explicit operational contract and therefore use
// the stricter terminal queue-empty fallback.
func requireStorageDrainStartReady(cluster *garagev1beta2.GarageCluster) (string, error) {
	if cluster == nil {
		return garagev1beta1.ReasonStorageDrainWaitingForRollout,
			fmt.Errorf("%w: storage-drain layout owner is missing", errLayoutMutationPending)
	}
	if cluster.IsManagementHandle() {
		condition := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionManagementHandleReady)
		if condition == nil || condition.Status != metav1.ConditionTrue ||
			condition.ObservedGeneration != cluster.Generation {
			return garagev1beta1.ReasonStorageDrainWaitingForHealth, fmt.Errorf(
				"%w: management-handle layout owner must report ManagementHandleReady=True at generation %d before preparing an external GarageNode drain",
				errLayoutMutationPending, cluster.Generation,
			)
		}
		// A handle owns no local pod template or rollout. Live Garage health and
		// the layout-wide unverified-peer policy are checked separately against
		// the external Admin API; requiring StorageRolloutReady here would make a
		// connection-only topology impossible to manage.
		return "", nil
	}
	if factorMigrationActive(cluster) {
		return garagev1beta1.ReasonStorageDrainWaitingForRollout,
			fmt.Errorf("%w: replication-factor migration must finish before storage drain", errLayoutMutationPending)
	}
	if proof := clusterStorageDrainProof(cluster.Status.StorageDrain); proof != nil &&
		len(proof.UnavailableSourceNodeIDs) > 0 {
		// A lost rollout actor transfers directly into this exact durable drain.
		// The pre-transfer rollout record is the generation-bound convergence
		// baseline; requiring the now-cleared rollout condition again would make
		// destination-only recovery impossible. Live Garage health and exact
		// destination evidence remain mandatory below/at callers.
		return "", nil
	}
	if cluster.Status.StorageRollout != nil {
		return garagev1beta1.ReasonStorageDrainWaitingForRollout,
			fmt.Errorf("%w: managed pod replacement is still active", errLayoutMutationPending)
	}
	condition := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionStorageRolloutReady)
	if condition == nil || condition.Status != metav1.ConditionTrue ||
		condition.ObservedGeneration != cluster.Generation {
		return garagev1beta1.ReasonStorageDrainWaitingForRollout, fmt.Errorf(
			"%w: wait for StorageRolloutReady=True at GarageCluster generation %d before removing positive capacity",
			errLayoutMutationPending, cluster.Generation,
		)
	}
	health := cluster.Status.Health
	if health == nil || health.Status != healthStatusHealthy || !health.Healthy || !health.Available ||
		health.StorageNodesOK != health.StorageNodes ||
		health.PartitionsQuorum != health.Partitions || health.PartitionsAllOK != health.Partitions {
		return garagev1beta1.ReasonStorageDrainWaitingForHealth,
			fmt.Errorf("%w: Garage must report every storage node and partition fully healthy before storage drain", errLayoutMutationPending)
	}
	return "", nil
}

func effectiveStorageDrainUnverifiedPeersPolicy(
	cluster *garagev1beta2.GarageCluster,
) garagev1beta2.StorageDrainUnverifiedPeersPolicy {
	if cluster == nil || cluster.Spec.LayoutManagement == nil || cluster.Spec.LayoutManagement.Drain == nil ||
		cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy == "" {
		return garagev1beta2.StorageDrainUnverifiedPeersBlock
	}
	return cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy
}

func storageDrainRoleTagsFromLayout(layout *garage.ClusterLayout) map[string][]string {
	if layout == nil {
		return nil
	}
	roles := make(map[string][]string, len(layout.Roles))
	for i := range layout.Roles {
		role := &layout.Roles[i]
		roles[role.ID] = append([]string(nil), role.Tags...)
	}
	return roles
}

type storageDrainPeerAssessment struct {
	RequiresEmptyQueue bool
	ManagedPodUIDs     map[string]string
}

func liveManagedGarageNodePodUID(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
	node *garagev1beta1.GarageNode,
) (string, bool, error) {
	if node.Spec.External != nil || node.Status.ObservedPodUID == "" || !node.Status.Connected {
		return "", false, nil
	}
	// This check maps a Garage identity to the exact live Pod serving it. For
	// an ordinary member, observedGeneration == generation also proves the
	// node's current spec was reconciled. A drain-requested node is never
	// reconciled to a new spec (Reconcile's drain branch returns before the
	// workload path, and an active storage drain freezes the StatefulSet), so
	// requiring it there made any spec edit after suspension or drain start
	// leave the drain target itself "unverified" forever (#696). Its identity
	// binding does not depend on the generation: spec.nodeId is immutable
	// (api/v1beta1/garagenode_webhook.go:199-200), and the drain path records
	// observedPodUid only after the exact Pod's GetNodeInfo(self) answered the
	// node's durable ID (refreshGarageNodeObservation; upstream
	// src/api/admin/node.rs:17-32, Garage v2.6.0). The Pod UID match below is
	// still required, so a restarted Pod is unverified until it is re-proved.
	if node.Status.ObservedGeneration != node.Generation &&
		node.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
		return "", false, nil
	}
	if isNodeLocalPoolBacked(node) {
		pods := &corev1.PodList{}
		if err := reader.List(ctx, pods,
			client.InNamespace(node.Namespace),
			client.MatchingLabels(map[string]string{
				labelCluster: cluster.Name, labelTier: tierStorage, labelNodeLocalPool: node.Spec.NodeLocalPoolName,
			}),
		); err != nil {
			return "", false, err
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Spec.NodeName == node.Spec.KubernetesNodeName && string(pod.UID) == node.Status.ObservedPodUID &&
				pod.DeletionTimestamp.IsZero() && podReady(pod) {
				return string(pod.UID), true, nil
			}
		}
		return "", false, nil
	}
	pod := &corev1.Pod{}
	if err := reader.Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name + "-0"}, pod); err != nil {
		if apierrors.IsNotFound(err) {
			return "", false, nil
		}
		return "", false, err
	}
	if string(pod.UID) != node.Status.ObservedPodUID || !pod.DeletionTimestamp.IsZero() || !podReady(pod) {
		return "", false, nil
	}
	return string(pod.UID), true, nil
}

// assessStorageDrainPeers maps every current layout process and every exact
// removed source required by the proof to the live Kubernetes Pod observed by
// its GarageNode. A removed source is intentionally allowed to report
// InLayout=false: after Apply that is the process which must remain alive long
// enough to scan and offload its local blocks. A cluster-uid tag proves who
// authored a role, but not which process incarnation is serving it, so an
// orphaned/tag-only role remains unverified. External GarageNodes,
// foreign/federated processes, and a declared remote topology are also
// unverified: Garage's Admin API does not expose their running consistency mode
// or provide a cross-control-plane transaction lock.
//
// Block is the fail-closed default. AssumeConsistent is an explicit operator
// maintenance assertion; it never weakens the terminal queue-empty fallback.
func assessStorageDrainPeers(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
	roleTags map[string][]string,
	requiredNodeIDs []string,
) (storageDrainPeerAssessment, error) {
	if cluster == nil || cluster.UID == "" || reader == nil {
		return storageDrainPeerAssessment{}, fmt.Errorf("%w: cannot classify Garage layout processes without the layout-owner UID and Kubernetes reader", errUnsafeLayoutRoleRemoval)
	}
	managedPodUIDs := make(map[string]string)
	ambiguousManagedIDs := make(map[string]struct{})
	claimCounts := make(map[string]int)
	externalIDs := make(map[string]struct{})
	requiredIDs := make(map[string]struct{}, len(requiredNodeIDs))
	for _, nodeID := range normalizedNodeIDs(requiredNodeIDs) {
		requiredIDs[nodeID] = struct{}{}
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := reader.List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return storageDrainPeerAssessment{}, fmt.Errorf("%w: listing GarageNodes before storage drain: %v", errUnsafeLayoutRoleRemoval, err)
	}
	for i := range nodes.Items {
		node := &nodes.Items[i]
		clusterNamespace := node.Namespace
		if node.Spec.ClusterRef.Namespace != "" {
			clusterNamespace = node.Spec.ClusterRef.Namespace
		}
		if node.Spec.ClusterRef.Name != cluster.Name || clusterNamespace != cluster.Namespace {
			continue
		}
		objectClaims := make(map[string]struct{}, 3)
		for _, nodeID := range []string{node.Status.NodeID, node.Spec.NodeID} {
			nodeID = canonicalGarageNodeID(nodeID)
			if nodeID == "" {
				continue
			}
			if _, duplicateWithinObject := objectClaims[nodeID]; duplicateWithinObject {
				continue
			}
			objectClaims[nodeID] = struct{}{}
		}
		pinnedNodeID, err := node.TrustedNodeLocalPoolRecoveryNodeID()
		if err != nil {
			return storageDrainPeerAssessment{}, fmt.Errorf("%w: validating GarageNode %s retained identity pin: %v", errUnsafeLayoutRoleRemoval, node.Name, err)
		}
		if pinnedNodeID != "" {
			objectClaims[pinnedNodeID] = struct{}{}
		}
		if len(objectClaims) > 1 {
			for nodeID := range objectClaims {
				ambiguousManagedIDs[nodeID] = struct{}{}
			}
		}
		podUID, locallyVerified, err := liveManagedGarageNodePodUID(ctx, reader, cluster, node)
		if err != nil {
			return storageDrainPeerAssessment{}, fmt.Errorf("%w: verifying GarageNode %s process incarnation: %v", errUnsafeLayoutRoleRemoval, node.Name, err)
		}
		for nodeID := range objectClaims {
			claimCounts[nodeID]++
			if node.Spec.External != nil {
				externalIDs[nodeID] = struct{}{}
			} else if _, required := requiredIDs[nodeID]; locallyVerified && (node.Status.InLayout || required) {
				if previous, duplicate := managedPodUIDs[nodeID]; duplicate && previous != podUID {
					ambiguousManagedIDs[nodeID] = struct{}{}
					delete(managedPodUIDs, nodeID)
				} else if _, ambiguous := ambiguousManagedIDs[nodeID]; !ambiguous {
					managedPodUIDs[nodeID] = podUID
				}
			}
		}
	}
	for nodeID, claims := range claimCounts {
		if claims > 1 {
			ambiguousManagedIDs[nodeID] = struct{}{}
			delete(managedPodUIDs, nodeID)
		}
	}
	currentManagedPodUIDs := make(map[string]string)
	unverified := make([]string, 0)
	processIDs := make(map[string]struct{}, len(roleTags)+len(requiredIDs))
	for nodeID := range roleTags {
		processIDs[canonicalGarageNodeID(nodeID)] = struct{}{}
	}
	for nodeID := range requiredIDs {
		processIDs[nodeID] = struct{}{}
	}
	for nodeID := range processIDs {
		if _, external := externalIDs[nodeID]; external {
			unverified = append(unverified, shortID(nodeID)+" (external GarageNode)")
			continue
		}
		if _, ambiguous := ambiguousManagedIDs[nodeID]; ambiguous {
			unverified = append(unverified, shortID(nodeID)+" (ambiguous managed identity)")
			continue
		}
		if podUID, managed := managedPodUIDs[nodeID]; managed {
			currentManagedPodUIDs[nodeID] = podUID
			continue
		}
		unverified = append(unverified, shortID(nodeID)+" (foreign, orphaned, or unmapped process)")
	}
	if len(cluster.Spec.RemoteClusters) > 0 {
		unverified = append(unverified, "spec.remoteClusters (no cross-control-plane lock)")
	}
	if len(unverified) == 0 {
		return storageDrainPeerAssessment{ManagedPodUIDs: currentManagedPodUIDs}, nil
	}
	sort.Strings(unverified)
	if effectiveStorageDrainUnverifiedPeersPolicy(cluster) != garagev1beta2.StorageDrainUnverifiedPeersAssumeConsistent {
		return storageDrainPeerAssessment{}, fmt.Errorf(
			"%w: automatic positive-capacity drain is blocked by unverified Garage processes: %s; the safe default is spec.layoutManagement.drain.unverifiedPeersPolicy: Block. Use AssumeConsistent only as an explicit assertion that every external/federated process runs literal consistencyMode=consistent and all topology/Admin operations are serialized across sites",
			errUnsafeLayoutRoleRemoval, strings.Join(unverified, ", "),
		)
	}
	return storageDrainPeerAssessment{RequiresEmptyQueue: true, ManagedPodUIDs: currentManagedPodUIDs}, nil
}

func requireLiveStorageDrainHealth(
	ctx context.Context,
	garageClient *garage.Client,
	getter func(context.Context, *garage.Client) (*garage.ClusterHealth, error),
) error {
	if getter == nil {
		getter = func(ctx context.Context, client *garage.Client) (*garage.ClusterHealth, error) {
			return client.GetClusterHealth(ctx)
		}
	}
	health, err := getter(ctx, garageClient)
	if err != nil {
		return fmt.Errorf("%w: reading live Garage health immediately before storage-drain mutation: %v", errLayoutMutationPending, err)
	}
	if health == nil || health.Status != healthStatusHealthy || health.StorageNodes == 0 ||
		health.StorageNodesUp != health.StorageNodes || health.Partitions == 0 ||
		health.PartitionsQuorum != health.Partitions || health.PartitionsAllOK != health.Partitions {
		return fmt.Errorf(
			"%w: live Garage health must be healthy with every storage node up and every partition fully replicated before storage drain",
			errLayoutMutationPending,
		)
	}
	return nil
}

func (r *GarageClusterReconciler) requireBlockResyncQuiet(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
) error {
	return requireClusterStorageDrainSafety(
		ctx, r.Client, r.safetyReader(), r.layoutMutationCoordinator(), cluster, storageDrainActorForCluster(cluster),
		garageClient, r.blockResyncObservationGetter, r.blockRepairLauncher, r.clusterHealthGetter,
		r.blockResyncQuietPeriod,
	)
}

func (r *GarageNodeReconciler) requireBlockResyncQuiet(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
) error {
	return requireClusterStorageDrainSafety(
		ctx, r.Client, r.nodeLocalPoolReader(), r.layoutMutationCoordinator(), cluster, storageDrainActorForNode(node),
		garageClient, r.blockResyncObservationGetter, r.blockRepairLauncher, r.clusterHealthGetter,
		r.blockResyncQuietPeriod,
	)
}

func requireClusterStorageDrainSafety(
	ctx context.Context,
	kubeClient client.Client,
	reader client.Reader,
	coordinator *LayoutMutationCoordinator,
	cluster *garagev1beta2.GarageCluster,
	actor storageDrainActor,
	garageClient *garage.Client,
	getter func(context.Context, *garage.Client) (*blockResyncObservation, error),
	launcher func(context.Context, *garage.Client, string) error,
	healthGetter func(context.Context, *garage.Client) (*garage.ClusterHealth, error),
	configuredQuietPeriod time.Duration,
) error {
	if err := requireConsistentStorageDrain(cluster); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, garagev1beta1.ReasonStorageDrainUnsupportedConsistency, err)
	}
	if reason, err := requireStorageDrainStartReady(cluster); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, reason, err)
	}
	if err := requireLiveStorageDrainHealth(ctx, garageClient, healthGetter); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, garagev1beta1.ReasonStorageDrainWaitingForHealth, err)
	}
	previous := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if previous == nil || len(previous.RemovedStorageNodeIDs) == 0 || !sameStorageDrainActor(previous.Actor, actor) {
		return fmt.Errorf("%w: no exact durable positive-capacity role-removal transaction belongs to this actor", errLayoutMutationPending)
	}
	if previous.TargetHash != storageDrainProofTargetHash(previous) {
		return fmt.Errorf("%w: status.storageDrain target hash does not match removedNodeIds", errLayoutMutationPending)
	}
	if getter == nil {
		getter = readBlockResyncObservation
	}
	observation, err := getter(ctx, garageClient)
	if err != nil {
		// A federated Admin API read can fail transiently while every exact
		// process and repair worker remains unchanged. Preserve those durable
		// worker IDs and retry the observation; clearing only the quiet/completed
		// timestamps prevents stale evidence from authorizing deletion. A real
		// process restart is still detected by the managed-Pod fingerprint below
		// or by the recorded worker ID disappearing on the next successful read.
		retry := resetBlockResyncObservation(previous)
		if updateErr := updateClusterStorageDrainProof(
			ctx, kubeClient, cluster, storageDrainRevisionFromStatus(cluster.Status.StorageDrain), retry,
			"Garage block-proof observation is temporarily unavailable; retained exact repair workers and will retry: "+err.Error(),
		); updateErr != nil {
			return updateErr
		}
		return fmt.Errorf("%w: cannot prove Garage object-block migration complete: %v", errLayoutMutationPending, err)
	}
	observation, err = scopeBlockResyncObservation(previous, observation)
	if err != nil {
		// Keep the exact worker evidence while a source or destination is
		// temporarily unobservable. Once it returns, UID and worker-ID checks
		// below distinguish the same live process from a real restart.
		retry := resetBlockResyncObservation(previous)
		if updateErr := updateClusterStorageDrainProof(
			ctx, kubeClient, cluster, storageDrainRevisionFromStatus(cluster.Status.StorageDrain), retry,
			"Garage source-to-destination proof is temporarily unobservable; retained exact repair workers and will retry: "+err.Error(),
		); updateErr != nil {
			return updateErr
		}
		return fmt.Errorf("%w: cannot prove Garage source-to-destination block migration complete: %v", errLayoutMutationPending, err)
	}
	assessment, err := assessStorageDrainPeers(
		ctx, reader, cluster, observation.CurrentRoleTags, storageDrainLiveSourceNodeIDs(previous),
	)
	if err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, cluster, garagev1beta1.ReasonStorageDrainUnverifiedPeers, err)
	}
	if !sameStringMap(previous.ManagedPodUIDs, assessment.ManagedPodUIDs) {
		reset := resetBlockResyncEvidence(previous)
		reset.ManagedPodUIDs = copyStringMap(assessment.ManagedPodUIDs)
		if err := updateClusterStorageDrainProof(
			ctx, kubeClient, cluster, storageDrainRevisionFromStatus(cluster.Status.StorageDrain), reset,
			"A managed Garage process incarnation changed; discarded all worker-ID evidence before restarting the proof",
		); err != nil {
			return err
		}
		return fmt.Errorf("%w: a managed Garage process restarted; storage-drain worker evidence was reset", errLayoutMutationPending)
	}
	decision := evaluateBlockResyncProgress(
		previous, observation, time.Now(), effectiveBlockResyncQuietPeriod(configuredQuietPeriod, cluster), assessment.RequiresEmptyQueue,
	)
	if err := updateClusterStorageDrainProof(
		ctx, kubeClient, cluster, storageDrainRevisionFromStatus(cluster.Status.StorageDrain), decision.Proof, decision.Message,
	); err != nil {
		return err
	}
	if len(decision.LaunchNodeIDs) > 0 {
		if launcher == nil {
			launcher = func(ctx context.Context, client *garage.Client, nodeID string) error {
				return client.LaunchRepair(ctx, nodeID, garagev1beta1.RepairTypeBlocks)
			}
		}
		for _, nodeID := range decision.LaunchNodeIDs {
			if err := launcher(ctx, garageClient, nodeID); err != nil {
				return fmt.Errorf("%w: launching Blocks repair on verification node %s: %v", errLayoutMutationPending, shortID(nodeID), err)
			}
		}
		return fmt.Errorf("%w: %s", errLayoutMutationPending, decision.Message)
	}
	if !decision.Ready {
		return fmt.Errorf("%w: %s", errLayoutMutationPending, decision.Message)
	}
	// Keep the marker synchronized with the freshly persisted proof. It remains
	// active until the actor completes its Kubernetes handoff.
	key := layoutOwnerKey(cluster)
	ownerID := layoutRolloutOwnerID(cluster)
	if !coordinator.BeginStorageDrain(
		key, ownerID, actor.UID, decision.Proof.TransactionID, decision.Proof.TargetHash,
	) || !coordinator.ConfirmStorageDrain(
		key, ownerID, actor.UID, decision.Proof.TransactionID, decision.Proof.TargetHash,
	) {
		return fmt.Errorf("%w: durable storage-drain proof lost its in-memory exclusion", errLayoutMutationPending)
	}
	return nil
}

func requireStorageDrainAuthorizedTargets(
	cluster *garagev1beta2.GarageCluster,
	actor storageDrainActor,
	roleRemovalNodeIDs []string,
	removedStorageNodeIDs []string,
) error {
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if proof == nil || !sameStorageDrainActor(proof.Actor, actor) {
		return fmt.Errorf("%w: no exact durable storage-drain transaction belongs to this actor", errLayoutMutationPending)
	}
	if proof.TargetHash != storageDrainProofTargetHash(proof) {
		return fmt.Errorf("%w: status.storageDrain target hash is invalid", errLayoutMutationPending)
	}
	for _, nodeID := range normalizedNodeIDs(roleRemovalNodeIDs) {
		if !storageDrainRoleIntentIncludes(proof, nodeID) {
			return fmt.Errorf("%w: storage-drain transaction %s does not authorize role removal %s", errLayoutMutationPending, proof.TransactionID, shortID(nodeID))
		}
	}
	for _, nodeID := range normalizedNodeIDs(removedStorageNodeIDs) {
		if !blockResyncIntentIncludes(proof, nodeID) {
			return fmt.Errorf("%w: storage-drain transaction %s does not authorize positive-capacity removal %s", errLayoutMutationPending, proof.TransactionID, shortID(nodeID))
		}
	}
	return nil
}

// requireStorageDrainBeforeApply revalidates every safety assumption against
// live state after Garage's staging area has been re-read and immediately
// before Apply. Cached status is useful for reconciliation UX, but it is never
// the final authority to remove positive capacity.
func requireStorageDrainBeforeApply(
	ctx context.Context,
	kubeClient client.Client,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
	staged *garage.ClusterLayout,
	healthGetter func(context.Context, *garage.Client) (*garage.ClusterHealth, error),
) error {
	if reader == nil || cluster == nil {
		return fmt.Errorf("%w: cannot re-read the durable storage-drain owner immediately before Apply", errLayoutMutationPending)
	}
	expectedUID := cluster.UID
	expectedGeneration := cluster.Generation
	expectedRevision := storageDrainRevisionFromStatus(cluster.Status.StorageDrain)
	fresh := &garagev1beta2.GarageCluster{}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(cluster), fresh); err != nil {
		return fmt.Errorf("%w: re-reading GarageCluster immediately before Apply: %v", errLayoutMutationPending, err)
	}
	if fresh.UID != expectedUID || fresh.Generation != expectedGeneration ||
		!sameStorageDrainRevision(storageDrainRevisionFromStatus(fresh.Status.StorageDrain), expectedRevision) {
		return fmt.Errorf("%w: GarageCluster UID, generation, or exact storage-drain revision changed after staging; refusing Apply", errLayoutMutationPending)
	}
	if err := requireConsistentStorageDrain(fresh); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, fresh, garagev1beta1.ReasonStorageDrainUnsupportedConsistency, err)
	}
	if reason, err := requireStorageDrainStartReady(fresh); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, fresh, reason, err)
	}
	proof := clusterStorageDrainProof(fresh.Status.StorageDrain)
	if proof == nil || proof.TargetHash != storageDrainProofTargetHash(proof) {
		return fmt.Errorf("%w: fresh status.storageDrain actor or target intent is invalid immediately before Apply", errLayoutMutationPending)
	}
	assessment, err := assessStorageDrainPeers(
		ctx, reader, fresh, storageDrainRoleTagsFromLayout(staged), proof.RemovedStorageNodeIDs,
	)
	if err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, fresh, garagev1beta1.ReasonStorageDrainUnverifiedPeers, err)
	}
	stagedRoleRemovals := make([]string, 0)
	stagedStorageRemovals := make([]string, 0)
	capacityByNodeID := make(map[string]uint64, len(staged.Roles))
	for i := range staged.Roles {
		role := &staged.Roles[i]
		if role.Capacity != nil {
			capacityByNodeID[role.ID] = *role.Capacity
		}
	}
	for i := range staged.StagedRoleChanges {
		change := &staged.StagedRoleChanges[i]
		if !change.Remove {
			continue
		}
		stagedRoleRemovals = append(stagedRoleRemovals, change.ID)
		if capacityByNodeID[change.ID] > 0 {
			stagedStorageRemovals = append(stagedStorageRemovals, change.ID)
		}
	}
	if err := requireStorageDrainAuthorizedTargets(
		fresh, proof.Actor, stagedRoleRemovals, stagedStorageRemovals,
	); err != nil {
		return err
	}
	if !sameStringMap(proof.ManagedPodUIDs, assessment.ManagedPodUIDs) {
		return fmt.Errorf("%w: a managed Garage process incarnation changed after drain intent was recorded; refusing Apply until the durable proof is reset", errLayoutMutationPending)
	}
	if err := requireLiveStorageDrainHealth(ctx, garageClient, healthGetter); err != nil {
		return recordStorageDrainBlocked(ctx, kubeClient, fresh, garagev1beta1.ReasonStorageDrainWaitingForHealth, err)
	}
	return nil
}
