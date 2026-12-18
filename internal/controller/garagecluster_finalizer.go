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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func (r *GarageClusterReconciler) finalize(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	log.Info("Finalizing GarageCluster", "name", cluster.Name)
	if err := r.cancelStorageRolloutForDestroy(ctx, cluster); err != nil {
		return fmt.Errorf("canceling managed-Pod rollout for Destroy teardown: %w", err)
	}
	requiresNodeLocalCapability, err := r.nodeLocalPoolPrerequisitesRequired(ctx, cluster)
	if err != nil {
		return err
	}
	if requiresNodeLocalCapability {
		if err := r.assertNodeLocalPoolPrerequisites(ctx, cluster); err != nil {
			return err
		}
	} else if err := r.deleteRetainedNodeLocalPoolSchedulerProbe(ctx, cluster); err != nil {
		return err
	}

	// GarageBucket/GarageKey finalizers require the cluster's Admin connection.
	// Enumerate and wait for every referencing dependent before dismantling any
	// kind of cluster, not only management handles. Owner references cannot span
	// namespaces and background GC does not make an owner wait for dependent
	// finalizers, so relying on GC would let the cluster disappear first and make
	// the children's cluster-missing fast path abandon remote cleanup.
	pending, err := r.deleteGarageResourceDependents(ctx, cluster)
	if err != nil {
		return err
	}
	if pending {
		return fmt.Errorf("waiting for GarageBucket and GarageKey dependents to finalize through cluster %s/%s", cluster.Namespace, cluster.Name)
	}
	// A management handle (#269) owns no K8s workload and no Garage layout roles;
	// after its dependents are gone there is nothing else to finalize.
	if cluster.IsManagementHandle() {
		return nil
	}
	if storageRolloutMutationBoundaryActive(cluster) {
		existing, _, err := r.listNodeLocalPoolStorageNodes(ctx, cluster)
		if err != nil {
			return fmt.Errorf("checking node-local-pool identities before cluster finalization: %w", err)
		}
		blocked, err := r.recoverNodeLocalPoolRolloutExclusion(ctx, cluster, existing)
		if err != nil {
			return err
		}
		if blocked {
			return fmt.Errorf("%w: waiting for the active managed pod replacement before deleting cluster workloads", errLayoutMutationPending)
		}
	} else if r.layoutMutationCoordinator().NodeLocalPoolRolloutActive(layoutOwnerKey(cluster)) {
		return fmt.Errorf("%w: waiting for the referenced storage cluster's active managed pod replacement", errLayoutMutationPending)
	}

	// Drain is an explicit federated-site retirement workflow. Destroy is a
	// whole-store teardown and deliberately skips Garage's impossible empty
	// storage-layout transition. Gateway-only clusters always clean their
	// capacity-less roles from the referenced surviving storage layout.
	drainLayout := !cluster.HasStorageTier() ||
		cluster.EffectiveDeletionPolicy() == garagev1beta2.DeletionPolicyDrain
	completedClusterDrain, err := completedGarageClusterDrainAuthorizesFinalization(cluster)
	if err != nil {
		return fmt.Errorf("validating terminal GarageCluster drain handoff: %w", err)
	}
	if drainLayout && !completedClusterDrain {
		// Collect every referencing GarageNode ID before those dependent objects
		// are deleted. This includes user-authored Manual/SMB nodes.
		knownNodeIDs, err := r.collectGarageNodeIDs(ctx, cluster)
		if err != nil {
			return fmt.Errorf("building exact local identity inventory for Drain cleanup: %w", err)
		}
		// An operator upgrade can be followed immediately by deletion before the
		// legacy cluster-owned storage StatefulSet has migrated to GarageNodes or
		// its roles have acquired UID tags. Discover each live, exactly owned pod;
		// if any desired ordinal cannot identify itself, Drain must fail closed.
		if cluster.HasStorageTier() {
			legacyStorageNodeIDs, discoverErr := r.collectLiveLegacyStorageNodeIDs(ctx, cluster)
			if discoverErr != nil {
				return fmt.Errorf("building exact legacy storage identity inventory for Drain cleanup: %w", discoverErr)
			}
			for id := range legacyStorageNodeIDs {
				knownNodeIDs[id] = true
			}
		}
		// Pre-GarageNode edge gateway StatefulSets have no per-ordinal CR status,
		// and their legacy layout roles predate the cluster-uid tag. While their
		// pods are still alive behind this finalizer, query each exact owned pod's
		// local Admin API and add its self identity to the deletion inventory. If
		// discovery is unavailable, modern UID-tag cleanup still works and the
		// gateway-only best-effort policy below remains unchanged; ambiguous dead
		// legacy roles are never guessed from name/namespace tags.
		if cluster.HasGatewayTier() && !cluster.HasStorageTier() {
			gatewayNodeIDs, discoverErr := r.collectLiveEdgeGatewayNodeIDs(ctx, cluster)
			if discoverErr != nil {
				log.V(1).Info("Could not discover live legacy edge gateway identities during finalization", "error", discoverErr)
			} else {
				for id := range gatewayNodeIDs {
					knownNodeIDs[id] = true
				}
			}
		}
		if err := r.removeNodesFromLayout(ctx, cluster, knownNodeIDs); err != nil {
			// A storage role may still own the only copy of partitions in an active
			// layout. Fail closed: child GarageNode finalizers intentionally skip
			// their own removal once the parent is deleting, so continuing here would
			// stop storage without any remaining layout safety gate.
			if cluster.HasStorageTier() || cluster.HasNodeLocalPools() {
				return fmt.Errorf("waiting for safe Garage layout cleanup before deleting storage workloads: %w", err)
			}
			// A coordinator exclusion or an unsafe role classification is a
			// retryable safety decision, not an unreachable-remote best-effort
			// case. Releasing the finalizer here would permanently orphan the
			// exact role after the competing layout operation finishes.
			if stderrors.Is(err, errLayoutMutationPending) ||
				stderrors.Is(err, errLayoutRoleDraining) ||
				stderrors.Is(err, errUnsafeLayoutRoleRemoval) {
				return fmt.Errorf("waiting for safe Garage layout cleanup before deleting gateway workloads: %w", err)
			}
			// Gateway-only roles carry no object blocks. Preserve the historical
			// best-effort teardown for an unreachable external storage cluster.
			log.Error(err, "Failed to remove gateway nodes from layout (continuing with cleanup)")
		}
	} else if !drainLayout {
		log.Info("Destroy cleanup selected; skipping Garage layout mutation for whole-store teardown")
	} else {
		// The exact terminal proof is a durable authorization to finish local
		// Kubernetes cleanup. A restart may land here after the Admin Service or
		// some target pods are already gone; do not make their expected absence a
		// new prerequisite for completing deletion.
		log.Info("Resuming Kubernetes cleanup after completed Garage storage drain",
			"transaction", cluster.Status.StorageDrain.TransactionID)
	}
	survivingLayout := (!cluster.HasStorageTier() && cluster.HasGatewayTier()) ||
		(cluster.HasStorageTier() && cluster.EffectiveDeletionPolicy() == garagev1beta2.DeletionPolicyDrain)
	if survivingLayout {
		var revocationErrors []error
		if err := r.revokeOperatorMetricsToken(ctx, cluster); err != nil {
			revocationErrors = append(revocationErrors, fmt.Errorf("metrics token: %w", err))
		}
		if err := r.revokeOperatorAdminToken(ctx, cluster); err != nil {
			revocationErrors = append(revocationErrors, fmt.Errorf("full-scope operator token: %w", err))
		}
		if len(revocationErrors) > 0 {
			joined := stderrors.Join(revocationErrors...)
			if cluster.Annotations[garagev1beta1.AnnotationForceDeleteUnrevokedOperatorTokens] != annotationTrue {
				return fmt.Errorf(
					"revoking site-owned dynamic credentials before federated teardown failed: %w; restore a surviving Admin endpoint or explicitly set %s=true to delete only the local one-time Secrets and accept that any copied bearer may remain valid remotely",
					joined,
					garagev1beta1.AnnotationForceDeleteUnrevokedOperatorTokens,
				)
			}
			log.Error(joined, "Forcing teardown with unrevoked remote operator credential rows")
			if err := r.abandonLocalOperatorTokenSecrets(ctx, cluster); err != nil {
				return fmt.Errorf("abandoning local operator credential Secrets after explicit force: %w", err)
			}
		}
	}

	// Delete owned resources in order: current workloads, legacy Deployment,
	// Services, ConfigMap.
	// Note: Secret is auto-deleted via owner reference if controller-generated

	// Delete StatefulSet (for storage clusters)
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Name: cluster.Name, Namespace: cluster.Namespace}, sts); err == nil {
		if !metav1.IsControlledBy(sts, cluster) {
			log.Info("Leaving foreign same-name StatefulSet untouched during finalization", "name", sts.Name)
		} else {
			log.Info("Deleting StatefulSet", "name", sts.Name)
			if err := r.Delete(ctx, sts); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete StatefulSet: %w", err)
			}
		}
	} else if !errors.IsNotFound(err) {
		return err
	}

	// Delete additive node-local pool DaemonSets. HostPath data on the Nodes is
	// intentionally left in place.
	if err := r.deleteStorageDaemonSet(ctx, cluster); err != nil {
		return fmt.Errorf("failed to delete storage DaemonSet: %w", err)
	}

	// GarageNodes are logical dependents even in Manual mode, where they are
	// intentionally not owner-referenced. Delete all referencing nodes with
	// foreground propagation and keep shared config/services until their
	// StatefulSets are gone.
	pendingGarageNodes, err := r.deleteReferencingGarageNodes(ctx, cluster)
	if err != nil {
		return err
	}
	if pendingGarageNodes {
		return fmt.Errorf("%w: waiting for referencing GarageNodes and their workloads to terminate", errLayoutMutationPending)
	}

	// Delete any legacy gateway Deployment left by a pre-StatefulSet operator.
	deploy := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Name: cluster.Name, Namespace: cluster.Namespace}, deploy); err == nil {
		if !metav1.IsControlledBy(deploy, cluster) {
			log.Info("Leaving foreign same-name Deployment untouched during finalization", "name", deploy.Name)
		} else {
			log.Info("Deleting Deployment", "name", deploy.Name)
			if err := r.Delete(ctx, deploy); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete Deployment: %w", err)
			}
		}
	} else if !errors.IsNotFound(err) {
		return err
	}

	// Delete API Services (primary, ready-only and per-tier gateway sibling)
	for _, svcName := range []string{cluster.Name, readyAPIServiceName(cluster), cluster.Name + "-gateway"} {
		apiSvc := &corev1.Service{}
		if err := r.Get(ctx, types.NamespacedName{Name: svcName, Namespace: cluster.Namespace}, apiSvc); err == nil {
			if !metav1.IsControlledBy(apiSvc, cluster) {
				log.Info("Leaving foreign same-name API Service untouched during finalization", "name", apiSvc.Name)
				continue
			}
			log.Info("Deleting API Service", "name", apiSvc.Name)
			if err := r.Delete(ctx, apiSvc); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete API Service: %w", err)
			}
		} else if !errors.IsNotFound(err) {
			return err
		}
	}

	// Delete Headless Service
	headlessSvc := &corev1.Service{}
	headlessSvcName := cluster.Name + "-headless"
	if err := r.Get(ctx, types.NamespacedName{Name: headlessSvcName, Namespace: cluster.Namespace}, headlessSvc); err == nil {
		if !metav1.IsControlledBy(headlessSvc, cluster) {
			log.Info("Leaving foreign same-name headless Service untouched during finalization", "name", headlessSvc.Name)
		} else {
			log.Info("Deleting Headless Service", "name", headlessSvc.Name)
			if err := r.Delete(ctx, headlessSvc); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete Headless Service: %w", err)
			}
		}
	} else if !errors.IsNotFound(err) {
		return err
	}

	// ConfigMap and Secret config revisions are exact controller-owned children.
	// Owner-reference garbage collection removes both kinds after this finalizer
	// releases the GarageCluster. Never delete a fixed same-name object here: a
	// reconcile-blocking user collision is still not ours to destroy.

	// Delete per-tier PodDisruptionBudgets (storage: "<cluster>", gateway:
	// "<cluster>-gateway"). OwnerReferences would trigger GC anyway, but the
	// explicit delete keeps finalization deterministic even if the ownerRef
	// got severed by an admin.
	for _, name := range []string{cluster.Name, cluster.Name + "-gateway"} {
		pdb := &policyv1.PodDisruptionBudget{}
		err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: cluster.Namespace}, pdb)
		if errors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !metav1.IsControlledBy(pdb, cluster) {
			log.Info("Leaving foreign same-name PDB untouched during finalization", "name", pdb.Name)
			continue
		}
		log.Info("Deleting PDB", "name", pdb.Name)
		if err := r.Delete(ctx, pdb); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete PDB: %w", err)
		}
	}

	// A foreground-deletion capability probe is intentionally ownerless so the
	// garbage collector cannot remove it while this finalizer still needs the
	// scheduler proof. Namespace-cached evidence can let this terminal pass skip
	// reading the probe, so explicit cleanup must happen after every retained
	// node-local artifact has been retired and before the parent finalizer is
	// released.
	if err := r.deleteRetainedNodeLocalPoolSchedulerProbe(ctx, cluster); err != nil {
		return err
	}

	log.Info("GarageCluster finalization complete", "name", cluster.Name)
	return nil
}

func (r *GarageClusterReconciler) deleteGarageResourceDependents(ctx context.Context, cluster *garagev1beta2.GarageCluster) (bool, error) {
	// Namespace-scoped Roles cannot authorize an all-namespace List. Read every
	// configured namespace separately through the uncached APIReader so this
	// terminal barrier is authoritative without broadening RBAC. Cluster-scoped
	// installs retain one authoritative all-namespace List.
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	if !r.ClusterScoped && len(r.WatchNamespaces) == 0 {
		return false, fmt.Errorf("namespace-scoped GarageCluster finalization requires the configured watch namespace set")
	}
	pending := false
	targets, err := r.transitiveGarageResourceDependencyTargets(ctx, reader, cluster)
	if err != nil {
		return false, err
	}

	keys := &garagev1beta1.GarageKeyList{}
	if r.ClusterScoped {
		if err := reader.List(ctx, keys); err != nil {
			return false, fmt.Errorf("listing GarageKeys that reference management handle: %w", err)
		}
	} else {
		for _, namespace := range r.WatchNamespaces {
			page := &garagev1beta1.GarageKeyList{}
			if err := reader.List(ctx, page, client.InNamespace(namespace)); err != nil {
				return false, fmt.Errorf("listing GarageKeys in watched namespace %q that reference management handle: %w", namespace, err)
			}
			keys.Items = append(keys.Items, page.Items...)
		}
	}
	for i := range keys.Items {
		key := &keys.Items[i]
		if !clusterReferenceTargetsAny(key.Spec.ClusterRef, key.Namespace, targets) {
			continue
		}
		pending = true
		if key.DeletionTimestamp.IsZero() {
			if !controllerutil.ContainsFinalizer(key, garageKeyFinalizer) {
				controllerutil.AddFinalizer(key, garageKeyFinalizer)
				if err := r.Update(ctx, key); err != nil {
					return false, fmt.Errorf("adding cleanup finalizer to dependent GarageKey %s/%s: %w", key.Namespace, key.Name, err)
				}
				continue
			}
			if err := r.Delete(ctx, key); err != nil && !errors.IsNotFound(err) {
				return false, fmt.Errorf("deleting dependent GarageKey %s/%s: %w", key.Namespace, key.Name, err)
			}
		}
	}

	buckets := &garagev1beta1.GarageBucketList{}
	if r.ClusterScoped {
		if err := reader.List(ctx, buckets); err != nil {
			return false, fmt.Errorf("listing GarageBuckets that reference management handle: %w", err)
		}
	} else {
		for _, namespace := range r.WatchNamespaces {
			page := &garagev1beta1.GarageBucketList{}
			if err := reader.List(ctx, page, client.InNamespace(namespace)); err != nil {
				return false, fmt.Errorf("listing GarageBuckets in watched namespace %q that reference management handle: %w", namespace, err)
			}
			buckets.Items = append(buckets.Items, page.Items...)
		}
	}
	for i := range buckets.Items {
		bucket := &buckets.Items[i]
		if !clusterReferenceTargetsAny(bucket.Spec.ClusterRef, bucket.Namespace, targets) {
			continue
		}
		pending = true
		if bucket.DeletionTimestamp.IsZero() {
			if !controllerutil.ContainsFinalizer(bucket, garageBucketFinalizer) {
				controllerutil.AddFinalizer(bucket, garageBucketFinalizer)
				if err := r.Update(ctx, bucket); err != nil {
					return false, fmt.Errorf("adding cleanup finalizer to dependent GarageBucket %s/%s: %w", bucket.Namespace, bucket.Name, err)
				}
				continue
			}
			if err := r.Delete(ctx, bucket); err != nil && !errors.IsNotFound(err) {
				return false, fmt.Errorf("deleting dependent GarageBucket %s/%s: %w", bucket.Namespace, bucket.Name, err)
			}
		}
	}

	return pending, nil
}

func (r *GarageClusterReconciler) transitiveGarageResourceDependencyTargets(
	ctx context.Context, reader client.Reader, cluster *garagev1beta2.GarageCluster,
) (map[types.NamespacedName]struct{}, error) {
	targets := map[types.NamespacedName]struct{}{
		{Namespace: cluster.Namespace, Name: cluster.Name}: {},
	}
	clusters := &garagev1beta2.GarageClusterList{}
	if r.ClusterScoped {
		if err := reader.List(ctx, clusters); err != nil {
			return nil, fmt.Errorf("listing GarageCluster dependency handles: %w", err)
		}
	} else {
		for _, namespace := range r.WatchNamespaces {
			page := &garagev1beta2.GarageClusterList{}
			if err := reader.List(ctx, page, client.InNamespace(namespace)); err != nil {
				return nil, fmt.Errorf("listing GarageCluster dependency handles in watched namespace %q: %w", namespace, err)
			}
			clusters.Items = append(clusters.Items, page.Items...)
		}
	}

	for changed := true; changed; {
		changed = false
		for i := range clusters.Items {
			candidate := &clusters.Items[i]
			candidateKey := client.ObjectKeyFromObject(candidate)
			if _, known := targets[candidateKey]; known || candidate.Spec.ConnectTo == nil ||
				candidate.Spec.ConnectTo.ClusterRef == nil || candidate.Spec.ConnectTo.ClusterRef.KubeConfigSecretRef != nil {
				continue
			}
			ref := candidate.Spec.ConnectTo.ClusterRef
			refNamespace := ref.Namespace
			if refNamespace == "" {
				refNamespace = candidate.Namespace
			}
			if _, reachesTarget := targets[types.NamespacedName{Name: ref.Name, Namespace: refNamespace}]; reachesTarget {
				targets[candidateKey] = struct{}{}
				changed = true
			}
		}
	}
	return targets, nil
}

func clusterReferenceTargetsAny(
	ref garagev1beta1.ClusterReference, objectNamespace string, targets map[types.NamespacedName]struct{},
) bool {
	if ref.KubeConfigSecretRef != nil {
		return false
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = objectNamespace
	}
	_, found := targets[types.NamespacedName{Name: ref.Name, Namespace: namespace}]
	return found
}

// collectGarageNodeIDs collects node IDs from every GarageNode that belongs to this cluster.
// Called before deletion so node IDs are available for layout cleanup even if tags don't match.
func (r *GarageClusterReconciler) collectGarageNodeIDs(ctx context.Context, cluster *garagev1beta2.GarageCluster) (map[string]bool, error) {
	log := logf.FromContext(ctx)
	nodeIDs := make(map[string]bool)
	knownNodeLocalPoolNames := make(map[string]struct{})
	generatedNodeLocalPoolIDsByKubernetesNode := make(map[string]map[string]string)
	if cluster.Spec.Storage != nil {
		for i := range cluster.Spec.Storage.NodeLocalPools {
			knownNodeLocalPoolNames[cluster.Spec.Storage.NodeLocalPools[i].Name] = struct{}{}
		}
	}

	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	targets, err := r.transitiveGarageResourceDependencyTargets(ctx, reader, cluster)
	if err != nil {
		return nil, err
	}
	nodeList := &garagev1beta1.GarageNodeList{}
	if err := reader.List(ctx, nodeList, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, fmt.Errorf("listing GarageNodes for cleanup: %w", err)
	}

	for _, node := range nodeList.Items {
		if !clusterReferenceTargetsAny(node.Spec.ClusterRef, node.Namespace, targets) {
			continue
		}
		// A recreated node-local-pool child may know its retained HostPath identity
		// only through the controller-owned recovery annotation. Treat that pin as
		// a first-class Drain inventory source and reject any disagreement with a
		// status/spec identity rather than silently orphaning one of the roles.
		nodeID, err := node.ResolvedGarageNodeID()
		if err != nil {
			return nil, fmt.Errorf("resolving GarageNode %s/%s identity: %w", node.Namespace, node.Name, err)
		}
		pinnedNodeID, err := node.TrustedNodeLocalPoolRecoveryNodeID()
		if err != nil {
			return nil, fmt.Errorf("validating GarageNode %s/%s retained identity pin: %w", node.Namespace, node.Name, err)
		}
		if nodeID != "" && pinnedNodeID != "" && nodeID != pinnedNodeID {
			return nil, fmt.Errorf(
				"garageNode %s/%s reports identity %s but its retained HostPath pin is %s",
				node.Namespace, node.Name, shortID(nodeID), shortID(pinnedNodeID),
			)
		}
		if nodeID == "" {
			return nil, fmt.Errorf("garageNode %s/%s has no discovered status.nodeId or spec.nodeId", node.Namespace, node.Name)
		}
		nodeID = canonicalGarageNodeID(nodeID)
		if isNodeLocalPoolBacked(&node) {
			if node.Spec.NodeLocalPoolName == "" || node.Spec.KubernetesNodeName == "" {
				return nil, fmt.Errorf(
					"generated node-local-pool GarageNode %s/%s has incomplete pool or Kubernetes Node identity",
					node.Namespace, node.Name,
				)
			}
			if !metav1.IsControlledBy(&node, cluster) {
				return nil, fmt.Errorf(
					"node-local-pool GarageNode %s/%s is not controlled by exact GarageCluster UID %s",
					node.Namespace, node.Name, cluster.UID,
				)
			}
			knownNodeLocalPoolNames[node.Spec.NodeLocalPoolName] = struct{}{}
			byPool := generatedNodeLocalPoolIDsByKubernetesNode[node.Spec.KubernetesNodeName]
			if byPool == nil {
				byPool = make(map[string]string)
				generatedNodeLocalPoolIDsByKubernetesNode[node.Spec.KubernetesNodeName] = byPool
			}
			if previousNodeID, duplicate := byPool[node.Spec.NodeLocalPoolName]; duplicate {
				return nil, fmt.Errorf(
					"multiple generated GarageNodes claim node-local pool %q on Kubernetes Node %q with identities %s and %s",
					node.Spec.NodeLocalPoolName, node.Spec.KubernetesNodeName, shortID(previousNodeID), shortID(nodeID),
				)
			}
			byPool[node.Spec.NodeLocalPoolName] = nodeID
		}
		nodeIDs[nodeID] = true
	}

	// Recovery pins live on Kubernetes Nodes specifically so they survive a
	// force-deleted GarageCluster and the gap before replacement children are
	// materialized. Include them even when the current selector matches no Node.
	if r.ClusterScoped {
		kubernetesNodes := &corev1.NodeList{}
		if err := r.safetyReader().List(ctx, kubernetesNodes); err != nil {
			return nil, fmt.Errorf("listing Kubernetes Nodes for retained node-local-pool identity inventory: %w", err)
		}
		for i := range kubernetesNodes.Items {
			retainedNodeIDs, err := retainedNodeLocalPoolIdentityIDs(
				cluster, &kubernetesNodes.Items[i], knownNodeLocalPoolNames,
				generatedNodeLocalPoolIDsByKubernetesNode[kubernetesNodes.Items[i].Name],
			)
			if err != nil {
				return nil, err
			}
			for _, nodeID := range retainedNodeIDs {
				nodeIDs[nodeID] = true
			}
		}
	} else if hasNodeLocalPools(cluster) {
		return nil, fmt.Errorf("node-local-pool Drain requires cluster-scoped Kubernetes Node access to inventory retained identity pins")
	}

	if len(nodeIDs) > 0 {
		log.Info("Collected node IDs from GarageNode CRs", "count", len(nodeIDs))
	}
	return nodeIDs, nil
}

// collectLiveEdgeGatewayNodeIDs discovers exact identities from pods owned by
// this edge cluster's gateway StatefulSet. It exists only for safe deletion of
// legacy roles created before cluster-uid tags; it never uses ambiguous layout
// tags as an ownership signal.
func (r *GarageClusterReconciler) collectLiveEdgeGatewayNodeIDs(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (map[string]bool, error) {
	nodes, err := r.discoverLiveEdgeGatewayNodes(ctx, cluster)
	if err != nil {
		return nil, err
	}
	nodeIDs := make(map[string]bool, len(nodes))
	for _, discovered := range nodes {
		if discovered.id != "" {
			nodeIDs[discovered.id] = true
		}
	}
	return nodeIDs, nil
}

// discoverLiveEdgeGatewayNodes returns the exact identity of every running pod
// controlled by this edge cluster's gateway StatefulSet, as each pod reports it
// through its own Admin API.
func (r *GarageClusterReconciler) discoverLiveEdgeGatewayNodes(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) ([]bootstrapNodeInfo, error) {
	if cluster == nil || !cluster.HasGatewayTier() || cluster.HasStorageTier() {
		return nil, nil
	}

	statefulSet := &appsv1.StatefulSet{}
	key := types.NamespacedName{Name: gatewayWorkloadName(cluster), Namespace: cluster.Namespace}
	if err := r.safetyReader().Get(ctx, key, statefulSet); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading edge gateway StatefulSet: %w", err)
	}
	if !metav1.IsControlledBy(statefulSet, cluster) {
		return nil, fmt.Errorf("edge gateway StatefulSet %s is not controlled by GarageCluster %s", statefulSet.Name, cluster.Name)
	}

	pods := &corev1.PodList{}
	if err := r.safetyReader().List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(r.selectorLabelsForTier(cluster, tierGateway)),
	); err != nil {
		return nil, fmt.Errorf("listing edge gateway pods: %w", err)
	}
	ownedRunning := make([]corev1.Pod, 0, len(pods.Items))
	for i := range pods.Items {
		pod := &pods.Items[i]
		owner := metav1.GetControllerOf(pod)
		if owner == nil || owner.Kind != kindStatefulSet || owner.UID != statefulSet.UID ||
			pod.Status.Phase != corev1.PodRunning || pod.Status.PodIP == "" {
			continue
		}
		ownedRunning = append(ownedRunning, *pod)
	}
	return r.discoverNodesWithMountedStaticCredentials(ctx, ownedRunning, getAdminPort(cluster)), nil
}

// collectLiveLegacyStorageNodeIDs closes the upgrade/delete window before the
// old cluster-owned storage StatefulSet has been converted to per-node
// GarageNodes. Only pods controlled by that exact StatefulSet UID are trusted.
func (r *GarageClusterReconciler) collectLiveLegacyStorageNodeIDs(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (map[string]bool, error) {
	nodeIDs := make(map[string]bool)
	if cluster == nil || !cluster.HasStorageTier() {
		return nodeIDs, nil
	}
	statefulSet := &appsv1.StatefulSet{}
	key := types.NamespacedName{Name: cluster.Name, Namespace: cluster.Namespace}
	if err := r.safetyReader().Get(ctx, key, statefulSet); err != nil {
		if errors.IsNotFound(err) {
			return nodeIDs, nil
		}
		return nil, fmt.Errorf("reading legacy storage StatefulSet: %w", err)
	}
	if !metav1.IsControlledBy(statefulSet, cluster) {
		// A per-node/user workload that happens to share the historical name is
		// represented by its GarageNode status and is not legacy cluster state.
		return nodeIDs, nil
	}

	desiredReplicas := int32(1)
	if statefulSet.Spec.Replicas != nil {
		desiredReplicas = *statefulSet.Spec.Replicas
	}
	if desiredReplicas == 0 {
		return nodeIDs, nil
	}
	pods := &corev1.PodList{}
	if err := r.safetyReader().List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(r.selectorLabelsForTier(cluster, tierStorage)),
	); err != nil {
		return nil, fmt.Errorf("listing legacy storage pods: %w", err)
	}
	ownedRunning := make([]corev1.Pod, 0, len(pods.Items))
	for i := range pods.Items {
		pod := &pods.Items[i]
		owner := metav1.GetControllerOf(pod)
		if owner == nil || owner.Kind != kindStatefulSet || owner.UID != statefulSet.UID {
			continue
		}
		if pod.Status.Phase == corev1.PodRunning && pod.Status.PodIP != "" && pod.DeletionTimestamp.IsZero() {
			ownedRunning = append(ownedRunning, *pod)
		}
	}
	for _, discovered := range r.discoverNodesWithMountedStaticCredentials(ctx, ownedRunning, getAdminPort(cluster)) {
		if discovered.id != "" {
			nodeIDs[discovered.id] = true
		}
	}
	if int32(len(nodeIDs)) < desiredReplicas {
		return nil, fmt.Errorf(
			"legacy StatefulSet still desires %d storage identities but only %d exact live node IDs were discovered; wait for migration/readiness before deleting with Drain",
			desiredReplicas, len(nodeIDs),
		)
	}
	return nodeIDs, nil
}

func (r *GarageClusterReconciler) deleteReferencingGarageNodes(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	targets, err := r.transitiveGarageResourceDependencyTargets(ctx, reader, cluster)
	if err != nil {
		return false, err
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := reader.List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return false, fmt.Errorf("listing GarageNodes for cluster deletion: %w", err)
	}
	pending := false
	foreground := metav1.DeletePropagationForeground
	for i := range nodes.Items {
		node := &nodes.Items[i]
		if !clusterReferenceTargetsAny(node.Spec.ClusterRef, node.Namespace, targets) {
			continue
		}
		// GarageNodes are logical dependents even when Manual/SMB or External
		// registrations are intentionally user-authored without an ownerReference.
		// Destroy is an explicit whole-store teardown, so leaving those CRs behind
		// would also leave their StatefulSets running against a deleted Service and
		// make their fail-closed storage finalizers impossible to complete. Drain
		// reaches this point only after its durable all-role proof is terminal.
		pending = true
		if !node.DeletionTimestamp.IsZero() {
			continue
		}
		logf.FromContext(ctx).Info("Deleting referencing GarageNode", "name", node.Name)
		if err := r.Delete(ctx, node, &client.DeleteOptions{PropagationPolicy: &foreground}); err != nil && !errors.IsNotFound(err) {
			return true, fmt.Errorf("deleting referencing GarageNode %s: %w", node.Name, err)
		}
	}
	return pending, nil
}

// removeNodesFromLayout removes all nodes belonging to this cluster from the Garage layout.
// For gateway clusters, this connects to the storage cluster's admin API.
// For storage clusters, this connects to its own admin API.
func (r *GarageClusterReconciler) removeNodesFromLayout(ctx context.Context, cluster *garagev1beta2.GarageCluster, knownNodeIDs map[string]bool) error {
	log := logf.FromContext(ctx)

	// Determine which cluster's layout to modify and get the appropriate client
	var garageClient *garage.Client
	var err error

	if cluster.HasGatewayTier() && cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.ClusterRef != nil {
		// Gateway cluster with clusterRef: remove nodes from the storage cluster's layout
		garageClient, err = r.getStorageClusterClient(ctx, cluster)
		if err != nil {
			return fmt.Errorf("failed to get storage cluster client: %w", err)
		}
		log.Info("Removing gateway nodes from storage cluster layout",
			"storageCluster", cluster.Spec.ConnectTo.ClusterRef.Name)
	} else if cluster.HasGatewayTier() && cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.AdminAPIEndpoint != "" {
		// Gateway cluster with external admin API: remove nodes from the external storage cluster's layout
		garageClient, err = r.getExternalStorageClient(ctx, cluster)
		if err != nil {
			return fmt.Errorf("failed to get external storage cluster client: %w", err)
		}
		log.Info("Removing gateway nodes from external storage cluster layout",
			"endpoint", cluster.Spec.ConnectTo.AdminAPIEndpoint)
	} else {
		// Storage cluster: remove nodes from its own layout
		adminToken, err := r.getAdminToken(ctx, cluster)
		if err != nil {
			return fmt.Errorf("failed to get admin token: %w", err)
		}
		if adminToken == "" {
			return fmt.Errorf("deletionPolicy Drain requires a configured, readable Admin API token; refusing to stop storage without proving its roles left the surviving layout")
		}

		adminPort := getAdminPort(cluster)
		endpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain)
		garageClient = garage.NewClient(endpoint, adminToken)
	}

	mutate := func() error {
		return r.removeNodesFromLayoutLocked(ctx, cluster, knownNodeIDs, garageClient)
	}
	if cluster.HasGatewayTier() && !cluster.HasStorageTier() {
		// Garage permits multiple live layout versions and gateway roles never
		// participate in ring_assignment_data. Removing an exact capacity-less
		// role is therefore the cleanup operation that may advance an otherwise
		// draining history after that gateway disappears. Preserve the global
		// staging-area ownership check and every rollout/drain exclusion, but do
		// not require old layout versions to settle first. Positive-capacity roles
		// remain protected by removeNodesFromLayoutLocked's drain authorization.
		return runResolvedCapacitylessRoleRetirementMutation(
			ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster, mutate,
		)
	}
	if storageDrainActorMatches(cluster.Status.StorageDrain, storageDrainActorForCluster(cluster)) {
		return runLayoutMutationIgnoringStorageDrain(
			ctx, r.layoutMutationCoordinator(), cluster, storageDrainActorForCluster(cluster), garageClient, mutate,
		)
	}
	return runResolvedLayoutMutation(
		ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster, garageClient, mutate,
	)
}

func (r *GarageClusterReconciler) removeNodesFromLayoutLocked(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	knownNodeIDs map[string]bool,
	garageClient *garage.Client,
) error {
	log := logf.FromContext(ctx)

	// Get current layout
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}

	// Find only exact local identities. Federated sites commonly use the same
	// GarageCluster name/namespace, so the historical cluster:<name>/<namespace>
	// tag is not a safe ownership boundary in a replicated layout. New roles also
	// carry cluster-uid:<kubernetes-uid>; the GarageNode inventory covers roles
	// created before that tag was introduced.
	nodesToRemove := make([]garage.NodeRoleChange, 0)
	intendedRemovals := make([]garage.NodeRoleChange, 0)
	storageNodeIDsToRemove := make([]string, 0)
	roleNodeIDsToRemove := make([]string, 0)
	removesStorageRole := false
	hasLayoutRoleToRemove := false
	for _, role := range layout.Roles {
		if !knownNodeIDs[canonicalGarageNodeID(role.ID)] && !nodeBelongsToClusterUID(role.Tags, string(cluster.UID)) {
			continue
		}
		hasLayoutRoleToRemove = true
		roleNodeIDsToRemove = append(roleNodeIDsToRemove, role.ID)
		intendedRemovals = append(intendedRemovals, garage.NodeRoleChange{ID: role.ID, Remove: true})
		if role.Capacity != nil && *role.Capacity > 0 {
			removesStorageRole = true
			storageNodeIDsToRemove = append(storageNodeIDsToRemove, role.ID)
		}
		// Check if already staged for removal
		alreadyStaged := false
		for _, staged := range layout.StagedRoleChanges {
			if staged.ID == role.ID && staged.Remove {
				alreadyStaged = true
				break
			}
		}
		if !alreadyStaged {
			log.Info("Staging node for removal", "nodeId", shortID(role.ID), "tags", role.Tags)
			nodesToRemove = append(nodesToRemove, garage.NodeRoleChange{
				ID:     role.ID,
				Remove: true,
			})
		}
	}

	if hasLayoutRoleToRemove && layoutWritesBlocked(ctx) {
		// A Follower never removes roles. Hold the finalizer and the workload until
		// the layout writer site has removed them; the read-only path below then
		// proves the layout history settled.
		return newAwaitingLayoutWriterError(garagev1beta1.ReasonPendingRoleRemoval,
			"%d role(s) of GarageCluster %s/%s are still in the layout; the layout writer site must remove them",
			len(roleNodeIDsToRemove), cluster.Namespace, cluster.Name)
	}
	if !hasLayoutRoleToRemove {
		proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
		// A previous reconcile may have applied this gateway's exact role
		// removal and crashed before observing the resulting layout history.
		// Only the exact durable role-only intent proves this history belongs to
		// the deleting gateway; a never-joined gateway must not wait on unrelated
		// layout history. Keep the still-live workload behind its finalizer until
		// normal Garage ACK/sync convergence completes.
		if cluster.HasGatewayTier() && !cluster.HasStorageTier() {
			actor := storageDrainActorForCluster(cluster)
			if proof != nil {
				if !sameStorageDrainActor(proof.Actor, actor) || len(proof.RemovedStorageNodeIDs) != 0 {
					return fmt.Errorf("%w: gateway retirement found a non-role-only or differently owned durable drain", errLayoutMutationPending)
				}
				if len(proof.RoleRemovalNodeIDs) > 0 {
					if err := requireCapacitylessGatewayRetirementSettled(ctx, garageClient); err != nil {
						return err
					}
					if proof.CompletedAt == nil {
						if err := completeRoleOnlyClusterDrain(ctx, r.Client, cluster, layout); err != nil {
							return err
						}
						proof = clusterStorageDrainProof(cluster.Status.StorageDrain)
					}
					if proof != nil && proof.CompletedAt != nil {
						owner, err := resolveGarageLayoutOwner(ctx, r.safetyReader(), cluster)
						if err != nil {
							return fmt.Errorf("resolving canonical Garage layout owner before completing gateway retirement: %w", err)
						}
						r.layoutMutationCoordinator().EndStorageDrain(
							layoutOwnerKey(owner), layoutRolloutOwnerID(owner), actor.UID,
							proof.TransactionID, proof.TargetHash,
						)
					}
				}
			}
		}
		if proof == nil && cluster.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue &&
			cluster.EffectiveDeletionPolicy() == garagev1beta2.DeletionPolicyDrain {
			if err := r.ensureClusterBlockResyncIntent(ctx, cluster, layout, nil, nil); err != nil {
				return err
			}
			proof = clusterStorageDrainProof(cluster.Status.StorageDrain)
		}
		// A previous reconcile may have crashed immediately after Apply, when the
		// target roles are already absent but before any post-layout observation.
		// The pre-Apply status intent is the durable transaction boundary: never
		// interpret an empty current-role scan as proof that blocks finished moving.
		if proof != nil {
			if err := requireSettledLayoutHistory(ctx, garageClient); err != nil {
				return fmt.Errorf("%w: keeping storage workloads online after recorded role removal: %v", errLayoutMutationPending, err)
			}
			if len(proof.RemovedStorageNodeIDs) > 0 {
				if err := r.requireBlockResyncQuiet(ctx, cluster, garageClient); err != nil {
					return fmt.Errorf("keeping storage workloads online after recorded role removal: %w", err)
				}
			} else if sameStorageDrainActor(proof.Actor, storageDrainActorForCluster(cluster)) && proof.CompletedAt == nil {
				if err := completeRoleOnlyClusterDrain(ctx, r.Client, cluster, layout); err != nil {
					return err
				}
			}
		}
		log.Info("No nodes to remove from layout")
		return nil
	}
	// Record every positive-capacity target before staging or applying Garage's
	// global layout transaction. This write closes the crash window between
	// Apply and the first layout-history/ListWorkers observation.
	capacitylessGatewayRetirement := cluster.HasGatewayTier() && !cluster.HasStorageTier() && !removesStorageRole
	if capacitylessGatewayRetirement {
		if err := r.ensureCapacitylessGatewayRetirementIntent(ctx, cluster, roleNodeIDsToRemove); err != nil {
			return err
		}
	} else if err := r.ensureClusterBlockResyncIntent(ctx, cluster, layout, roleNodeIDsToRemove, storageNodeIDsToRemove); err != nil {
		return err
	}
	storageDrainProtectedApply := len(storageNodeIDsToRemove) > 0 ||
		storageDrainActorMatches(cluster.Status.StorageDrain, storageDrainActorForCluster(cluster))
	if storageDrainProtectedApply {
		if err := requireStorageDrainAuthorizedTargets(
			cluster, storageDrainActorForCluster(cluster), roleNodeIDsToRemove, storageNodeIDsToRemove,
		); err != nil {
			return err
		}
	}
	// Stage any removals that are not already present. If all target removals
	// were staged by an interrupted earlier reconcile, still apply them below;
	// treating "nothing new to stage" as completion would tear workloads down
	// while their roles remained active.
	var beforeApply func(*garage.ClusterLayout) error
	if len(storageNodeIDsToRemove) > 0 {
		beforeApply = func(staged *garage.ClusterLayout) error {
			return requireStorageDrainBeforeApply(
				ctx, r.Client, r.safetyReader(), cluster, garageClient, staged, r.clusterHealthGetter,
			)
		}
	}
	_, err = stageAndApplyExclusiveLayoutWithCheck(ctx, garageClient, layout, intendedRemovals, nil, func() error {
		if len(nodesToRemove) == 0 {
			return nil
		}
		if err := garageClient.UpdateClusterLayout(ctx, nodesToRemove); err != nil {
			return fmt.Errorf("failed to stage node removals: %w", err)
		}
		return nil
	}, beforeApply)
	if err != nil {
		recoveredErr := r.recoverClusterDrainApplyFailure(ctx, cluster, garageClient, intendedRemovals, err)
		if stderrors.Is(recoveredErr, errLayoutMutationPending) {
			return recoveredErr
		}
		if garage.IsReplicationConstraint(err) {
			return fmt.Errorf("%w: Garage rejected removal of %d node(s) because it would violate replication constraints: %v", errUnsafeLayoutRoleRemoval, len(nodesToRemove), recoveredErr)
		}
		return fmt.Errorf("failed to apply layout removal: %w", recoveredErr)
	}
	log.Info("Removed nodes from layout", "count", len(nodesToRemove))

	// Keep a capacity-less gateway workload alive until normal Garage metadata
	// ACK/sync convergence settles the version that removed it. Never call
	// ClusterLayoutSkipDeadNodes here: upstream applies that request globally to
	// every node the serving peer currently sees as down, so a gateway deletion
	// must not force-ACK an unrelated partitioned storage or gateway node.
	activeStorageRemoval := clusterStorageDrainProof(cluster.Status.StorageDrain)
	if cluster.HasGatewayTier() && !removesStorageRole &&
		(activeStorageRemoval == nil || len(activeStorageRemoval.RemovedStorageNodeIDs) == 0) {
		if err := requireCapacitylessGatewayRetirementSettled(ctx, garageClient); err != nil {
			return err
		}
		return fmt.Errorf("%w: capacity-less gateway role is absent and its layout history settled; recording the durable terminal handoff on the next reconcile", errLayoutMutationPending)
	}

	// Applying a storage-role removal leaves the previous layout active while
	// Garage synchronizes metadata. Historical versions can still serve object
	// blocks after the layout-history trackers clear, so keep every workload
	// online until the removed sources and current destinations also report a durable zero
	// block-resync window. The proof is status-backed across manager restarts.
	if removesStorageRole || (activeStorageRemoval != nil && len(activeStorageRemoval.RemovedStorageNodeIDs) > 0) {
		if err := requireSettledLayoutHistory(ctx, garageClient); err != nil {
			return fmt.Errorf("%w: keeping storage workloads online after layout removal: %v", errLayoutMutationPending, err)
		}
		if err := r.requireBlockResyncQuiet(ctx, cluster, garageClient); err != nil {
			return fmt.Errorf("keeping storage workloads online after layout removal: %w", err)
		}
	}

	return nil
}

// requireCapacitylessGatewayRetirementSettled is the post-Apply half of edge
// gateway removal. The mutation is allowed to start while older history is
// draining because deleting this exact capacity-less role can be what advances
// that history. Once applied, however, its predecessor must leave Garage's live
// history before the finalizer releases and deletes the workload. Garage's
// full-copy metadata tables include gateways, so even a capacity-less role
// removal must finish its normal metadata sync. Never call skip-dead-nodes here:
// upstream force-ACKs every node the serving daemon sees as down, and there is
// no target-scoped form of that API.
func requireCapacitylessGatewayRetirementSettled(
	ctx context.Context,
	garageClient *garage.Client,
) error {
	appliedVersion, versionOK := reReadLayoutVersion(ctx, garageClient)
	if !versionOK {
		return fmt.Errorf("%w: waiting to read the committed capacity-less gateway removal version", errLayoutMutationPending)
	}
	if err := requireSettledLayoutHistory(ctx, garageClient); err != nil {
		return fmt.Errorf("%w: keeping gateway workload online until role-removal layout version %d settles: %v",
			errLayoutMutationPending, appliedVersion, err)
	}
	return nil
}
