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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// bootstrapNodeInfo holds discovered node information
type bootstrapNodeInfo struct {
	id      string
	podIP   string
	podName string
	// adminToken is the exact static startup bearer referenced by this Pod.
	// During a credential rollout different Pod incarnations legitimately use
	// different immutable snapshots, so direct calls cannot share one token.
	adminToken string
	// tier is the cluster tier the pod belongs to (tierStorage or tierGateway),
	// derived from the pod's labelTier label. Empty when neither label is set.
	// Layout entries get a "tier:<tier>" tag for diagnostics and to scope
	// per-tier reconciliation (e.g. capacity assignment).
	tier string
}

// layoutConfig holds configuration for auto-managed node layout
type layoutConfig struct {
	zone                   string
	capacity               uint64
	tags                   []string
	capacityReservePercent int
	replicationFactor      int
	hasRemoteClusters      bool                   // Skip replication check if federation will bring nodes
	forceLayoutApply       bool                   // Manual override via annotation
	isGateway              bool                   // Gateway clusters have nil capacity
	clusterName            string                 // Cluster name used to identify nodes belonging to this cluster (via exact tag match)
	namespace              string                 // Namespace used together with clusterName for unique node identification
	clusterUID             string                 // Globally unique site ownership tag for federated layouts
	zoneRedundancy         *garage.ZoneRedundancy // Zone redundancy setting from cluster spec
	skipStaleDetection     bool                   // Skip stale node removal when some pods are not yet identified
	// desiredPodNames are the pod names the workload is supposed to run (edge
	// gateway StatefulSet ordinals). A role tagged with one of these names whose
	// pod has not reported an identity this pass is restarting, not stale (#732).
	// nil keeps the historical "not identified means stale" behavior.
	desiredPodNames map[string]bool
}

// managedAdminPort resolves the one TCP port used by Garage, Services, direct
// Pod probes, and generated credentials. A custom bindAddress takes precedence
// over bindPort, matching Garage's configuration semantics.
func managedAdminPort(cluster *garagev1beta2.GarageCluster) (int32, error) {
	if cluster == nil || cluster.Spec.Admin == nil {
		return DefaultAdminPort, nil
	}
	return garageconfig.ManagedBindPort(
		cluster.Spec.Admin.BindAddress,
		cluster.Spec.Admin.BindPort,
		DefaultAdminPort,
		"spec.admin.bindAddress",
	)
}

func validateManagedListenerPorts(cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil {
		return nil
	}
	listeners := make([]garageconfig.ListenerPort, 0, 5)
	add := func(address string, configuredPort, defaultPort int32, field string) error {
		port, err := garageconfig.ManagedBindPort(address, configuredPort, defaultPort, field)
		if err != nil {
			return err
		}
		listeners = append(listeners, garageconfig.ListenerPort{Field: field, Port: port})
		return nil
	}
	if err := add(cluster.Spec.Network.RPCBindAddress, cluster.Spec.Network.RPCBindPort, DefaultRPCPort, "spec.network.rpcBindAddress"); err != nil {
		return err
	}
	if cluster.Spec.S3API == nil {
		listeners = append(listeners, garageconfig.ListenerPort{Field: "spec.s3Api.bindAddress", Port: DefaultS3Port})
	} else if err := add(cluster.Spec.S3API.BindAddress, cluster.Spec.S3API.BindPort, DefaultS3Port, "spec.s3Api.bindAddress"); err != nil {
		return err
	}
	if cluster.Spec.K2VAPI != nil {
		if err := add(cluster.Spec.K2VAPI.BindAddress, cluster.Spec.K2VAPI.BindPort, DefaultK2VPort, "spec.k2vApi.bindAddress"); err != nil {
			return err
		}
	}
	if w := effectiveWebAPI(cluster); w != nil {
		if err := add(w.BindAddress, w.BindPort, DefaultWebPort, "spec.webApi.bindAddress"); err != nil {
			return err
		}
	}
	adminPort, err := managedAdminPort(cluster)
	if err != nil {
		return err
	}
	listeners = append(listeners, garageconfig.ListenerPort{Field: "spec.admin.bindAddress", Port: adminPort})
	return garageconfig.ValidateDistinctListenerPorts(listeners)
}

func validateGarageClusterRuntimeConfig(cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil {
		return nil
	}
	if err := garagev1beta2.ValidateSupportedPublicEndpoint(cluster.Spec.PublicEndpoint, "spec.publicEndpoint"); err != nil {
		return err
	}
	if service := cluster.Spec.Network.Service; service != nil {
		serviceType := service.Type
		if serviceType == "" {
			serviceType = corev1.ServiceTypeClusterIP
		}
		if (service.LoadBalancerIP != "" || len(service.LoadBalancerSourceRanges) > 0) && serviceType != corev1.ServiceTypeLoadBalancer {
			return fmt.Errorf("spec.network.service loadBalancerIP and loadBalancerSourceRanges require type: LoadBalancer")
		}
		if service.ExternalTrafficPolicy != "" {
			if service.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyCluster && service.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
				return fmt.Errorf("spec.network.service.externalTrafficPolicy must be Cluster or Local")
			}
			if serviceType != corev1.ServiceTypeLoadBalancer && serviceType != corev1.ServiceTypeNodePort {
				return fmt.Errorf("spec.network.service.externalTrafficPolicy requires type: LoadBalancer or NodePort")
			}
		}
	}
	if !cluster.IsManagementHandle() {
		if err := validateManagedListenerPorts(cluster); err != nil {
			return fmt.Errorf("managed listener: %w", err)
		}
	}
	if cluster.Spec.Network.RPCPingTimeout != nil {
		if err := garageconfig.ValidateRPCDuration(cluster.Spec.Network.RPCPingTimeout.Duration, "spec.network.rpcPingTimeout"); err != nil {
			return err
		}
	}
	if cluster.Spec.Network.RPCTimeout != nil {
		if err := garageconfig.ValidateRPCDuration(cluster.Spec.Network.RPCTimeout.Duration, "spec.network.rpcTimeout"); err != nil {
			return err
		}
	}
	if cluster.Spec.Storage != nil {
		if err := garageconfig.ValidateMetadataSnapshotInterval(
			cluster.Spec.Storage.MetadataAutoSnapshotInterval,
			"spec.storage.metadataAutoSnapshotInterval",
		); err != nil {
			return err
		}
	}
	if cluster.Spec.Database != nil {
		if err := validatePositiveRuntimeQuantity(cluster.Spec.Database.LMDBMapSize, "spec.database.lmdbMapSize"); err != nil {
			return err
		}
		if err := validatePositiveRuntimeQuantity(cluster.Spec.Database.FjallBlockCacheSize, "spec.database.fjallBlockCacheSize"); err != nil {
			return err
		}
	}
	if cluster.Spec.Blocks != nil {
		if err := validatePositiveRuntimeQuantity(cluster.Spec.Blocks.Size, "spec.blocks.size"); err != nil {
			return err
		}
		if err := validatePositiveRuntimeQuantity(cluster.Spec.Blocks.RAMBufferMax, "spec.blocks.ramBufferMax"); err != nil {
			return err
		}
		if cluster.Spec.Blocks.CompressionLevel != nil {
			if err := garageconfig.ValidateCompressionLevel(*cluster.Spec.Blocks.CompressionLevel, "spec.blocks.compressionLevel"); err != nil {
				return err
			}
		}
	}
	if cluster.Spec.ConnectTo != nil {
		if err := garageconfig.ValidateAdminAPIEndpoint(cluster.Spec.ConnectTo.AdminAPIEndpoint, "spec.connectTo.adminApiEndpoint"); err != nil {
			return err
		}
	}
	for i := range cluster.Spec.RemoteClusters {
		if cluster.Spec.RemoteClusters[i].DefaultCapacity != nil {
			return fmt.Errorf("spec.remoteClusters[%d].defaultCapacity is not supported; remote role capacity is owned by the source cluster layout", i)
		}
		if err := garageconfig.ValidateAdminAPIEndpoint(
			cluster.Spec.RemoteClusters[i].Connection.AdminAPIEndpoint,
			fmt.Sprintf("spec.remoteClusters[%d].connection.adminApiEndpoint", i),
		); err != nil {
			return err
		}
	}
	return nil
}

func validatePositiveRuntimeQuantity(value *resource.Quantity, field string) error {
	if value != nil && value.Sign() <= 0 {
		return fmt.Errorf("%s must be greater than zero", field)
	}
	return nil
}

// getAdminPort is used after admission/reconcile validation at endpoint
// construction sites whose existing signatures do not return an error.
func getAdminPort(cluster *garagev1beta2.GarageCluster) int32 {
	port, err := managedAdminPort(cluster)
	if err != nil {
		return DefaultAdminPort
	}
	return port
}

// getRPCPort returns the configured RPC port for the cluster
func getRPCPort(cluster *garagev1beta2.GarageCluster) int32 {
	if cluster == nil {
		return DefaultRPCPort
	}
	port, err := garageconfig.ManagedBindPort(cluster.Spec.Network.RPCBindAddress, cluster.Spec.Network.RPCBindPort, DefaultRPCPort, "spec.network.rpcBindAddress")
	if err != nil {
		return DefaultRPCPort
	}
	return port
}

func getS3Port(cluster *garagev1beta2.GarageCluster) int32 {
	if cluster == nil || cluster.Spec.S3API == nil {
		return DefaultS3Port
	}
	port, err := garageconfig.ManagedBindPort(cluster.Spec.S3API.BindAddress, cluster.Spec.S3API.BindPort, DefaultS3Port, "spec.s3Api.bindAddress")
	if err != nil {
		return DefaultS3Port
	}
	return port
}

func getK2VPort(cluster *garagev1beta2.GarageCluster) int32 {
	if cluster == nil || cluster.Spec.K2VAPI == nil {
		return DefaultK2VPort
	}
	port, err := garageconfig.ManagedBindPort(cluster.Spec.K2VAPI.BindAddress, cluster.Spec.K2VAPI.BindPort, DefaultK2VPort, "spec.k2vApi.bindAddress")
	if err != nil {
		return DefaultK2VPort
	}
	return port
}

func getWebPort(cluster *garagev1beta2.GarageCluster) int32 {
	w := effectiveWebAPI(cluster)
	if w == nil {
		return DefaultWebPort
	}
	port, err := garageconfig.ManagedBindPort(w.BindAddress, w.BindPort, DefaultWebPort, "spec.webApi.bindAddress")
	if err != nil {
		return DefaultWebPort
	}
	return port
}

// discoverNodes discovers the Garage node ID of each running pod.
//
// The identity comes from GetNodeInfo(node=self) on the exact Pod's Admin
// endpoint (upstream src/api/admin/api_server.rs:324 resolves "self" to the
// local node, and src/api/admin/node.rs:31-32 answers with
// hex(garage.system.id)). The previous heuristic read GetClusterStatus and
// picked the single entry with isUp=true and lastSeenSecsAgo=null. That entry
// is not unique: a freshly connected peer has last_seen=None until its first
// ping succeeds (src/net/peering.rs:71-91,462-466 and src/rpc/system.rs:417-419),
// and for node-local pools the "Ourself" address is rpc_public_addr
// (src/rpc/system.rs:412), a per-node Service rather than the Pod IP, so the
// IP fallback could not break the tie either. An unidentified Pod was dropped
// from the reconnect mesh, so connectNodes never repaired a peer link that
// Garage had abandoned after CONN_MAX_RETRIES (src/net/peering.rs:24-25,574).
func discoverNodes(ctx context.Context, pods []corev1.Pod, adminToken string, adminPort int32) []bootstrapNodeInfo {
	log := logf.FromContext(ctx)
	nodes := make([]bootstrapNodeInfo, 0, len(pods))

	for _, pod := range pods {
		endpoint := adminEndpoint(pod.Status.PodIP, adminPort)
		garageClient := garage.NewClient(endpoint, adminToken)

		// Bound each probe so one hung pod can't pin the single-worker reconciler
		// for the full 90s client timeout (mirrors connectToRemoteCluster).
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		self, err := garageClient.GetSelfNodeInfo(cctx)
		cancel()
		if err != nil {
			log.V(1).Info("Failed to get self identity from pod, will retry on next reconciliation", "pod", pod.Name, "error", err)
			continue
		}

		nodes = append(nodes, bootstrapNodeInfo{
			id:         self.NodeID,
			podIP:      pod.Status.PodIP,
			podName:    pod.Name,
			adminToken: adminToken,
			tier:       pod.Labels[labelTier],
		})
	}
	return nodes
}

func (r *GarageClusterReconciler) discoverNodesWithMountedStaticCredentials(
	ctx context.Context,
	pods []corev1.Pod,
	adminPort int32,
) []bootstrapNodeInfo {
	log := logf.FromContext(ctx)
	nodes := make([]bootstrapNodeInfo, 0, len(pods))
	for i := range pods {
		token, err := mountedStaticAdminToken(ctx, r.safetyReader(), &pods[i])
		if err != nil {
			log.V(1).Info("Could not resolve exact Pod startup Admin token", "pod", pods[i].Name, "error", err)
			continue
		}
		nodes = append(nodes, discoverNodes(ctx, []corev1.Pod{pods[i]}, token, adminPort)...)
	}
	return nodes
}

// findReachableClient finds the first reachable admin endpoint
func findReachableClient(ctx context.Context, nodes []bootstrapNodeInfo, adminToken string, adminPort int32) *garage.Client {
	for _, node := range nodes {
		endpoint := adminEndpoint(node.podIP, adminPort)
		token := node.adminToken
		if token == "" {
			token = adminToken
		}
		garageClient := garage.NewClient(endpoint, token)
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := garageClient.GetClusterHealth(cctx)
		cancel()
		if err == nil {
			return garageClient
		}
	}
	return nil
}

func (r *GarageClusterReconciler) healthStatusGarageClient(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	adminPort int32,
) *garage.Client {
	log := logf.FromContext(ctx)
	if token, ready, err := getReadyOperatorAdminToken(ctx, r.Client, cluster); err != nil {
		log.V(1).Info("Universally verified operator Admin token is temporarily unavailable for status", "error", err)
	} else if ready && token != "" {
		endpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain)
		return garage.NewClient(endpoint, token)
	}

	pods := &corev1.PodList{}
	if err := r.safetyReader().List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(map[string]string{labelCluster: cluster.Name}),
	); err != nil {
		log.V(1).Info("Could not list exact managed Pods for status", "error", err)
		return nil
	}
	running := make([]corev1.Pod, 0, len(pods.Items))
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase == corev1.PodRunning && pod.Status.PodIP != "" && pod.DeletionTimestamp.IsZero() {
			running = append(running, *pod)
		}
	}
	nodes := r.discoverNodesWithMountedStaticCredentials(ctx, running, adminPort)
	return findReachableClient(ctx, nodes, "", adminPort)
}

// bootstrapReconnectDecision decides whether the automatic RPC repair pass is
// needed. For a storage-bearing cluster, Garage's KnownNodes is the global
// federation membership and is therefore the correct expectation. Comparing
// ConnectedNodes with only the locally discovered Pods makes a disconnected
// remote node invisible to the trigger (for example, 17/18 connected still
// looks healthy against three local Pods). Gateway-only clusters deliberately
// retain the local expectation: their remote storage membership is expected and
// must not cause a gateway to reconnect on every pass.
func bootstrapReconnectDecision(
	cluster *garagev1beta2.GarageCluster,
	health *garage.ClusterHealth,
	localNodes int,
) (bool, int) {
	expectedNodes := localNodes
	if health != nil && cluster != nil && cluster.HasStorageTier() && health.KnownNodes > expectedNodes {
		expectedNodes = health.KnownNodes
	}
	if health == nil {
		return true, expectedNodes
	}

	needsReconnect := health.ConnectedNodes < expectedNodes
	if cluster != nil && !cluster.HasGatewayTier() &&
		health.Status != healthStatusHealthy && len(cluster.Spec.RemoteClusters) == 0 {
		needsReconnect = true
	}
	return needsReconnect, expectedNodes
}

// connectNodes connects all nodes together via RPC by having each node connect to all others
// This ensures that when a pod restarts with a new IP, all nodes learn about the new address
func connectNodes(ctx context.Context, nodes []bootstrapNodeInfo, adminToken string, adminPort, rpcPort int32) {
	log := logf.FromContext(ctx)
	// Have each node tell the cluster about all other nodes
	// This ensures IP address changes propagate to all nodes
	for _, sourceNode := range nodes {
		endpoint := adminEndpoint(sourceNode.podIP, adminPort)
		token := sourceNode.adminToken
		if token == "" {
			token = adminToken
		}
		nodeClient := garage.NewClient(endpoint, token)

		for _, targetNode := range nodes {
			if targetNode.id == sourceNode.id {
				continue // Skip self
			}
			addr := rpcAddr(targetNode.podIP, rpcPort)
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			result, err := nodeClient.ConnectNode(cctx, targetNode.id, addr)
			cancel()
			if err != nil {
				log.V(1).Info("Failed to connect node (API error)", "source", sourceNode.podName, "target", targetNode.podName, "error", err)
				continue
			}
			if !result.Success {
				errMsg := "unknown error"
				if result.Error != nil {
					errMsg = *result.Error
				}
				log.V(1).Info("Failed to connect node", "source", sourceNode.podName, "target", targetNode.podName, "error", errMsg)
			}
		}
	}
}

// calculateEffectiveCapacity computes capacity with reserve percentage applied
func calculateEffectiveCapacity(capacity uint64, reservePercent int) uint64 {
	if reservePercent > 0 && reservePercent <= 50 {
		return capacity * uint64(100-reservePercent) / 100
	}
	return capacity
}

// findStaleNodes identifies nodes in layout that are no longer running.
// It only considers nodes that belong to this cluster (identified by exact clusterName tag match).
// This prevents accidentally removing nodes from other clusters (e.g., a gateway cluster
// shouldn't remove storage nodes, and vice versa).
func findStaleNodes(ctx context.Context, layout *garage.ClusterLayout, zone string, runningNodes map[string]bool, clusterUID string, restartingPods map[string]bool) []garage.NodeRoleChange {
	log := logf.FromContext(ctx)

	// Nodes already staged for re-addition are skipped to avoid racing a
	// simultaneous update. Nodes already staged for removal are deliberately NOT
	// skipped: a retry after a failed Apply must keep claiming its own staged
	// removal, otherwise requireExclusiveStagedLayoutChanges sees it as a foreign
	// change and refuses to Apply forever. Re-staging an identical removal is
	// idempotent in Garage.
	alreadyStagedForAddition := make(map[string]bool)
	for _, change := range layout.StagedRoleChanges {
		if !change.Remove {
			alreadyStagedForAddition[change.ID] = true
		}
	}

	staleRoles := make([]garage.NodeRoleChange, 0)
	for _, role := range layout.Roles {
		// Only consider nodes in the same zone that aren't running
		if role.Zone != zone {
			continue
		}
		if runningNodes[role.ID] {
			continue
		}
		// Skip nodes that are being re-added (e.g., after a pod restart with new config).
		// This prevents race conditions where we'd try to remove a node that's
		// simultaneously being updated.
		if alreadyStagedForAddition[role.ID] {
			continue
		}

		// Only a globally unique Kubernetes object UID is authoritative here.
		// Federated sites commonly reuse name, namespace, and even zone; the
		// historical cluster:<name>/<namespace> tag cannot prove which controller
		// owns a disconnected identity. Legacy roles without a UID are left for an
		// explicit drain after live roles have been retagged.
		if !nodeBelongsToClusterUID(role.Tags, clusterUID) {
			continue
		}
		// #732: a role whose pod is still desired but has not reported an
		// identity on this pass (Pending, ContainerCreating, Terminating, admin
		// API not up yet) belongs to a restarting pod. With a persistent
		// metadata dir Garage reloads the same node_key and comes back as the
		// same node (garage v2.6.0 src/rpc/system.rs:210-225), so removing the
		// role here drops a gateway that is about to serve traffic again. Only
		// a desired pod that is now running a *different* identity proves the
		// role was replaced; long-dead roles are left to the dwell-gated
		// gateway tombstone reaper.
		if roleTaggedWithAny(role.Tags, restartingPods) {
			log.V(1).Info("Keeping layout role of a desired pod that has not reported its identity yet",
				"nodeId", shortID(role.ID), "tags", role.Tags)
			continue
		}

		log.Info("Found stale node in layout", "nodeId", shortID(role.ID), "zone", role.Zone, "tags", role.Tags)
		staleRoles = append(staleRoles, garage.NodeRoleChange{
			ID:     role.ID,
			Remove: true,
		})
	}
	return staleRoles
}

// restartingDesiredPods returns the desired pod names that have no discovered
// identity in nodes. Their layout roles must not be treated as stale.
func restartingDesiredPods(desired map[string]bool, nodes []bootstrapNodeInfo) map[string]bool {
	if len(desired) == 0 {
		return nil
	}
	identified := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n.id != "" {
			identified[n.podName] = true
		}
	}
	restarting := make(map[string]bool)
	for name := range desired {
		if !identified[name] {
			restarting[name] = true
		}
	}
	return restarting
}

func roleTaggedWithAny(tags []string, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, tag := range tags {
		if names[tag] {
			return true
		}
	}
	return false
}

// countTotalNodesAfterApply calculates how many nodes will exist after staged changes are applied.
// Stale Remove entries (targeting node IDs not present in layout.Roles) are ignored — Garage drops
// them silently during apply (see upstream src/rpc/layout/version.rs calculate_next_version), so
// counting them here would falsely report a smaller post-apply node count and deadlock the gate
// in applyLayoutAfterAssignment.
func countTotalNodesAfterApply(layout *garage.ClusterLayout) int {
	existing := make(map[string]bool, len(layout.Roles))
	for _, role := range layout.Roles {
		existing[role.ID] = true
	}
	total := len(layout.Roles)
	for _, change := range layout.StagedRoleChanges {
		if change.Remove {
			if existing[change.ID] {
				total--
			}
		} else {
			if !existing[change.ID] {
				total++
			}
		}
	}
	return total
}

// layoutAssignmentNeedsWrite reports whether assignNewNodesToLayout would stage
// or apply anything. Bootstrap uses this to skip the coordinator on a healthy
// already-assigned cluster.
func layoutAssignmentNeedsWrite(ctx context.Context, layout *garage.ClusterLayout, nodes []bootstrapNodeInfo, cfg layoutConfig) (bool, error) {
	if layout == nil {
		return false, fmt.Errorf("failed to get cluster layout: no layout")
	}
	existingRoles := make(map[string]*garage.LayoutNodeRole)
	for i := range layout.Roles {
		existingRoles[layout.Roles[i].ID] = &layout.Roles[i]
	}
	stagedNodes := make(map[string]garage.NodeRoleChange)
	for _, change := range layout.StagedRoleChanges {
		if !change.Remove {
			stagedNodes[change.ID] = change
		}
	}
	effectiveCapacity := calculateEffectiveCapacity(cfg.capacity, cfg.capacityReservePercent)
	const minCapacity uint64 = 1024
	hasStorageNode := false
	for _, n := range nodes {
		if n.tier == tierStorage {
			hasStorageNode = true
			break
		}
	}
	if hasStorageNode && effectiveCapacity < minCapacity {
		return false, fmt.Errorf("effective capacity %d bytes is below minimum of %d bytes (1 KB); "+
			"check storage.data.size and capacityReservePercent settings", effectiveCapacity, minCapacity)
	}
	zone := cfg.zone
	if zone == "" {
		zone = defaultZoneName
	}
	hasWork := false
	runningNodes := make(map[string]bool)
	for _, node := range nodes {
		runningNodes[node.id] = true
		desiredTags := buildNodeTags(cfg.clusterName, cfg.namespace, node.tier, cfg.tags, node.podName, cfg.clusterUID)
		var desiredCapacity *uint64
		if node.tier == tierStorage || (node.tier == "" && !cfg.isGateway) {
			cap := effectiveCapacity
			desiredCapacity = &cap
		}
		desiredRole := garage.NodeRoleChange{ID: node.id, Zone: zone, Tags: desiredTags, Capacity: desiredCapacity}
		existingRole, exists := existingRoles[node.id]
		if exists {
			legacyUIDOnly := existingRole.Zone == zone &&
				sameRoleCapacity(existingRole.Capacity, desiredCapacity) &&
				legacyRoleOnlyMissingClusterUID(existingRole.Tags, desiredTags, cfg.clusterUID)
			if detectNodeConfigDrift(existingRole, zone, desiredTags, desiredCapacity) && !legacyUIDOnly {
				hasWork = true
			}
			continue
		}
		if staged, stagedAlready := stagedNodes[node.id]; stagedAlready {
			if !sameStagedRoleChange(staged, desiredRole) {
				return false, fmt.Errorf("%w: staged bootstrap role for node %s does not match the current discovered identity", errLayoutMutationPending, shortID(node.id))
			}
			hasWork = true
			continue
		}
		hasWork = true
	}
	if !cfg.skipStaleDetection && len(findStaleNodes(ctx, layout, zone, runningNodes, cfg.clusterUID, restartingDesiredPods(cfg.desiredPodNames, nodes))) > 0 {
		hasWork = true
	}
	if len(layout.StagedRoleChanges) > 0 || layout.StagedParameters != nil {
		hasWork = true
	}
	if zoneRedundancyDiffers(cfg.zoneRedundancy, layout.Parameters) {
		hasWork = true
	}
	return hasWork, nil
}

// assignNewNodesToLayout assigns undiscovered nodes to the cluster layout and fixes config drift.
//
// Both storage- and gateway-tier pods are staged into the layout. Gateways
// receive capacity=nil (matching `garage layout assign --gateway` upstream),
// so they're excluded from ring_assignment_data but ARE included in
// layout.all_nodes() — which is what FullReplication (key_table,
// bucket_table, bucket_alias_table, admin_token_table) uses to decide
// where to write. Without a layout entry the gateway's local DB never
// receives those writes, and Garage's S3 sig-auth path
// (src/api/common/signature/payload.rs:413, get_local()) returns
// "No such key" on every request.
func assignNewNodesToLayout(ctx context.Context, garageClient *garage.Client, nodes []bootstrapNodeInfo, cfg layoutConfig) error {
	log := logf.FromContext(ctx)

	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}

	// Build map of existing roles by ID for drift detection
	existingRoles := make(map[string]*garage.LayoutNodeRole)
	for i := range layout.Roles {
		existingRoles[layout.Roles[i].ID] = &layout.Roles[i]
	}
	// Also track staged changes
	stagedNodes := make(map[string]garage.NodeRoleChange)
	for _, change := range layout.StagedRoleChanges {
		if !change.Remove {
			stagedNodes[change.ID] = change
		}
	}

	effectiveCapacity := calculateEffectiveCapacity(cfg.capacity, cfg.capacityReservePercent)

	// Validate minimum capacity - Garage requires at least 1024 bytes (1 KB).
	// Only enforce when there's any storage-tier pod in this batch; pure
	// gateway-only clusters legitimately have no capacity.
	// See: src/api/admin/layout.rs - "Capacity should be at least 1K (1024)"
	const minCapacity uint64 = 1024
	hasStorageNode := false
	for _, n := range nodes {
		if n.tier == tierStorage {
			hasStorageNode = true
			break
		}
	}
	if hasStorageNode && effectiveCapacity < minCapacity {
		return fmt.Errorf("effective capacity %d bytes is below minimum of %d bytes (1 KB); "+
			"check storage.data.size and capacityReservePercent settings", effectiveCapacity, minCapacity)
	}

	zone := cfg.zone
	if zone == "" {
		zone = defaultZoneName
	}

	// Find new nodes to add and detect config drift on existing nodes
	newRoles := make([]garage.NodeRoleChange, 0, len(nodes))
	resumedRoles := make([]garage.NodeRoleChange, 0, len(nodes))
	driftRoles := make([]garage.NodeRoleChange, 0)
	for _, node := range nodes {
		// Build desired tags for this node
		desiredTags := buildNodeTags(cfg.clusterName, cfg.namespace, node.tier, cfg.tags, node.podName, cfg.clusterUID)
		// Capacity is per-tier: storage pods own real data, gateways do not.
		// The cluster-wide cfg.isGateway flag is only correct for pure gateway-only
		// clusters; for unified storage+gateway CRs we must look at each pod's tier
		// so gateway pods never enter storage_sets with phantom capacity.
		var desiredCapacity *uint64
		if node.tier == tierStorage || (node.tier == "" && !cfg.isGateway) {
			cap := effectiveCapacity
			desiredCapacity = &cap
		}

		desiredRole := garage.NodeRoleChange{
			ID:       node.id,
			Zone:     zone,
			Tags:     desiredTags,
			Capacity: desiredCapacity,
		}

		// Check if node already exists in layout
		existingRole, exists := existingRoles[node.id]
		if exists {
			// Check for config drift
			legacyUIDOnly := existingRole.Zone == zone &&
				sameRoleCapacity(existingRole.Capacity, desiredCapacity) &&
				legacyRoleOnlyMissingClusterUID(existingRole.Tags, desiredTags, cfg.clusterUID)
			if detectNodeConfigDrift(existingRole, zone, desiredTags, desiredCapacity) && !legacyUIDOnly {
				log.Info("Config drift detected on node, updating",
					"nodeId", node.id[:16],
					"podName", node.podName,
					"existingZone", existingRole.Zone,
					"desiredZone", zone,
					"existingTags", existingRole.Tags,
					"desiredTags", desiredTags)
				driftRoles = append(driftRoles, desiredRole)
			} else {
				log.V(1).Info("Node already in layout with correct config", "nodeId", node.id, "podName", node.podName)
			}
			continue
		}

		// Check if already staged
		if staged, stagedAlready := stagedNodes[node.id]; stagedAlready {
			if !sameStagedRoleChange(staged, desiredRole) {
				return fmt.Errorf("%w: staged bootstrap role for node %s does not match the current discovered identity", errLayoutMutationPending, shortID(node.id))
			}
			log.V(1).Info("Node already staged", "nodeId", node.id, "podName", node.podName)
			resumedRoles = append(resumedRoles, desiredRole)
			continue
		}

		// New node - add to layout
		newRoles = append(newRoles, desiredRole)
	}

	// Build running nodes map for stale detection
	runningNodes := make(map[string]bool)
	for _, node := range nodes {
		runningNodes[node.id] = true
	}

	// Find stale nodes only when all running pods have been successfully identified.
	// If any pod couldn't be resolved to a node ID (still starting), we'd wrongly
	// mark its layout entry as stale and destroy the cluster layout on restart.
	var staleRoles []garage.NodeRoleChange
	if !cfg.skipStaleDetection {
		staleRoles = findStaleNodes(ctx, layout, zone, runningNodes, cfg.clusterUID, restartingDesiredPods(cfg.desiredPodNames, nodes))
	}

	// Combine all changes: new nodes, drift fixes, and stale node removals
	allChanges := make([]garage.NodeRoleChange, 0, len(newRoles)+len(driftRoles)+len(staleRoles))
	allChanges = append(allChanges, newRoles...)
	allChanges = append(allChanges, driftRoles...)
	allChanges = append(allChanges, staleRoles...)
	intendedChanges := make([]garage.NodeRoleChange, 0, len(resumedRoles)+len(allChanges))
	intendedChanges = append(intendedChanges, resumedRoles...)
	intendedChanges = append(intendedChanges, allChanges...)
	var desiredParameters *garage.LayoutParameters
	if zoneRedundancyDiffers(cfg.zoneRedundancy, layout.Parameters) {
		desiredParameters = &garage.LayoutParameters{ZoneRedundancy: cfg.zoneRedundancy}
	}

	if len(intendedChanges) == 0 && desiredParameters == nil &&
		len(layout.StagedRoleChanges) == 0 && layout.StagedParameters == nil {
		log.V(1).Info("No staged layout changes to apply")
		return nil
	}

	// Stage changes if any.
	if len(allChanges) > 0 {
		if len(newRoles) > 0 {
			log.Info("Adding nodes to cluster layout", "count", len(newRoles))
		}
		if len(driftRoles) > 0 {
			log.Info("Fixing config drift on existing nodes", "count", len(driftRoles))
		}
		if len(staleRoles) > 0 {
			log.Info("Removing stale nodes from cluster layout", "count", len(staleRoles))
		}

	}
	deferred := false
	_, err = stageAndApplyExclusiveLayoutWithCheck(
		ctx, garageClient, layout, intendedChanges, desiredParameters,
		func() error {
			if len(allChanges) == 0 && desiredParameters == nil {
				return nil
			}
			if desiredParameters != nil {
				log.V(1).Info("Including zone redundancy in layout update", "zoneRedundancy", cfg.zoneRedundancy)
			}
			if err := garageClient.UpdateClusterLayoutWithParams(ctx, garage.UpdateClusterLayoutRequest{
				Roles: allChanges, Parameters: desiredParameters,
			}); err != nil {
				return fmt.Errorf("failed to update cluster layout: %w", err)
			}
			return nil
		},
		func(staged *garage.ClusterLayout) error {
			totalNodesAfterApply := countTotalNodesAfterApply(staged)
			if cfg.replicationFactor > 0 && totalNodesAfterApply < cfg.replicationFactor &&
				!cfg.hasRemoteClusters && !cfg.forceLayoutApply {
				deferred = true
				log.Info("Waiting for more nodes before applying layout",
					"currentNodes", totalNodesAfterApply,
					"replicationFactor", cfg.replicationFactor,
					"stagedCount", len(staged.StagedRoleChanges))
				return errLayoutMutationPending
			}
			if cfg.hasRemoteClusters && totalNodesAfterApply < cfg.replicationFactor {
				log.Info("Applying layout despite insufficient nodes (remoteClusters configured, federation will bring more)",
					"currentNodes", totalNodesAfterApply,
					"replicationFactor", cfg.replicationFactor)
			}
			log.Info("Applying exclusively owned staged layout changes",
				"stagedCount", len(staged.StagedRoleChanges), "totalNodes", totalNodesAfterApply, "currentVersion", staged.Version)
			return nil
		},
	)
	if deferred {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to apply cluster layout: %w", err)
	}
	log.Info("Applied cluster layout")
	return nil
}

// bootstrapCluster handles initial cluster formation by connecting nodes via the
// Admin API and, for clusters whose layout the cluster controller owns
// (gateway-only and Auto-mode pre-#190), assigning new nodes to the layout.
//
// Scope:
//   - Reconnect half (discover pods, call ConnectClusterNodes when peers are
//     down) runs for every locally managed topology, including Auto storage,
//     Manual/SMB GarageNodes, and named node-local pools. This gives us a runtime
//     nudge after pod changes when the on-disk peer_list cache has stale IPs and
//     bootstrap_peers can't reach known nodes yet.
//   - Layout-assignment half runs only when the cluster controller still owns
//     the layout — i.e. NOT for storage-tier clusters, which now have per-node
//     GarageNode reconcilers managing their own layout entries.
func (r *GarageClusterReconciler) bootstrapCluster(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)

	if cluster.Spec.Admin == nil || cluster.Spec.Admin.AdminTokenSecretRef == nil {
		log.V(1).Info("Admin API not configured, skipping bootstrap")
		return nil
	}

	pods := &corev1.PodList{}
	if err := r.List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(r.selectorLabelsForCluster(cluster)),
	); err != nil {
		return fmt.Errorf("failed to list pods: %w", err)
	}

	var runningPods []corev1.Pod
	for _, pod := range pods.Items {
		if pod.Status.Phase == corev1.PodRunning && pod.Status.PodIP != "" {
			runningPods = append(runningPods, pod)
		}
	}

	if len(runningPods) == 0 {
		log.V(1).Info("No running pods yet, skipping bootstrap")
		return nil
	}

	adminPort := getAdminPort(cluster)
	rpcPort := getRPCPort(cluster)

	nodes := r.discoverNodesWithMountedStaticCredentials(ctx, runningPods, adminPort)
	if len(nodes) == 0 {
		log.V(1).Info("No nodes discovered yet from running pods")
		return nil
	}

	log.Info("Discovered garage nodes", "count", len(nodes))

	// If some running pods couldn't be identified yet (still starting up),
	// skip stale node detection. Removing layout entries for pods whose node
	// IDs we can't yet resolve would wrongly destroy the cluster layout.
	skipStale := len(nodes) < len(runningPods)
	if skipStale {
		log.Info("Some pods not yet identified — skipping stale node detection to avoid premature layout removals",
			"identified", len(nodes), "running", len(runningPods))
	}

	bootstrapClient := findReachableClient(ctx, nodes, "", adminPort)
	if bootstrapClient == nil {
		return fmt.Errorf("no reachable admin endpoint found")
	}

	// Check cluster health - if all nodes are already connected, skip connect step
	healthCtx, healthCancel := context.WithTimeout(ctx, 5*time.Second)
	health, err := bootstrapClient.GetClusterHealth(healthCtx)
	healthCancel()
	if err != nil {
		log.V(1).Info("Failed to get cluster health during bootstrap", "error", err)
	}

	// Run connectNodes if the health probe failed, the relevant membership is
	// disconnected, or a non-federated storage cluster is unhealthy. For a
	// storage-bearing federation the membership comparison above uses Garage's
	// global KnownNodes; a local-Pod count would suppress repair exactly while a
	// remote peer is down.
	needsReconnect, expectedNodes := bootstrapReconnectDecision(cluster, health, len(nodes))
	if needsReconnect {
		connectedNodes := 0
		healthStatus := ""
		if health != nil {
			connectedNodes = health.ConnectedNodes
			healthStatus = health.Status
		}
		log.Info("Cluster needs node reconnection", "connected", connectedNodes, "expected", expectedNodes, "localDiscovered", len(nodes), "status", healthStatus)
		connectNodes(ctx, nodes, "", adminPort, rpcPort)
	}

	// Storage-tier clusters delegate layout management to the per-GarageNode
	// reconciler — adding storage pods to the layout here would race with that
	// controller (and overwrite per-node zone/tag overrides). Stop after the
	// reconnect nudge.
	if garageNodesOwnStorageLayout(cluster) {
		return nil
	}

	// Build layout config from cluster spec.
	// CapacityReservePercent lives on the storage tier; gateway-only clusters use 0.
	capacityReserve := 0
	if cluster.HasStorageTier() {
		capacityReserve = cluster.Spec.Storage.CapacityReservePercent
	}
	cfg := layoutConfig{
		zone:                   cluster.Spec.Zone,
		tags:                   cluster.Spec.DefaultNodeTags,
		capacityReservePercent: capacityReserve,
		replicationFactor:      3, // Default
		hasRemoteClusters:      len(cluster.Spec.RemoteClusters) > 0,
		// isGateway here reflects whether the layout entries this bootstrap is producing
		// should be tagged gateway-only. Storage-tier pods always advertise storage capacity;
		// pure edge-gateway clusters (no storage tier locally) advertise gateway-only.
		isGateway: !cluster.HasStorageTier(),
		// Cluster name and namespace are used to uniquely identify which nodes belong to this cluster.
		clusterName:    cluster.Name,
		namespace:      cluster.Namespace,
		clusterUID:     string(cluster.UID),
		zoneRedundancy: buildZoneRedundancy(cluster.Spec.Replication),
	}
	if cluster.Spec.Replication != nil && cluster.Spec.Replication.Factor > 0 {
		cfg.replicationFactor = cluster.Spec.Replication.Factor
	}
	// Check for force-layout-apply annotation
	if cluster.Annotations != nil {
		if val, ok := cluster.Annotations[garagev1beta1.AnnotationForceLayoutApply]; ok && val == annotationTrue {
			cfg.forceLayoutApply = true
		}
	}
	cfg.skipStaleDetection = skipStale
	cfg.desiredPodNames = edgeGatewayDesiredPodNames(cluster)

	// Calculate capacity from storage config
	cfg.capacity = r.calculateNodeCapacity(cluster)

	// For gateway clusters, use the storage cluster's Admin API for layout operations.
	// The layout is a shared global state, so we need to modify the storage cluster's layout,
	// not create a new one on the gateway. This applies whether connecting via clusterRef
	// (in-cluster) or adminApiEndpoint (external storage).
	layoutClient := bootstrapClient
	if cluster.HasGatewayTier() && cluster.Spec.ConnectTo != nil {
		var storageClusterClient *garage.Client
		var err error
		if cluster.Spec.ConnectTo.ClusterRef != nil {
			storageClusterClient, err = r.getStorageClusterClient(ctx, cluster)
		} else if cluster.Spec.ConnectTo.AdminAPIEndpoint != "" {
			storageClusterClient, err = r.getExternalStorageClient(ctx, cluster)
		}
		if err != nil {
			// CRITICAL: Don't add gateway nodes to the gateway's own layout!
			// If we can't reach the storage cluster, skip layout management entirely.
			// The gateway will be added to the storage cluster's layout on the next reconcile
			// when the storage cluster becomes reachable.
			log.Info("Waiting for storage cluster to be reachable before adding gateway to layout", "error", err)
			return nil
		}
		if storageClusterClient != nil {
			layoutClient = storageClusterClient
			log.V(1).Info("Using storage cluster Admin API for layout operations")
		}
	}

	if layoutWritesBlocked(ctx) {
		log.V(1).Info("Skipping layout assignment on a layout follower site")
		return nil
	}
	layout, err := layoutClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}
	needsWrite, err := layoutAssignmentNeedsWrite(ctx, layout, nodes, cfg)
	if err != nil {
		return err
	}
	if !needsWrite {
		return nil
	}
	return runResolvedLayoutMutation(ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster, layoutClient, func() error {
		return assignNewNodesToLayout(ctx, layoutClient, nodes, cfg)
	})
}

// calculateNodeCapacity determines node capacity from cluster storage config.
// For EmptyDir volumes, uses the specified size limit or defaults to 10GB.
// For PVC volumes, uses the PVC size request.
func (r *GarageClusterReconciler) calculateNodeCapacity(cluster *garagev1beta2.GarageCluster) uint64 {
	// Default to 10GB if no storage config (also used for EmptyDir without size limit)
	const defaultCapacity uint64 = 10 * 1024 * 1024 * 1024

	if !cluster.HasStorageTier() {
		return defaultCapacity
	}

	if cluster.Spec.Storage.Data != nil {
		// Use size if specified (works for both PVC storage request and EmptyDir sizeLimit)
		if cluster.Spec.Storage.Data.Size != nil {
			return uint64(cluster.Spec.Storage.Data.Size.Value())
		}
		// Sum capacity from data paths if using multiple paths (PVC mode only)
		if len(cluster.Spec.Storage.Data.Paths) > 0 {
			var total uint64
			for _, path := range cluster.Spec.Storage.Data.Paths {
				if path.Capacity != nil {
					total += uint64(path.Capacity.Value())
				} else if path.Volume != nil && path.Volume.Size != nil && !path.Volume.Size.IsZero() {
					total += uint64(path.Volume.Size.Value())
				}
			}
			if total > 0 {
				return total
			}
		}
	}

	return defaultCapacity
}
