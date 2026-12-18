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
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// reconcileFederation connects this cluster to remote Garage clusters and may
// import their committed roles into the local layout.
func (r *GarageClusterReconciler) reconcileFederation(ctx context.Context, cluster *garagev1beta2.GarageCluster) {
	r.reconcileFederationWithLayout(ctx, cluster, true)
}

// reconcileFederationConnections is the recovery pass allowed while a durable
// storage rollout owns the layout boundary. ConnectNode repairs the RPC peer
// address cache but does not stage or apply roles; keep that repair reachable
// when the ordinary federation path is intentionally frozen.
func (r *GarageClusterReconciler) reconcileFederationConnections(ctx context.Context, cluster *garagev1beta2.GarageCluster) {
	r.reconcileFederationWithLayout(ctx, cluster, false)
}

// reconcileFederationWithLayout queries remote Admin APIs to discover node IDs,
// reconnects failed peers, and optionally imports their roles. Errors are
// logged but not returned to avoid blocking reconciliation.
func (r *GarageClusterReconciler) reconcileFederationWithLayout(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	allowLayoutMutation bool,
) {
	log := logf.FromContext(ctx)

	if len(cluster.Spec.RemoteClusters) == 0 {
		cluster.Status.RemoteClusters = nil
		return
	}

	prevByName := make(map[string]garagev1beta2.RemoteClusterStatus, len(cluster.Status.RemoteClusters))
	for _, prev := range cluster.Status.RemoteClusters {
		prevByName[prev.Name] = prev
	}

	markAllDisconnected := func() {
		observed := make([]garagev1beta2.RemoteClusterStatus, 0, len(cluster.Spec.RemoteClusters))
		for _, remote := range cluster.Spec.RemoteClusters {
			observed = append(observed, disconnectedRemoteClusterStatus(remote, prevByName[remote.Name]))
		}
		cluster.Status.RemoteClusters = observed
	}

	if cluster.Spec.Admin == nil || cluster.Spec.Admin.AdminTokenSecretRef == nil {
		log.V(1).Info("Admin token not available, skipping federation")
		markAllDisconnected()
		return
	}

	adminPort := getAdminPort(cluster)

	// Find a reachable local pod to use as the client
	// We use pod IPs directly because Service won't route to unready pods
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(r.selectorLabelsForCluster(cluster)),
	); err != nil {
		log.V(1).Info("Failed to list pods for federation", "error", err)
		markAllDisconnected()
		return
	}

	var localClient *garage.Client
	var localStatus *garage.ClusterStatus
	for _, pod := range pods.Items {
		if pod.Status.Phase == corev1.PodRunning && pod.Status.PodIP != "" {
			adminToken, tokenErr := mountedStaticAdminToken(ctx, r.safetyReader(), &pod)
			if tokenErr != nil {
				log.V(1).Info("Could not resolve exact local Pod Admin token for federation", "pod", pod.Name, "error", tokenErr)
				continue
			}
			endpoint := adminEndpoint(pod.Status.PodIP, adminPort)
			testClient := garage.NewClient(endpoint, adminToken)
			// Short timeout per pod: if the admin API is hanging due to RPC lock
			// contention (broken mesh), skip this pod and try the next one.
			podCtx, podCancel := context.WithTimeout(ctx, 5*time.Second)
			if status, err := testClient.GetClusterStatus(podCtx); err == nil {
				podCancel()
				localClient = testClient
				localStatus = status
				break
			}
			podCancel()
		}
	}

	if localClient == nil {
		log.V(1).Info("No reachable local pods for federation")
		markAllDisconnected()
		return
	}

	// Imports decide against every remote's layout; read them at most once per
	// pass, lazily, under this pass's context rather than an import's short one.
	ctx = withFederatedPeerLayoutCache(ctx, r.Client, cluster)

	// Process each remote cluster - don't require local cluster to be healthy
	// Federation is needed to BECOME healthy in multi-cluster setups
	observed := make([]garagev1beta2.RemoteClusterStatus, 0, len(cluster.Spec.RemoteClusters))
	for _, remote := range cluster.Spec.RemoteClusters {
		rcStatus, err := r.connectAndObserveRemoteClusterWithLayout(ctx, cluster, localClient, localStatus, remote, allowLayoutMutation)
		if err != nil {
			log.V(1).Info("Failed to connect to remote cluster", "name", remote.Name, "error", err)
			// Continue with other remotes
		}
		if !rcStatus.Connected {
			if prev, ok := prevByName[remote.Name]; ok && prev.LastSeen != nil {
				lastSeen := *prev.LastSeen
				rcStatus.LastSeen = &lastSeen
			}
		}
		observed = append(observed, rcStatus)
	}
	cluster.Status.RemoteClusters = observed
}

func disconnectedRemoteClusterStatus(
	remote garagev1beta2.RemoteClusterConfig,
	prev garagev1beta2.RemoteClusterStatus,
) garagev1beta2.RemoteClusterStatus {
	out := garagev1beta2.RemoteClusterStatus{
		Name:      remote.Name,
		Zone:      remote.Zone,
		Nodes:     prev.Nodes,
		Connected: false,
	}
	if prev.LastSeen != nil {
		lastSeen := *prev.LastSeen
		out.LastSeen = &lastSeen
	}
	return out
}

func countZoneNodes(nodes []garage.NodeInfo, zone string) (total, up int) {
	for i := range nodes {
		if nodes[i].Role != nil && nodes[i].Role.Zone == zone {
			total++
			if nodes[i].IsUp {
				up++
			}
		}
	}
	return total, up
}

// connectToRemoteCluster discovers nodes from a remote cluster and connects them.
// It uses localStatus to find remote node IDs (by zone match) without querying the
// remote API, which avoids deadlocking when the RPC mesh is broken. Falls back to
// querying the remote with a short timeout only during bootstrap (no remote nodes
// in local layout yet).
func (r *GarageClusterReconciler) connectToRemoteCluster(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
) error {
	return r.connectToRemoteClusterWithLayout(ctx, cluster, localClient, localStatus, remote, true)
}

// connectToRemoteClusterWithLayout performs the shared federation connection
// logic. When allowLayoutMutation is false, it stops after RPC repair so a
// storage-rollout barrier cannot be bypassed by a recovery pass.
func (r *GarageClusterReconciler) connectToRemoteClusterWithLayout(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
	allowLayoutMutation bool,
) error {
	_, err := r.connectAndObserveRemoteClusterWithLayout(ctx, cluster, localClient, localStatus, remote, allowLayoutMutation)
	return err
}

func (r *GarageClusterReconciler) connectAndObserveRemoteClusterWithLayout(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
	allowLayoutMutation bool,
) (garagev1beta2.RemoteClusterStatus, error) {
	log := logf.FromContext(ctx)
	rcStatus := garagev1beta2.RemoteClusterStatus{
		Name: remote.Name,
		Zone: remote.Zone,
	}

	// Skip self-connection: if remote zone matches local zone, this is likely
	// the same cluster listed in remoteClusters (common in templated deployments).
	// Compare against the EFFECTIVE local zone (localGatewayZone applies the same
	// empty->"default" fallback used when stamping local roles), so an empty
	// spec.zone cluster still recognizes a remote configured zone:"default" as
	// self — otherwise its imported capacity:null roles would land in the local
	// zone where the gateway reaper could mistake them for orphans (#224).
	if remote.Zone == localGatewayZone(cluster) {
		log.Info("Skipping self-connection (remote zone matches local zone)", "zone", remote.Zone)
		total, up := countZoneNodes(localStatus.Nodes, remote.Zone)
		now := metav1.Now()
		rcStatus.Nodes = total
		rcStatus.HealthyNodes = up
		rcStatus.Connected = true
		rcStatus.LastSeen = &now
		return rcStatus, nil
	}

	// Count any nodes already known for this remote zone in localStatus so
	// even an early token/endpoint failure surfaces known node count.
	localZoneTotal, localZoneUp := countZoneNodes(localStatus.Nodes, remote.Zone)
	rcStatus.Nodes = localZoneTotal
	rcStatus.HealthyNodes = localZoneUp

	// Get remote admin token
	remoteToken, err := r.getRemoteAdminToken(ctx, cluster, remote)
	if err != nil {
		return rcStatus, fmt.Errorf("failed to get remote admin token: %w", err)
	}

	// Determine remote endpoint
	remoteEndpoint := remote.Connection.AdminAPIEndpoint
	if remoteEndpoint == "" {
		log.V(1).Info("No admin API endpoint configured for remote cluster", "name", remote.Name)
		if localZoneUp > 0 {
			now := metav1.Now()
			rcStatus.Connected = true
			rcStatus.LastSeen = &now
		}
		return rcStatus, nil
	}

	log.Info("Connecting to remote cluster", "name", remote.Name, "endpoint", remoteEndpoint)

	// Extract hostname from admin endpoint to construct RPC address
	// Admin endpoint format: http://hostname:port or https://hostname:port
	// We use the same hostname for RPC since Tailscale routes to the same service
	var remoteRPCHost string
	if u, err := url.Parse(remoteEndpoint); err == nil && u.Host != "" {
		host := u.Hostname() // Strips port
		remoteRPCHost = host
	}

	// Try local status first: nodes whose zone matches the remote zone are remote nodes.
	// This avoids calling remoteClient.GetClusterStatus which deadlocks when the RPC
	// mesh is broken (the whole reason we need to call ConnectClusterNodes).
	var remoteNodes []garage.NodeInfo
	for _, node := range localStatus.Nodes {
		if node.Role != nil && node.Role.Zone == remote.Zone {
			remoteNodes = append(remoteNodes, node)
		}
	}

	// Skip ConnectNode only in the non-bootstrap path: when localStatus already knows
	// about all remote nodes AND they're all up, the RPC connection is established.
	// In the bootstrap path (remoteNodes empty) we must always connect.
	needsConnect := len(remoteNodes) == 0
	for _, node := range remoteNodes {
		if !node.IsUp {
			needsConnect = true
			break
		}
	}

	var remoteStatus *garage.ClusterStatus
	var remoteClient *garage.Client

	wasBootstrap := len(remoteNodes) == 0
	if wasBootstrap {
		// Bootstrap case: no remote nodes in local layout yet, must query remote.
		// Use a short timeout so we don't block forever if remote is unreachable.
		remoteClient = garage.NewClient(remoteEndpoint, remoteToken)

		// Quick reachability pre-check: GetClusterHealth is a lightweight endpoint
		// that responds fast under normal conditions. With a short timeout it acts
		// as a network-level probe — if the remote is down (connection refused) we
		// fail instantly instead of waiting for the longer GetClusterStatus timeout.
		healthCtx, healthCancel := context.WithTimeout(ctx, 3*time.Second)
		defer healthCancel()
		if _, err := remoteClient.GetClusterHealth(healthCtx); err != nil {
			return rcStatus, fmt.Errorf("remote cluster unreachable (health check failed): %w", err)
		}

		shortCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		remoteStatus, err = remoteClient.GetClusterStatus(shortCtx)
		if err != nil {
			return rcStatus, fmt.Errorf("no remote nodes in local status and remote unreachable: %w", err)
		}
		remoteNodes = remoteStatus.Nodes
	} else if needsConnect {
		// A routed DaemonSet Pod IP can change while this region is disconnected.
		// The local layout then carries the old rpc-address tag, but the remote
		// region's reachable Admin API has the replacement address committed in
		// its layout. Refresh role metadata before dialing so the stale address
		// cannot make a normal pod roll permanently unrecoverable.
		remoteClient = garage.NewClient(remoteEndpoint, remoteToken)
		refreshCtx, refreshCancel := context.WithTimeout(ctx, 5*time.Second)
		remoteLayout, refreshErr := remoteClient.GetClusterLayout(refreshCtx)
		refreshCancel()
		if refreshErr != nil {
			log.V(1).Info("Could not refresh remote layout metadata before reconnect; using locally replicated roles",
				"cluster", remote.Name, "error", refreshErr)
		} else {
			remoteNodes = mergeRemoteLayoutRoles(remoteNodes, remoteLayout)
		}
	}

	// Determine the effective RPC listener port.
	rpcPort := getRPCPort(cluster)

	// Connect to each remote node that the LOCAL status does not already
	// report as up. Nodes without a role are included: during bootstrap they
	// may not be in the layout yet but still need a connection to be
	// discovered and added.
	//
	// Already-connected nodes are skipped (as connectRemoteGatewayPods and
	// connectRemoteStoragePods already do). ConnectClusterNodes is a no-op for
	// a live connection, but Garage's peering manager gossips the address of
	// the connection attempt it was handed, so redialing a healthy peer at a
	// site-local-DNS-resolved address can seed that (possibly cross-cluster)
	// address into the peer book and spread it to other nodes.
	connectedCount := 0
	if needsConnect {
		localUp := nodesUpInStatus(localStatus)
		for _, node := range remoteNodes {
			if _, up := localUp[node.ID]; up {
				log.V(1).Info("Remote node already up, skipping connect", "nodeID", shortID(node.ID))
				continue
			}
			// Garage authenticates the expected node ID during the RPC handshake. A
			// shared L4 Service cannot route by that identity and may select a
			// different pod, which then correctly fails authentication. Prefer the
			// node-specific address replicated in its layout tags. The shared admin
			// hostname remains a compatibility/bootstrap fallback for old nodes.
			addr, addressSource := remoteNodeRPCAddress(node, remoteRPCHost, rpcPort)
			if addr == "" {
				log.V(1).Info("Remote node has no address", "nodeID", node.ID[:16]+"...")
				continue
			}

			log.V(1).Info("Connecting to remote node", "nodeID", node.ID[:16]+"...", "addr", addr, "addressSource", addressSource)

			// Use a short per-call timeout so a stale/unreachable node ID (e.g. after
			// metadata wipe) doesn't block the whole reconcile. Garage v2.2.0 had no TCP
			// connect timeout, making ConnectNode hang indefinitely on broken peers.
			connectCtx, connectCancel := context.WithTimeout(ctx, 5*time.Second)
			result, err := localClient.ConnectNode(connectCtx, node.ID, addr)
			connectCancel()
			if err != nil {
				log.V(1).Info("Failed to connect to remote node", "nodeID", node.ID[:16]+"...", "addr", addr, "error", err)
				continue
			}

			if result.Success {
				connectedCount++
				log.V(1).Info("Connected to remote node", "nodeID", node.ID[:16]+"...", "addr", addr)
			} else {
				errMsg := connectErrUnknown
				if result.Error != nil {
					errMsg = *result.Error
				}
				log.V(1).Info("Failed to connect to remote node", "nodeID", node.ID[:16]+"...", "addr", addr, "error", errMsg)
			}
		}
		if connectedCount > 0 {
			log.Info("Connected to remote cluster nodes", "name", remote.Name, "connected", connectedCount)
		}
	} else {
		log.V(1).Info("All remote nodes already up, skipping connect", "cluster", remote.Name)
	}

	// Per-pod cross-region gateway peering. The storage-tier connect loop above
	// uses ONE shared remote hostname (admin endpoint host) for every node,
	// which means a Tailscale-fronted multi-pod gateway tier only ever lands
	// one of N pods. Without all gateway pods being reachable, FullReplication
	// quorum reads/writes for key_table / bucket_table / admin_token_table
	// time out and operations like GetKeyInfo, DeleteKey, and cluster-wide
	// key resync fail.
	//
	// Requires remote.Connection.GatewayRPCEndpointTemplate to be set; the
	// template substitutes {ordinal} with each remote gateway pod's ordinal
	// parsed from its pod-name layout tag (e.g. "<cluster>-gateway-1-0" -> 1).
	if tmpl := remote.Connection.GatewayRPCEndpointTemplate; tmpl != "" {
		r.connectRemoteGatewayPods(ctx, localClient, localStatus, remote, tmpl)
	}

	// Same per-pod problem for a multi-pod remote storage tier behind a shared
	// admin hostname: dial each remote storage pod by its ordinal-stable address.
	if tmpl := remote.Connection.StorageRPCEndpointTemplate; tmpl != "" {
		r.connectRemoteStoragePods(ctx, localClient, localStatus, remote, tmpl)
	}

	if wasBootstrap {
		totalNodes, _ := countZoneNodes(remoteStatus.Nodes, remote.Zone)
		if totalNodes == 0 {
			totalNodes = len(remoteStatus.Nodes)
		}
		localUp := nodesUpInStatus(localStatus)
		alreadyUp := 0
		for _, node := range remoteNodes {
			if _, up := localUp[node.ID]; up {
				alreadyUp++
			}
		}
		healthy := alreadyUp + connectedCount
		if healthy > totalNodes && totalNodes > 0 {
			healthy = totalNodes
		}
		rcStatus.Nodes = totalNodes
		rcStatus.HealthyNodes = healthy
		rcStatus.Connected = healthy > 0
	} else {
		healthy := localZoneUp + connectedCount
		if healthy > localZoneTotal {
			healthy = localZoneTotal
		}
		rcStatus.Nodes = localZoneTotal
		rcStatus.HealthyNodes = healthy
		rcStatus.Connected = healthy > 0
	}
	if rcStatus.Connected {
		now := metav1.Now()
		rcStatus.LastSeen = &now
	}

	if !allowLayoutMutation {
		log.V(1).Info("Skipping remote role import while the storage rollout boundary is active", "cluster", remote.Name)
		return rcStatus, nil
	}
	if layoutWritesBlocked(ctx) {
		// A Follower imports nothing: the Writer's roles reach this site through
		// Garage's own layout gossip.
		log.V(1).Info("Skipping remote role import on a layout follower site", "cluster", remote.Name)
		return rcStatus, nil
	}

	// Add remote nodes to local layout for data replication (best-effort with timeout)
	if remoteClient == nil {
		remoteClient = garage.NewClient(remoteEndpoint, remoteToken)
	}
	layoutCtx, layoutCancel := context.WithTimeout(ctx, 5*time.Second)
	defer layoutCancel()
	if err := r.addRemoteNodesToLayout(layoutCtx, cluster, localClient, remoteClient, remoteStatus, localStatus, remote); stderrors.Is(err, errLayoutMutationBusy) {
		log.V(1).Info("Waiting to import remote roles behind another layout writer", "cluster", remote.Name, "reason", err.Error())
	} else if err != nil {
		log.Error(err, "Failed to add remote nodes to layout", "cluster", remote.Name)
		if stderrors.Is(err, errLayoutChangesDropped) {
			emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeWarning, eventReasonLayoutChangesDropped,
				"federated import from %s: %v", remote.Name, err)
		}
		// Don't return error - connection succeeded, layout update is best-effort
		// Will retry on next reconciliation
	}

	return rcStatus, nil
}

// mergeRemoteLayoutRoles overlays freshly fetched remote role metadata onto
// the locally known NodeInfo list without changing liveness or peer-address
// observations. In particular, this refreshes an operator-owned rpc-address
// tag after a DaemonSet Pod IP changes while the regions are disconnected.
func mergeRemoteLayoutRoles(nodes []garage.NodeInfo, layout *garage.ClusterLayout) []garage.NodeInfo {
	if layout == nil || len(layout.Roles) == 0 {
		return nodes
	}
	roles := make(map[string]garage.LayoutNodeRole, len(layout.Roles))
	for i := range layout.Roles {
		roles[layout.Roles[i].ID] = layout.Roles[i]
	}
	merged := append([]garage.NodeInfo(nil), nodes...)
	for i := range merged {
		role, ok := roles[merged[i].ID]
		if !ok {
			continue
		}
		merged[i].Role = &garage.NodeAssignedRole{
			Zone:     role.Zone,
			Tags:     append([]string(nil), role.Tags...),
			Capacity: role.Capacity,
		}
	}
	return merged
}

// connectRemoteGatewayPods peers the local cluster with each gateway pod in a
// remote region. The storage-tier connect loop only reaches one pod per
// Tailscale-fronted remote (because they share an admin hostname); this loop
// uses GatewayRPCEndpointTemplate to dial each remote gateway pod by its
// ordinal-stable external address.
//
// Iterates layout roles tagged tier:gateway in the remote zone, parses the
// ordinal from the pod-name tag, substitutes it into the template, and
// calls ConnectClusterNodes. Best-effort; errors are logged and skipped.
func (r *GarageClusterReconciler) connectRemoteGatewayPods(
	ctx context.Context,
	localClient *garage.Client,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
	template string,
) {
	if template == "" {
		return
	}
	log := logf.FromContext(ctx)
	if !strings.Contains(template, "{ordinal}") {
		log.Info("gatewayRpcEndpointTemplate missing {ordinal} placeholder — all remote gateway pods will share the same address",
			"remote", remote.Name, "template", template)
	}

	for _, node := range localStatus.Nodes {
		if node.Role == nil || node.Role.Zone != remote.Zone {
			continue
		}
		isGateway := false
		for _, tag := range node.Role.Tags {
			if tag == "tier:"+tierGateway {
				isGateway = true
				break
			}
		}
		if !isGateway {
			continue
		}
		if node.IsUp {
			continue
		}
		// Derive the gateway pod ordinal from the node's own pod-name layout tag.
		// Operator-managed gateways tag each pod "<cluster>-gateway-<N>-<stsOrdinal>"
		// (buildAutoModeGatewayNode); the cluster name comes from the same node's
		// "cluster:<name>/<ns>" ownership tag, NOT remote.Name (a friendly label).
		ordinalStr, ok := parseRemoteGatewayOrdinal(node.Role.Tags)
		if !ok {
			log.V(1).Info("Skipping remote gateway: could not parse pod ordinal from tags", "tags", node.Role.Tags)
			continue
		}
		addr := strings.ReplaceAll(template, "{ordinal}", ordinalStr)

		connectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		result, err := localClient.ConnectNode(connectCtx, node.ID, addr)
		cancel()
		if err != nil {
			log.V(1).Info("Failed to connect remote gateway pod",
				"nodeID", node.ID[:16]+"...", "addr", addr, "error", err)
			continue
		}
		if !result.Success {
			errMsg := connectErrUnknown
			if result.Error != nil {
				errMsg = *result.Error
			}
			log.V(1).Info("ConnectNode returned failure for remote gateway pod",
				"nodeID", node.ID[:16]+"...", "addr", addr, "error", errMsg)
			continue
		}
		log.Info("Connected to remote gateway pod",
			"nodeID", node.ID[:16]+"...", "addr", addr, "ordinal", ordinalStr)
	}
}

// connectRemoteStoragePods peers the local cluster with each STORAGE pod in a
// remote region, mirroring connectRemoteGatewayPods. The default storage↔storage
// connect loop dials every remote node at one shared admin hostname, which lands
// only one pod when a region runs multiple storage pods behind a Tailscale-style
// VIP — the rest stay "Not connected", so any partition replica on them can't
// reach quorum cross-region. StorageRPCEndpointTemplate dials each remote storage
// pod by its ordinal-stable external address (paired with that region's
// spec.storage.rpcPublicAddr {ordinal} advertise side). Best-effort; errors are
// logged and skipped.
func (r *GarageClusterReconciler) connectRemoteStoragePods(
	ctx context.Context,
	localClient *garage.Client,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
	template string,
) {
	if template == "" {
		return
	}
	log := logf.FromContext(ctx)
	if !strings.Contains(template, "{ordinal}") {
		log.Info("storageRpcEndpointTemplate missing {ordinal} placeholder — all remote storage pods will share the same address",
			"remote", remote.Name, "template", template)
	}

	for _, node := range localStatus.Nodes {
		if node.Role == nil || node.Role.Zone != remote.Zone {
			continue
		}
		isStorage := false
		for _, tag := range node.Role.Tags {
			if tag == "tier:"+tierStorage {
				isStorage = true
				break
			}
		}
		if !isStorage {
			continue
		}
		if node.IsUp {
			continue
		}
		ordinalStr, ok := parseRemotePodOrdinal(node.Role.Tags, tierStorage)
		if !ok {
			log.V(1).Info("Skipping remote storage: could not parse pod ordinal from tags", "tags", node.Role.Tags)
			continue
		}
		addr := strings.ReplaceAll(template, "{ordinal}", ordinalStr)

		connectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		result, err := localClient.ConnectNode(connectCtx, node.ID, addr)
		cancel()
		if err != nil {
			log.V(1).Info("Failed to connect remote storage pod",
				"nodeID", node.ID[:16]+"...", "addr", addr, "error", err)
			continue
		}
		if !result.Success {
			errMsg := connectErrUnknown
			if result.Error != nil {
				errMsg = *result.Error
			}
			log.V(1).Info("ConnectNode returned failure for remote storage pod",
				"nodeID", node.ID[:16]+"...", "addr", addr, "error", errMsg)
			continue
		}
		log.Info("Connected to remote storage pod",
			"nodeID", node.ID[:16]+"...", "addr", addr, "ordinal", ordinalStr)
	}
}

// parseRemoteGatewayOrdinal extracts a gateway pod's ordinal from its layout
// tags. Operator-managed gateway nodes carry two relevant tags:
//   - a cluster-ownership tag "cluster:<name>/<namespace>"
//   - a pod-name tag "<name>-gateway-<ordinal>-<stsOrdinal>"
//
// (see buildNodeTags / buildAutoModeGatewayNode). The cluster name may contain
// hyphens, so the prefix is derived from the ownership tag's name component
// rather than guessed. The trailing "-<stsOrdinal>" (always "-0", since each
// per-node StatefulSet has replicas:1) is stripped before parsing the ordinal.
// Returns the ordinal as a string (for {ordinal} substitution) and ok=false
// when no gateway pod-name tag matches.
func parseRemoteGatewayOrdinal(tags []string) (string, bool) {
	return parseRemotePodOrdinal(tags, tierGateway)
}

// parseRemotePodOrdinal extracts a pod's ordinal from its layout tags for the
// given tier ("gateway" or "storage"). Operator-managed nodes carry a
// cluster-ownership tag "cluster:<name>/<namespace>" and a pod-name tag
// "<name>-<tier>-<ordinal>-<stsOrdinal>" (see buildNodeTags /
// buildAutoMode{Gateway,Storage}Node). The cluster name may contain hyphens, so
// the prefix is derived from the ownership tag's name component rather than
// guessed. The trailing "-<stsOrdinal>" (always "-0", since each per-node
// StatefulSet has replicas:1) is stripped before parsing the ordinal. Returns
// ok=false when no matching pod-name tag is present.
func parseRemotePodOrdinal(tags []string, tier string) (string, bool) {
	var clusterName string
	for _, tag := range tags {
		if rest, found := strings.CutPrefix(tag, "cluster:"); found {
			if name, _, ok := strings.Cut(rest, "/"); ok && name != "" {
				clusterName = name
			}
		}
	}
	if clusterName == "" {
		return "", false
	}
	prefix := clusterName + "-" + tier + "-"
	for _, tag := range tags {
		rest, found := strings.CutPrefix(tag, prefix)
		if !found {
			continue
		}
		// rest is "<ordinal>-<stsOrdinal>"; strip the trailing STS-ordinal suffix.
		ordinalStr := rest
		if i := strings.LastIndex(rest, "-"); i >= 0 {
			ordinalStr = rest[:i]
		}
		if ordinalStr == "" {
			continue
		}
		if _, err := strconv.Atoi(ordinalStr); err != nil {
			continue
		}
		return ordinalStr, true
	}
	return "", false
}

// nodeRPCAddressTagPrefix marks operator-owned layout metadata carrying the
// effective, externally routable address of one identity-bearing Garage node.
const nodeRPCAddressTagPrefix = "rpc-address:"

const nodeRPCAddressSourceLayoutTag = "layout-tag"

// nodesUpInStatus returns the set of node IDs the given (local) status
// reports as connected.
func nodesUpInStatus(status *garage.ClusterStatus) map[string]struct{} {
	up := make(map[string]struct{})
	if status == nil {
		return up
	}
	for i := range status.Nodes {
		if status.Nodes[i].IsUp {
			up[status.Nodes[i].ID] = struct{}{}
		}
	}
	return up
}

// remoteNodeRPCAddress chooses a routable address for an identity-authenticated
// Garage RPC connection, in order of specificity:
//
//  1. the node-specific rpc-address layout tag (the only node-specific address
//     available before a disconnected mesh has been bootstrapped);
//  2. an address the local node already knows for this peer (NodeInfo.Address;
//     null for never-seen peers, otherwise the observed socket address);
//  3. the shared admin-endpoint host, a bootstrap-only fallback for nodes with
//     no known address. That hostname is resolved by the LOCAL cluster's DNS,
//     so for ClusterSet/imported services it can point at a different
//     cluster's pod; Garage gossips the address it was asked to dial, so using
//     it for a node whose address is already known would poison the peer book.
func remoteNodeRPCAddress(node garage.NodeInfo, sharedHost string, rpcPort int32) (string, string) {
	if node.Role != nil {
		for _, tag := range node.Role.Tags {
			if addr, found := strings.CutPrefix(tag, nodeRPCAddressTagPrefix); found && strings.TrimSpace(addr) != "" {
				return strings.TrimSpace(addr), nodeRPCAddressSourceLayoutTag
			}
		}
	}
	if node.Address != nil && *node.Address != "" {
		return *node.Address, "observed-peer"
	}
	if sharedHost != "" {
		return rpcAddr(sharedHost, rpcPort), "shared-bootstrap"
	}
	return "", ""
}

// remoteImportTags preserves the source site's role metadata verbatim. Garage
// layout/status is global after federation, and only the source Kubernetes site
// can authoritatively stamp its immutable cluster-uid ownership. Rewriting its
// cluster tag to a local friendly remote name creates competing controllers and
// makes later cleanup ambiguous. The tier fallback covers legacy untagged roles.
func remoteImportTags(remote garagev1beta2.RemoteClusterConfig, namespace string, capacity *uint64, sourceTags ...[]string) []string {
	_ = remote
	_ = namespace
	tier := tierGateway
	if capacity != nil {
		tier = tierStorage
	}
	tags := make([]string, 0)
	seen := make(map[string]struct{})
	hasTier := false
	for _, source := range sourceTags {
		for _, tag := range source {
			if tag == "" {
				continue
			}
			if strings.HasPrefix(tag, "tier:") {
				hasTier = true
			}
			if _, exists := seen[tag]; exists {
				continue
			}
			tags = append(tags, tag)
			seen[tag] = struct{}{}
		}
	}
	if !hasTier {
		tags = append(tags, "tier:"+tier)
	}
	return tags
}

// addRemoteNodesToLayout adds remote cluster nodes to the local cluster's layout.
// This ensures remote nodes participate in data replication with proper zone assignment.
// It also propagates the cluster's zone redundancy settings to ensure consistent layout parameters.
//
// The function handles the bootstrap race condition where remote nodes may not have committed
// roles yet (their controller hasn't applied the layout). In this case, it checks the remote
// cluster's staged role changes to find nodes that are about to be committed.
//
// When remoteStatus is nil (recovery case where the remote API is unreachable), it falls back
// to localStatus filtered by zone to identify remote nodes already known to the local cluster.
func (r *GarageClusterReconciler) addRemoteNodesToLayout(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	remoteClient *garage.Client,
	remoteStatus *garage.ClusterStatus,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
) error {
	// Fetch the remote site's layout before taking the coordinator. Holding
	// the in-process lock across a WAN Admin API call is what made healthy
	// federation imports the longest contention window.
	//
	// UpdateClusterLayout merges into one global staging area (upstream
	// src/api/admin/layout.rs:173-238, Garage v2.6.0). Apply requires
	// version == current+1 and then clears staging (upstream
	// src/rpc/layout/history.rs:273-292, v2.6.0), so a stale peek must be
	// re-read under the lock before any stage or apply.
	remoteLayout := peekRemoteClusterLayout(ctx, remoteClient, remoteStatus)
	needsWrite, err := r.federatedImportNeedsWrite(ctx, cluster, localClient, remoteLayout, remoteStatus, localStatus, remote)
	if err != nil {
		return err
	}
	if !needsWrite {
		return nil
	}
	return runResolvedLayoutMutation(ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster, localClient, func() error {
		return r.addRemoteNodesToLayoutLocked(ctx, cluster, localClient, remoteLayout, remoteStatus, localStatus, remote)
	})
}

func peekRemoteClusterLayout(ctx context.Context, remoteClient *garage.Client, remoteStatus *garage.ClusterStatus) *garage.ClusterLayout {
	if remoteStatus == nil || remoteClient == nil {
		return nil
	}
	log := logf.FromContext(ctx)
	remoteLayout, err := remoteClient.GetClusterLayout(ctx)
	if err != nil {
		log.V(1).Info("Failed to get remote layout, will use committed roles only", "error", err)
		return nil
	}
	return remoteLayout
}

func (r *GarageClusterReconciler) federatedImportNeedsWrite(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	remoteLayout *garage.ClusterLayout,
	remoteStatus *garage.ClusterStatus,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
) (bool, error) {
	log := logf.FromContext(ctx)
	layout, err := localClient.GetClusterLayout(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to get cluster layout: %w", err)
	}
	if err := requireMatchingFederatedReplicationFactor(cluster, layout, remoteLayout); err != nil {
		emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeWarning, eventReasonFederationReplicationFactorMismatch,
			"federated import from %s refused: %v", remote.Name, err)
		return false, err
	}
	if layout.Version == 0 {
		peers := withFreshRemoteLayout(federatedPeerLayouts(ctx, r.Client, cluster), remote, remoteLayout)
		if committed, ok := highestFederatedRemoteLayout(peers); ok &&
			federatedJoinMustAwaitSharedLayout(layout, committed.layout) {
			log.Info("Waiting to receive the federation's committed layout before importing remote roles",
				"cluster", remote.Name, "committedRemote", committed.remote.Name,
				"remoteLayoutVersion", committed.layout.Version)
			return false, nil
		}
	}
	if len(layout.StagedRoleChanges) > 0 {
		// A previous import may need to reclaim or resume staged roles.
		return true, nil
	}
	existingNodes := make(map[string]bool)
	for _, role := range layout.Roles {
		existingNodes[role.ID] = true
	}
	localGarageNodes, err := r.liveGarageNodesByID(ctx, cluster)
	if err != nil {
		return false, fmt.Errorf("listing local GarageNodes before federated import: %w", err)
	}
	var nodesToProcess []garage.NodeInfo
	if remoteStatus != nil {
		nodesToProcess = remoteStatus.Nodes
	} else if localStatus != nil {
		for _, node := range localStatus.Nodes {
			if node.Role != nil && node.Role.Zone == remote.Zone {
				nodesToProcess = append(nodesToProcess, node)
			}
		}
	}
	remoteStagedRoles := make(map[string]struct{})
	if remoteLayout != nil {
		for i := range remoteLayout.StagedRoleChanges {
			staged := &remoteLayout.StagedRoleChanges[i]
			if !staged.Remove {
				remoteStagedRoles[staged.ID] = struct{}{}
			}
		}
	}
	for _, node := range nodesToProcess {
		if node.Role != nil && nodeBelongsToClusterUID(node.Role.Tags, string(cluster.UID)) {
			continue
		}
		if localGarageNodes[canonicalGarageNodeID(node.ID)] != nil {
			continue
		}
		if existingNodes[node.ID] {
			continue
		}
		if !node.IsUp {
			continue
		}
		if node.Role == nil {
			if _, ok := remoteStagedRoles[node.ID]; !ok {
				continue
			}
		}
		return true, nil
	}
	r.importDeferrals.clear(federatedImportDeferralKey(cluster, remote))
	log.V(1).Info("All remote nodes already in layout", "cluster", remote.Name)
	return false, nil
}

func (r *GarageClusterReconciler) addRemoteNodesToLayoutLocked(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	localClient *garage.Client,
	remoteLayout *garage.ClusterLayout,
	remoteStatus *garage.ClusterStatus,
	localStatus *garage.ClusterStatus,
	remote garagev1beta2.RemoteClusterConfig,
) error {
	log := logf.FromContext(ctx)

	// Re-read the local layout under the coordinator. The remote layout was
	// fetched before the lock so this critical section never waits on a
	// remote Admin API.
	layout, err := localClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}

	// Keep committed and staged identities separate. A staged role is not yet
	// part of the layout; it may be resumed only after proving it exactly matches
	// this remote import's current desired role.
	existingNodes := make(map[string]bool)
	for _, role := range layout.Roles {
		existingNodes[role.ID] = true
	}
	localStagedRoles := make(map[string]garage.NodeRoleChange)
	for _, staged := range layout.StagedRoleChanges {
		localStagedRoles[staged.ID] = staged
	}

	// Every configured remote's layout, read at most once per federation pass
	// and only when a decision below needs it, with this remote's fresh read.
	var peers []federatedRemoteLayout
	peersRead := false
	peerLayouts := func() []federatedRemoteLayout {
		if !peersRead {
			peers = withFreshRemoteLayout(federatedPeerLayouts(ctx, r.Client, cluster), remote, remoteLayout)
			peersRead = true
		}
		return peers
	}

	// Checked before the join wait below: a joining site with a different
	// factor would otherwise wait forever for a layout Garage rejects.
	if err := requireMatchingFederatedReplicationFactor(cluster, layout, remoteLayout); err != nil {
		emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeWarning, eventReasonFederationReplicationFactorMismatch,
			"federated import from %s refused: %v", remote.Name, err)
		return err
	}

	// A site whose Garage has never committed a layout must not commit one of
	// its own by importing remote roles while any remote site already has a
	// committed layout: the two version-1 layouts would differ and Garage would
	// report inconsistent histories until a later version replaced both. Every
	// remote counts, not only this one: importing from another joining site
	// (also at version 0) would commit exactly that conflicting version 1. The
	// connections made above let Garage gossip the committed layout here; import
	// (if anything is still missing) on top of it on a later reconcile.
	if layout.Version == 0 {
		if committed, ok := highestFederatedRemoteLayout(peerLayouts()); ok &&
			federatedJoinMustAwaitSharedLayout(layout, committed.layout) {
			log.Info("Waiting to receive the federation's committed layout before importing remote roles",
				"cluster", remote.Name, "committedRemote", committed.remote.Name,
				"remoteLayoutVersion", committed.layout.Version)
			return nil
		}
	}

	// Build map of staged roles in remote cluster for quick lookup
	remoteStagedRoles := make(map[string]*garage.NodeRoleChange)
	if remoteLayout != nil {
		for i := range remoteLayout.StagedRoleChanges {
			staged := &remoteLayout.StagedRoleChanges[i]
			if !staged.Remove {
				remoteStagedRoles[staged.ID] = staged
			}
		}
	}

	// Determine the set of remote nodes to process.
	// Prefer remoteStatus (queried from remote API) when available.
	// Fall back to localStatus filtered by zone (recovery path when remote is unreachable).
	localGarageNodes, err := r.liveGarageNodesByID(ctx, cluster)
	if err != nil {
		return fmt.Errorf("listing local GarageNodes before federated import: %w", err)
	}
	var nodesToProcess []garage.NodeInfo
	if remoteStatus != nil {
		nodesToProcess = remoteStatus.Nodes
	} else {
		for _, node := range localStatus.Nodes {
			if node.Role != nil && node.Role.Zone == remote.Zone {
				nodesToProcess = append(nodesToProcess, node)
			}
		}
	}

	// Build role changes for missing remote nodes
	newRoles := make([]garage.NodeRoleChange, 0, len(nodesToProcess))
	intendedRoles := make([]garage.NodeRoleChange, 0, len(nodesToProcess))
	downRoleHints := make(map[string]*garage.NodeAssignedRole)
	upNodes := make(map[string]bool, len(nodesToProcess))
	for _, node := range nodesToProcess {
		if node.IsUp {
			upNodes[node.ID] = true
		}
	}
	for _, node := range nodesToProcess {
		// Once the RPC mesh connects, every site's Admin API reports the same
		// global node set. During replication-factor bootstrap the local role is
		// not committed yet, so existingNodes cannot identify it. Do not import
		// that exact local GarageNode through the remote site's zone/tag policy.
		// Prefer the immutable cluster-uid role tag when it is already available:
		// it remains authoritative even before the GarageNode controller has
		// persisted status.nodeId, which is the race this inventory check cannot
		// cover. includeLocalGarageNodeStagingIntent proves and admits a staged
		// local role below.
		if node.Role != nil && nodeBelongsToClusterUID(node.Role.Tags, string(cluster.UID)) {
			log.V(1).Info("Skipping local node observed through federated status", "nodeId", shortID(node.ID))
			continue
		}
		if localGarageNodes[canonicalGarageNodeID(node.ID)] != nil {
			continue
		}
		if existingNodes[node.ID] {
			continue // Already in local layout
		}
		// Don't (re-)import a node the source reports as down. A node that was just
		// orphaned and removed from the layout still briefly appears here with its old
		// role until the removal propagates; re-importing it recreates the orphan — and,
		// because the import tags it, an orphan that later loses its claim lingers (#224).
		// A genuinely-down remote node is re-imported automatically once it reports up,
		// so a false skip is self-correcting (unlike a false import, which sticks).
		if !node.IsUp {
			if _, staged := localStagedRoles[node.ID]; staged {
				// An earlier import already staged this node and its Apply failed.
				// It is re-claimed below rather than abandoned (#468); a new import
				// is never started for a down node.
				if node.Role != nil {
					downRoleHints[node.ID] = node.Role
				}
				continue
			}
			log.V(1).Info("Skipping down remote node during import", "nodeId", shortID(node.ID))
			continue
		}

		var role garage.NodeRoleChange

		if node.Role != nil {
			// Node has a committed role - use it
			role = garage.NodeRoleChange{
				ID:       node.ID,
				Zone:     remote.Zone, // Use configured zone from CRD
				Tags:     remoteImportTags(remote, cluster.Namespace, node.Role.Capacity, node.Role.Tags),
				Capacity: node.Role.Capacity, // nil = gateway, non-nil = storage
			}
		} else if stagedRole, ok := remoteStagedRoles[node.ID]; ok {
			// Node doesn't have a committed role but IS in staged changes
			// This handles the bootstrap race condition where remote controller
			// has staged nodes but hasn't applied the layout yet
			log.V(1).Info("Using staged role for remote node", "nodeId", node.ID[:16]+"...", "zone", remote.Zone)
			role = garage.NodeRoleChange{
				ID:       node.ID,
				Zone:     remote.Zone, // Use configured zone from CRD
				Tags:     remoteImportTags(remote, cluster.Namespace, stagedRole.Capacity, stagedRole.Tags),
				Capacity: stagedRole.Capacity, // Use capacity from staged role
			}
		} else {
			// Node has no committed or staged role - skip it
			// It will be picked up on the next reconciliation after the remote
			// controller stages/commits its local nodes
			log.V(1).Info("Skipping remote node without committed or staged role", "nodeId", node.ID[:16]+"...")
			continue
		}

		if staged, ok := localStagedRoles[node.ID]; ok {
			if !sameStagedRoleChange(staged, role) {
				return fmt.Errorf("%w: staged federated role for node %s does not match remote %q's desired import", errLayoutMutationPending, shortID(node.ID), remote.Name)
			}
			intendedRoles = append(intendedRoles, role)
			continue
		}
		newRoles = append(newRoles, role)
		intendedRoles = append(intendedRoles, role)
	}

	reclaimed, err := r.reclaimStagedRemoteImports(ctx, cluster, remote, layout, localGarageNodes, upNodes, downRoleHints, intendedRoles)
	if err != nil {
		return err
	}
	intendedRoles = append(intendedRoles, reclaimed...)

	if len(intendedRoles) == 0 {
		r.importDeferrals.clear(federatedImportDeferralKey(cluster, remote))
		log.V(1).Info("All remote nodes already in layout", "cluster", remote.Name)
		return nil
	}

	// Committed sites that import each other must not commit at once: Garage
	// would end up with two different layouts of the same version. Leave the
	// import to the one site the tie-break designates across this site and all
	// remotes (highest layout version, then smallest UID); its merged layout
	// reaches this site through Garage's gossip. Bounded, so a designated site
	// that never imports cannot block this one.
	if len(newRoles) > 0 {
		if deferred, waited, importer := r.deferFederatedImportToPeer(cluster, remote, layout, peerLayouts()); deferred {
			log.Info("Deferring federated import to the remote site that imports for all committed sites",
				"cluster", remote.Name, "importer", importer, "localLayoutVersion", layout.Version,
				"waited", waited.Round(time.Second).String(), "maxWait", federatedImportDeferral.String())
			return nil
		}
	}

	// A local GarageNode can have staged its own role before federation discovers
	// enough remote capacity to satisfy the replication factor. Garage rejects
	// that first Apply, leaving the exact local assignment in its global staging
	// area. Prove and include those sibling assignments in this transaction so
	// the remote import can complete the bootstrap without treating a known
	// operator-owned change as an arbitrary external writer's mutation.
	intendedRoles, err = r.includeLocalGarageNodeStagingIntent(ctx, cluster, layout, intendedRoles)
	if err != nil {
		return err
	}

	// Stage changes with zone redundancy parameters from cluster spec
	log.Info("Adding remote nodes to layout", "cluster", remote.Name, "count", len(newRoles))

	// Build layout update request with zone redundancy if configured.
	layoutReq := garage.UpdateClusterLayoutRequest{
		Roles: newRoles,
	}

	// Include zone redundancy from cluster spec for consistency
	if zr := buildZoneRedundancy(cluster.Spec.Replication); zr != nil {
		layoutReq.Parameters = &garage.LayoutParameters{ZoneRedundancy: zr}
		log.V(1).Info("Including zone redundancy in layout update", "zoneRedundancy", zr)
	}

	if _, err := stageAndApplyExclusiveLayout(ctx, localClient, layout, intendedRoles, layoutReq.Parameters, func() error {
		if len(newRoles) == 0 && layoutReq.Parameters == nil {
			return nil
		}
		if err := localClient.UpdateClusterLayoutWithParams(ctx, layoutReq); err != nil {
			return fmt.Errorf("failed to stage remote nodes: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("failed to apply exclusively owned federated layout: %w", err)
	}

	r.importDeferrals.clear(federatedImportDeferralKey(cluster, remote))
	log.Info("Applied federated layout", "cluster", remote.Name, "nodesAdded", len(newRoles))
	return nil
}

// reclaimStagedRemoteImports keeps claiming roles that an earlier import from
// this remote staged locally but could not Apply, when the remote node is now
// reported down or is absent from the remote status (#468). Without this the
// import returns nil while its own staged role sits in Garage's global staging
// area, and every other automatic layout writer refuses that "foreign" change.
//
// Only additions in this remote's zone for nodes that are neither committed,
// local GarageNodes, nor tagged with this cluster's UID are candidates. A
// candidate is re-claimed only when it exactly matches what this import would
// stage: from the role the remote status still reports for a down node, or, for
// an absent node, from the staged role's own source tags (the import's tag
// normalization must be a fixed point). Anything else is not mutated; it is
// surfaced as a LayoutWriteBlocked event and an error naming the node.
func (r *GarageClusterReconciler) reclaimStagedRemoteImports(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
	layout *garage.ClusterLayout,
	localGarageNodes map[string]*garagev1beta1.GarageNode,
	upNodes map[string]bool,
	downRoleHints map[string]*garage.NodeAssignedRole,
	alreadyIntended []garage.NodeRoleChange,
) ([]garage.NodeRoleChange, error) {
	log := logf.FromContext(ctx)
	committed := make(map[string]bool, len(layout.Roles))
	for _, role := range layout.Roles {
		committed[role.ID] = true
	}
	claimed := make(map[string]bool, len(alreadyIntended))
	for i := range alreadyIntended {
		claimed[alreadyIntended[i].ID] = true
	}
	staged := append([]garage.NodeRoleChange(nil), layout.StagedRoleChanges...)
	sort.Slice(staged, func(i, j int) bool { return staged[i].ID < staged[j].ID })

	var reclaimed []garage.NodeRoleChange
	var mismatched []string
	for _, change := range staged {
		if claimed[change.ID] || upNodes[change.ID] || change.Remove || change.Zone != remote.Zone ||
			committed[change.ID] || localGarageNodes[canonicalGarageNodeID(change.ID)] != nil ||
			nodeBelongsToClusterUID(change.Tags, string(cluster.UID)) {
			continue
		}
		var expected garage.NodeRoleChange
		if hint := downRoleHints[change.ID]; hint != nil {
			expected = garage.NodeRoleChange{
				ID: change.ID, Zone: remote.Zone, Capacity: hint.Capacity,
				Tags: remoteImportTags(remote, cluster.Namespace, hint.Capacity, hint.Tags),
			}
		} else {
			expected = garage.NodeRoleChange{
				ID: change.ID, Zone: remote.Zone, Capacity: change.Capacity,
				Tags: remoteImportTags(remote, cluster.Namespace, change.Capacity, change.Tags),
			}
		}
		if !sameStagedRoleChange(change, expected) {
			mismatched = append(mismatched, shortID(change.ID))
			continue
		}
		log.Info("Re-claiming staged federated import for a down or absent remote node",
			"cluster", remote.Name, "nodeId", shortID(change.ID))
		reclaimed = append(reclaimed, expected)
	}
	if len(mismatched) > 0 {
		message := fmt.Sprintf(
			"staged role(s) for remote %q node(s) %s are in zone %q but do not match what this federated import would stage, and the node is down or absent from the remote status; not mutating Garage's staging area — revert or apply it explicitly",
			remote.Name, strings.Join(mismatched, ", "), remote.Zone)
		emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeWarning, eventReasonLayoutWriteBlocked, "%s", message)
		return nil, fmt.Errorf("%w: %s", errLayoutMutationPending, message)
	}
	return reclaimed, nil
}

// includeLocalGarageNodeStagingIntent admits only exact role assignments for
// live GarageNodes owned by this GarageCluster. Federation may need to commit
// such a role together with a newly imported remote role when the local role's
// earlier Apply failed solely because the remote capacity was not present yet.
// Removals, unknown identities, and drift remain outside this transaction.
func (r *GarageClusterReconciler) includeLocalGarageNodeStagingIntent(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	layout *garage.ClusterLayout,
	intended []garage.NodeRoleChange,
) ([]garage.NodeRoleChange, error) {
	if layout == nil || len(layout.StagedRoleChanges) == 0 {
		return intended, nil
	}

	seen := make(map[string]bool, len(intended))
	for i := range intended {
		seen[intended[i].ID] = true
	}

	byID, err := r.liveGarageNodesByID(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("listing GarageNodes to validate federated bootstrap staging: %w", err)
	}

	nodeReconciler := &GarageNodeReconciler{Client: r.Client, APIReader: r.APIReader}
	for i := range layout.StagedRoleChanges {
		staged := layout.StagedRoleChanges[i]
		if seen[staged.ID] {
			continue
		}
		node := byID[canonicalGarageNodeID(staged.ID)]
		if node == nil || staged.Remove {
			return nil, fmt.Errorf(
				"%w: staged node %s is not an assignable live GarageNode owned by this federated cluster",
				errLayoutMutationPending, shortID(staged.ID),
			)
		}
		expected, err := nodeReconciler.desiredGarageNodeRoleChange(ctx, node, cluster, staged.ID)
		if err != nil || !sameStagedRoleChange(staged, expected) {
			return nil, fmt.Errorf(
				"%w: staged role for GarageNode %s does not match its desired operator state during federated bootstrap",
				errLayoutMutationPending, node.Name,
			)
		}
		intended = append(intended, expected)
		seen[expected.ID] = true
	}
	return intended, nil
}

func (r *GarageClusterReconciler) liveGarageNodesByID(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (map[string]*garagev1beta1.GarageNode, error) {
	nodes := &garagev1beta1.GarageNodeList{}
	if err := r.safetyReader().List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, err
	}
	byID := make(map[string]*garagev1beta1.GarageNode)
	for i := range nodes.Items {
		node := &nodes.Items[i]
		if node.Spec.ClusterRef.Name != cluster.Name ||
			(node.Spec.ClusterRef.Namespace != "" && node.Spec.ClusterRef.Namespace != cluster.Namespace) ||
			!node.DeletionTimestamp.IsZero() {
			continue
		}
		id := canonicalGarageNodeID(node.Status.NodeID)
		if id == "" {
			id = canonicalGarageNodeID(node.Spec.NodeID)
		}
		if id != "" {
			byID[id] = node
		}
	}
	return byID, nil
}

// getRemoteAdminToken retrieves the admin token for a remote cluster.
func (r *GarageClusterReconciler) getRemoteAdminToken(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
) (string, error) {
	return remoteClusterAdminToken(ctx, r.Client, cluster, remote)
}
