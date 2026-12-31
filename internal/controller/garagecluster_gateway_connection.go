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
	"net/url"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// getExternalStorageClient returns an Admin API client for an external storage cluster
// using the adminApiEndpoint and adminTokenSecretRef from connectTo config.
func (r *GarageClusterReconciler) getExternalStorageClient(ctx context.Context, cluster *garagev1beta2.GarageCluster) (*garage.Client, error) {
	if cluster.Spec.ConnectTo == nil || cluster.Spec.ConnectTo.AdminAPIEndpoint == "" {
		return nil, fmt.Errorf("no adminApiEndpoint configured")
	}

	if cluster.Spec.ConnectTo.AdminTokenSecretRef == nil {
		return nil, fmt.Errorf("adminTokenSecretRef is required when using adminApiEndpoint")
	}
	// Re-validate stored endpoints: admission may have been bypassed, and the
	// referenced Secret's token must only be sent to a well-formed endpoint.
	if err := garageconfig.ValidateAdminAPIEndpoint(
		cluster.Spec.ConnectTo.AdminAPIEndpoint, "spec.connectTo.adminApiEndpoint",
	); err != nil {
		return nil, err
	}

	secret := &corev1.Secret{}
	secretRef := cluster.Spec.ConnectTo.AdminTokenSecretRef
	if err := r.Get(ctx, types.NamespacedName{Name: secretRef.Name, Namespace: cluster.Namespace}, secret); err != nil {
		return nil, fmt.Errorf("failed to get external admin token secret: %w", err)
	}
	key := secretRef.Key
	if key == "" {
		key = DefaultAdminTokenKey
	}
	adminToken := string(secret.Data[key])
	if adminToken == "" {
		return nil, fmt.Errorf("external admin token secret %s has empty %s", secretRef.Name, key)
	}

	client := garage.NewClient(cluster.Spec.ConnectTo.AdminAPIEndpoint, adminToken)

	if _, err := client.GetClusterStatus(ctx); err != nil {
		return nil, fmt.Errorf("external storage cluster not reachable (will retry): %w", err)
	}

	return client, nil
}

// getStorageClusterClient returns an Admin API client for the storage cluster
// that this gateway cluster is connected to. It verifies connectivity before returning.
func (r *GarageClusterReconciler) getStorageClusterClient(ctx context.Context, cluster *garagev1beta2.GarageCluster) (*garage.Client, error) {
	if cluster.Spec.ConnectTo == nil || cluster.Spec.ConnectTo.ClusterRef == nil {
		return nil, fmt.Errorf("no clusterRef configured")
	}

	// Get the storage cluster
	storageCluster := &garagev1beta2.GarageCluster{}
	storageClusterName := types.NamespacedName{
		Name:      cluster.Spec.ConnectTo.ClusterRef.Name,
		Namespace: cluster.Spec.ConnectTo.ClusterRef.Namespace,
	}
	if storageClusterName.Namespace == "" {
		storageClusterName.Namespace = cluster.Namespace
	}

	if err := r.Get(ctx, storageClusterName, storageCluster); err != nil {
		return nil, fmt.Errorf("failed to get storage cluster: %w", err)
	}

	// Resolve through the shared helper rather than assuming clusterRef names a
	// locally managed Service. A connection-only management handle is the
	// canonical durable owner for multiple local edge CRs sharing one external
	// Garage layout.
	client, err := GetGarageClient(ctx, r.Client, storageCluster, r.ClusterDomain)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve storage cluster admin client: %w", err)
	}

	// Verify the client can actually reach the storage cluster.
	// This prevents adding gateway nodes to an isolated layout when the storage cluster isn't ready.
	// This is a transient condition - the gateway will be added on the next reconcile when
	// the storage cluster becomes reachable.
	if _, err := client.GetClusterStatus(ctx); err != nil {
		return nil, fmt.Errorf("storage cluster not reachable (will retry): %w", err)
	}

	return client, nil
}

func (r *GarageClusterReconciler) reachableAdminClientWithMountedStaticCredentials(
	ctx context.Context,
	pods []corev1.Pod,
	adminPort int32,
) *garage.Client {
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase != corev1.PodRunning || pod.Status.PodIP == "" || !pod.DeletionTimestamp.IsZero() {
			continue
		}
		token, err := mountedStaticAdminToken(ctx, r.safetyReader(), pod)
		if err != nil {
			continue
		}
		c := garage.NewClient(adminEndpoint(pod.Status.PodIP, adminPort), token)
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err = c.GetClusterStatus(probeCtx)
		cancel()
		if err == nil {
			return c
		}
	}
	return nil
}

// reconcileGatewayConnection connects a gateway cluster to its storage cluster.
// It discovers the storage cluster's nodes and connects the gateway nodes to them.
// Errors are logged but not returned to avoid blocking reconciliation.
func (r *GarageClusterReconciler) reconcileGatewayConnection(ctx context.Context, cluster *garagev1beta2.GarageCluster) {
	log := logf.FromContext(ctx)

	if !cluster.HasGatewayTier() || cluster.Spec.ConnectTo == nil {
		return
	}

	if cluster.Spec.Admin == nil || cluster.Spec.Admin.AdminTokenSecretRef == nil {
		log.Info("Gateway connectTo requires spec.admin.adminTokenSecretRef — connection skipped until configured",
			"gateway", cluster.Name)
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonAdminTokenMissing,
			Message:            "spec.admin.adminTokenSecretRef is required for gateway connectTo; the operator needs admin API access to issue ConnectNode commands",
			ObservedGeneration: cluster.Generation,
		})
		return
	}

	adminPort := getAdminPort(cluster)

	// Find a reachable gateway pod to use as the client
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(r.selectorLabelsForCluster(cluster)),
	); err != nil {
		log.V(1).Info("Failed to list gateway pods", "error", err)
		return
	}

	gatewayClient := r.reachableAdminClientWithMountedStaticCredentials(ctx, pods.Items, adminPort)
	if gatewayClient == nil {
		log.V(1).Info("No reachable gateway pods for connection")
		return
	}

	// Connect based on configuration
	if cluster.Spec.ConnectTo.ClusterRef != nil {
		// Skip the full bidirectional connect loop when already converged — same
		// isUp short-circuit the AdminAPIEndpoint branch uses. Without this the
		// clusterRef path re-runs the O(storage×gateway) connect every reconcile
		// (every ~10s for a storage-less gateway), churning the Admin API.
		cond := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionGatewayConnected)
		if cond != nil && cond.Status == metav1.ConditionTrue && r.isClusterRefGatewayConnected(ctx, cluster, gatewayClient) {
			return
		}
		r.connectGatewayToClusterRef(ctx, cluster, gatewayClient)
	} else if len(cluster.Spec.ConnectTo.BootstrapPeers) > 0 {
		// Connect using bootstrap peers directly (format: nodeId@address:port)
		for _, peer := range cluster.Spec.ConnectTo.BootstrapPeers {
			parts := strings.SplitN(peer, "@", 2)
			if len(parts) != 2 {
				log.V(1).Info("Invalid bootstrap peer format", "peer", peer)
				continue
			}
			nodeID := parts[0]
			address := parts[1]
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err := gatewayClient.ConnectNode(cctx, nodeID, address)
			cancel()
			if err != nil {
				log.V(1).Info("Failed to connect to bootstrap peer", "peer", peer, "error", err)
			} else {
				log.V(1).Info("Connected to bootstrap peer", "peer", peer)
			}
		}
	} else if cluster.Spec.ConnectTo.AdminAPIEndpoint != "" {
		// When the gateway is already connected, do a lightweight isUp check before
		// issuing ConnectNode calls. Garage marks peers Abandoned after 10 retries and
		// never retries again, so the operator must rescue dead connections — but we
		// only need to act when something is actually down.
		cond := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionGatewayConnected)
		if cond != nil && cond.Status == metav1.ConditionTrue {
			if r.isExternalGatewayConnected(ctx, cluster, gatewayClient) {
				return
			}
			log.Info("External gateway connection degraded, re-establishing", "endpoint", cluster.Spec.ConnectTo.AdminAPIEndpoint)
		}
		r.connectGatewayToExternalCluster(ctx, cluster, gatewayClient)
	}
}

// isExternalGatewayConnected checks whether all gateway nodes appear as isUp in the
// external cluster's view. Returns false on any API error or if any node is offline,
// which triggers a full reconnect via connectGatewayToExternalCluster.
func (r *GarageClusterReconciler) isExternalGatewayConnected(ctx context.Context, cluster *garagev1beta2.GarageCluster, gatewayClient *garage.Client) bool {
	// Forward-only edge gateway (#243): the external cluster has no address to dial
	// the gateway on, so it will never report the gateway as isUp. Probing for reverse
	// reachability here would always fail and re-drive the full connect loop every
	// reconcile (re-staging layout churn under autoApply). The forward connection is
	// the only one that exists or matters for a dataless gateway — treat it as
	// converged so the reconcile backs off to the long requeue.
	if edgeGatewayReverseUnroutable(cluster) {
		return true
	}
	externalClient, err := r.getExternalStorageClient(ctx, cluster)
	if err != nil {
		return false
	}
	return gatewayPeersUp(ctx, gatewayClient, externalClient)
}

// isClusterRefGatewayConnected is the clusterRef counterpart of
// isExternalGatewayConnected: a cheap "already connected" probe so the
// clusterRef path can skip the full bidirectional connect loop when every
// gateway node is already is_up in the storage cluster's view.
func (r *GarageClusterReconciler) isClusterRefGatewayConnected(ctx context.Context, cluster *garagev1beta2.GarageCluster, gatewayClient *garage.Client) bool {
	storageClient, err := r.getStorageClusterClient(ctx, cluster)
	if err != nil {
		return false
	}
	return gatewayPeersUp(ctx, gatewayClient, storageClient)
}

// gatewayPeersUp reports whether every gateway node appears is_up in the storage
// cluster's view. Both status calls are deadline-bounded so the probe can't pin
// the reconcile worker on the 90s client timeout.
func gatewayPeersUp(ctx context.Context, gatewayClient, storageClient *garage.Client) bool {
	gwCtx, gwCancel := context.WithTimeout(ctx, 5*time.Second)
	gatewayStatus, err := gatewayClient.GetClusterStatus(gwCtx)
	gwCancel()
	if err != nil || len(gatewayStatus.Nodes) == 0 {
		return false
	}
	stCtx, stCancel := context.WithTimeout(ctx, 5*time.Second)
	storageStatus, err := storageClient.GetClusterStatus(stCtx)
	stCancel()
	if err != nil {
		return false
	}
	upInStorage := make(map[string]bool, len(storageStatus.Nodes))
	for _, n := range storageStatus.Nodes {
		if n.IsUp {
			upInStorage[n.ID] = true
		}
	}
	for _, n := range gatewayStatus.Nodes {
		if !upInStorage[n.ID] {
			return false
		}
	}
	return true
}

// connectGatewayToClusterRef connects a gateway to a storage cluster referenced by clusterRef.
// It establishes bidirectional connectivity: gateway → storage AND storage → gateway.
// This is important when gateway pods restart with new IPs - the storage cluster needs
// to learn the gateway's new address to re-establish the connection.
func (r *GarageClusterReconciler) connectGatewayToClusterRef(ctx context.Context, cluster *garagev1beta2.GarageCluster, gatewayClient *garage.Client) {
	log := logf.FromContext(ctx)
	storageRefName := cluster.Spec.ConnectTo.ClusterRef.Name

	// clusterRef may name either a managed storage GarageCluster or a
	// connection-only management handle for an external Garage. The shared
	// resolver gives both shapes one canonical Admin client and layout key.
	storageClient, err := r.getStorageClusterClient(ctx, cluster)
	if err != nil {
		log.V(1).Info("Referenced storage cluster is not reachable", "error", err)
		return
	}

	// Get storage cluster status to discover nodes. Every Admin call below is
	// wrapped in a short per-call deadline so one hung peer can't pin the
	// reconcile worker on the 90s client timeout (mirrors the federation path).
	statusCtx, statusCancel := context.WithTimeout(ctx, 5*time.Second)
	storageStatus, err := storageClient.GetClusterStatus(statusCtx)
	statusCancel()
	if err != nil {
		log.V(1).Info("Failed to get storage cluster status", "error", err)
		return
	}

	// Connect gateway to each storage node (gateway → storage)
	connectedToStorage := 0
	for _, node := range storageStatus.Nodes {
		if node.Address != nil && *node.Address != "" {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, cerr := gatewayClient.ConnectNode(cctx, node.ID, *node.Address)
			cancel()
			if cerr != nil {
				log.V(1).Info("Failed to connect gateway to storage node", "nodeID", shortID(node.ID), "address", *node.Address, "error", cerr)
			} else {
				connectedToStorage++
			}
		}
	}

	// Get gateway cluster status to discover gateway nodes
	gwStatusCtx, gwStatusCancel := context.WithTimeout(ctx, 5*time.Second)
	gatewayStatus, err := gatewayClient.GetClusterStatus(gwStatusCtx)
	gwStatusCancel()
	if err != nil {
		log.V(1).Info("Failed to get gateway cluster status", "error", err)
		// Still log partial success if we connected gateway → storage
		if connectedToStorage > 0 {
			log.Info("Gateway connected to storage cluster (one-way)", "storageCluster", storageRefName, "nodesConnected", connectedToStorage)
		}
		return
	}

	// Connect storage to each gateway node (storage → gateway)
	// This ensures bidirectional connectivity, especially after gateway pod restarts
	// where the gateway has a new IP that the storage cluster doesn't know about.
	connectedToGateway := 0
	for _, node := range gatewayStatus.Nodes {
		if node.Address != nil && *node.Address != "" {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, cerr := storageClient.ConnectNode(cctx, node.ID, *node.Address)
			cancel()
			if cerr != nil {
				log.V(1).Info("Failed to connect storage to gateway node", "nodeID", shortID(node.ID), "address", *node.Address, "error", cerr)
			} else {
				connectedToGateway++
			}
		}
	}

	// Record connectivity so the next reconcile can short-circuit when converged.
	switch {
	case connectedToStorage > 0 && connectedToGateway > 0:
		log.Info("Gateway-storage bidirectional connection established",
			"storageCluster", storageRefName,
			"gatewayToStorage", connectedToStorage,
			"storageToGateway", connectedToGateway)
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionTrue,
			Reason:             garagev1beta1.ReasonGatewayConnected,
			Message:            fmt.Sprintf("bidirectional RPC established with storage cluster %s (%d→storage, %d→gateway)", storageRefName, connectedToStorage, connectedToGateway),
			ObservedGeneration: cluster.Generation,
		})
	case connectedToStorage > 0 || connectedToGateway > 0:
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonGatewayPartiallyConnected,
			Message:            fmt.Sprintf("only one direction connected to storage cluster %s (%d→storage, %d→gateway); retrying", storageRefName, connectedToStorage, connectedToGateway),
			ObservedGeneration: cluster.Generation,
		})
	default:
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonGatewayNodesOffline,
			Message:            fmt.Sprintf("no RPC connectivity established with storage cluster %s; retrying", storageRefName),
			ObservedGeneration: cluster.Generation,
		})
	}
}

// deriveGatewayExternalAddr returns the externally-routable RPC address for this gateway cluster
// as known to the operator (from publicEndpoint service status or nodePort config).
// Returns empty when the address cannot be determined — the caller should then trust whatever
// Garage itself reports. When network.rpcPublicAddr is set, Garage already advertises the correct
// address via HelloMessage, so no override is needed.
func (r *GarageClusterReconciler) deriveGatewayExternalAddr(ctx context.Context, cluster *garagev1beta2.GarageCluster) string {
	// The gateway tier's own rpcPublicAddr is the documented "preferred" address
	// for the reverse ConnectNode (external storage → gateway); honor it first so
	// the storage cluster dials a routable address rather than the pod IP.
	if cluster.Spec.Gateway != nil && cluster.Spec.Gateway.RPCPublicAddr != "" {
		return cluster.Spec.Gateway.RPCPublicAddr
	}
	if cluster.Spec.Network.RPCPublicAddr != "" {
		// Garage advertises rpcPublicAddr via HelloMessage to peers, but GetClusterStatus
		// returns an empty address for the local node itself. Return it directly so the
		// operator can pass it to the external cluster's ConnectNode call.
		return cluster.Spec.Network.RPCPublicAddr
	}
	if cluster.Spec.PublicEndpoint == nil {
		return ""
	}

	rpcPort := getRPCPort(cluster)

	switch cluster.Spec.PublicEndpoint.Type {
	case publicEndpointTypeLoadBalancer:
		if cluster.Spec.PublicEndpoint.LoadBalancer != nil && cluster.Spec.PublicEndpoint.LoadBalancer.PerNode {
			return r.loadBalancerServiceAddr(ctx, cluster.Namespace, cluster.Name+"-0-rpc", rpcPort)
		}
		return r.loadBalancerServiceAddr(ctx, cluster.Namespace, cluster.Name+"-rpc", rpcPort)
	case publicEndpointTypeNodePort:
		if ep := cluster.Spec.PublicEndpoint.NodePort; ep != nil && len(ep.ExternalAddresses) > 0 {
			basePort := ep.BasePort
			if basePort == 0 {
				basePort = 30901
			}
			return rpcAddr(ep.ExternalAddresses[0], basePort)
		}
	}

	return ""
}

func (r *GarageClusterReconciler) deriveGatewayExternalAddrForNode(ctx context.Context, cluster *garagev1beta2.GarageCluster, node garage.NodeInfo) string {
	if cluster.Spec.PublicEndpoint == nil ||
		cluster.Spec.PublicEndpoint.Type != publicEndpointTypeLoadBalancer ||
		cluster.Spec.PublicEndpoint.LoadBalancer == nil ||
		!cluster.Spec.PublicEndpoint.LoadBalancer.PerNode {
		return r.deriveGatewayExternalAddr(ctx, cluster)
	}

	rpcPort := getRPCPort(cluster)

	if node.Hostname != nil {
		if ordinal, ok := gatewayPodOrdinal(cluster, *node.Hostname); ok {
			return r.loadBalancerServiceAddr(
				ctx,
				cluster.Namespace,
				perNodeRPCServiceName(cluster.Name, ordinal),
				rpcPort,
			)
		}
	}
	return r.loadBalancerServiceAddr(ctx, cluster.Namespace, cluster.Name+"-0-rpc", rpcPort)
}

// gatewayPodOrdinal maps both the current edge-gateway StatefulSet hostname
// (<cluster>-gateway-<ordinal>) and the pre-StatefulSet/legacy hostname shape
// (<cluster>-<ordinal>) onto the stable public Service name
// (<cluster>-<ordinal>-rpc). Matching relative to the known workload names
// avoids treating an arbitrary hostname suffix as one of this cluster's pods.
func gatewayPodOrdinal(cluster *garagev1beta2.GarageCluster, hostname string) (int32, bool) {
	if cluster == nil || hostname == "" {
		return 0, false
	}
	for _, prefix := range []string{gatewayWorkloadName(cluster) + "-", cluster.Name + "-"} {
		if !strings.HasPrefix(hostname, prefix) {
			continue
		}
		raw := strings.TrimPrefix(hostname, prefix)
		ordinal, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || ordinal < 0 {
			return 0, false
		}
		return int32(ordinal), true
	}
	return 0, false
}

// externalRPCFallbackAddr returns "<host>:<rpcPort>" derived from the cluster's
// connectTo.adminApiEndpoint. Used when an external storage node advertises an
// unrouteable rpc_public_addr (unspecified bind wildcard, docker bridge IP, etc.).
// Returns empty when adminApiEndpoint is not configured or unparseable.
func (r *GarageClusterReconciler) externalRPCFallbackAddr(cluster *garagev1beta2.GarageCluster) string {
	if cluster.Spec.ConnectTo == nil || cluster.Spec.ConnectTo.AdminAPIEndpoint == "" {
		return ""
	}
	u, err := url.Parse(cluster.Spec.ConnectTo.AdminAPIEndpoint)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	rpcPort := getRPCPort(cluster)
	return rpcAddr(u.Hostname(), rpcPort)
}

// edgeGatewayReverseUnroutable reports whether an edge gateway (gateway tier +
// connectTo, no local storage) has no externally-routable RPC address the external
// cluster could ever dial back on — none of spec.gateway.rpcPublicAddr,
// spec.network.rpcPublicAddr, or spec.publicEndpoint is set. This is the bare
// Docker/TrueNAS/NAT topology in #243: the gateway runs inside Kubernetes, the
// external Garage lives outside, and the gateway's pod IP is genuinely not reachable
// from there. The reverse ConnectNode therefore can't succeed and never will —
// retrying it forever (and re-staging layout churn under autoApply) is pointless.
//
// This mirrors the admission webhook predicate that already warns on this exact
// topology (validateRPCPublicAddr): the maintainer treats it as legitimate-but-
// degraded, not invalid, so the runtime must not report it as a hard failure.
func edgeGatewayReverseUnroutable(cluster *garagev1beta2.GarageCluster) bool {
	return cluster.HasGatewayTier() && !cluster.HasStorageTier() &&
		cluster.Spec.ConnectTo != nil &&
		(cluster.Spec.Gateway == nil || cluster.Spec.Gateway.RPCPublicAddr == "") &&
		cluster.Spec.Network.RPCPublicAddr == "" &&
		cluster.Spec.PublicEndpoint == nil
}

// gatewayConnectedCondition decides the GatewayConnected condition from the two
// connection counts. Pulled out as a pure function so the #243 forward-only case is
// unit-testable without a live cluster.
//
//   - reverse established (connectedToGateway > 0): bidirectional, Connected.
//   - forward only AND reverse is genuinely unroutable (bare edge gateway, no
//     rpcPublicAddr/publicEndpoint): a gateway carries no data, so this is a healthy
//     steady state — report Connected with the ForwardOnly reason so the reconcile
//     loop converges instead of re-running connect (and churning layout) forever.
//   - forward only with a routable address configured but reverse still failing: a
//     real misconfiguration — keep PartiallyConnected so it surfaces and retries.
//   - neither direction: NodesOffline.
func gatewayConnectedCondition(cluster *garagev1beta2.GarageCluster, connectedToExternal, connectedToGateway int) metav1.Condition {
	switch {
	case connectedToGateway > 0:
		return metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionTrue,
			Reason:             garagev1beta1.ReasonGatewayConnected,
			Message:            fmt.Sprintf("Bidirectional connection established (%d gateway→external, %d external→gateway)", connectedToExternal, connectedToGateway),
			ObservedGeneration: cluster.Generation,
		}
	case connectedToExternal > 0 && edgeGatewayReverseUnroutable(cluster):
		return metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionTrue,
			Reason:             garagev1beta1.ReasonGatewayForwardOnly,
			Message:            fmt.Sprintf("Gateway connected to external cluster (%d gateway→external); reverse connection not configured (no rpcPublicAddr/publicEndpoint). A gateway holds no data, so forward-only is sufficient — set spec.gateway.rpcPublicAddr to make the gateway visible in the external cluster's node list", connectedToExternal),
			ObservedGeneration: cluster.Generation,
		}
	case connectedToExternal > 0:
		return metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonGatewayPartiallyConnected,
			Message:            "Gateway can reach external cluster but external cluster cannot reach gateway — check publicEndpoint or network.rpcPublicAddr",
			ObservedGeneration: cluster.Generation,
		}
	default:
		return metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonGatewayNodesOffline,
			Message:            "No nodes connected between gateway and external cluster",
			ObservedGeneration: cluster.Generation,
		}
	}
}

func (r *GarageClusterReconciler) loadBalancerServiceAddr(ctx context.Context, namespace, name string, rpcPort int32) string {
	svc := &corev1.Service{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, svc); err != nil {
		return ""
	}
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		addr := ing.IP
		if addr == "" {
			addr = ing.Hostname
		}
		if addr != "" {
			return rpcAddr(addr, rpcPort)
		}
	}
	return ""
}

// connectGatewayToExternalCluster connects a gateway to an external storage cluster via Admin API endpoint.
// Bidirectional: gateway → external nodes AND external cluster → gateway nodes.
func (r *GarageClusterReconciler) connectGatewayToExternalCluster(ctx context.Context, cluster *garagev1beta2.GarageCluster, gatewayClient *garage.Client) {
	log := logf.FromContext(ctx)

	externalClient, err := r.getExternalStorageClient(ctx, cluster)
	if err != nil {
		log.V(1).Info("Failed to connect to external storage cluster", "error", err)
		meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
			Type:               garagev1beta1.ConditionGatewayConnected,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonAdminUnreachable,
			Message:            fmt.Sprintf("External cluster admin API unreachable: %v", err),
			ObservedGeneration: cluster.Generation,
		})
		return
	}

	// Get external cluster status for node discovery
	externalStatus, err := externalClient.GetClusterStatus(ctx)
	if err != nil {
		log.V(1).Info("Failed to get external cluster status", "endpoint", cluster.Spec.ConnectTo.AdminAPIEndpoint, "error", err)
		return
	}

	// Connect gateway → each external node.
	// External nodes may advertise an unrouteable rpc_public_addr (unspecified bind
	// wildcard, docker bridge IP, etc.). When that happens, fall back to the host
	// from adminApiEndpoint with the configured RPC port — same defense as the
	// federation path in connectToRemoteCluster.
	externalFallback := r.externalRPCFallbackAddr(cluster)
	connectedToExternal := 0
	for _, node := range externalStatus.Nodes {
		addr := ""
		if node.Address != nil {
			addr = *node.Address
		}
		if addr == "" || isLikelyInternalAddr(addr) {
			if externalFallback == "" {
				if addr == "" {
					continue
				}
				log.V(1).Info("External node advertises unrouteable address and no adminApiEndpoint fallback available",
					"nodeID", node.ID[:16]+"...", "address", addr)
			} else {
				if addr != "" {
					log.V(1).Info("External node advertises unrouteable address; using adminApiEndpoint host",
						"nodeID", node.ID[:16]+"...", "reported", addr, "fallback", externalFallback)
				}
				addr = externalFallback
			}
		}
		if _, err := gatewayClient.ConnectNode(ctx, node.ID, addr); err != nil {
			log.V(1).Info("Failed to connect gateway to external node", "nodeID", node.ID[:16]+"...", "address", addr, "error", err)
		} else {
			connectedToExternal++
		}
	}

	// Connect external cluster → each gateway node (reverse direction).
	// Without this, the external cluster never learns the gateway's address and
	// shows it as offline even after the gateway successfully reaches out.
	gatewayStatus, err := gatewayClient.GetClusterStatus(ctx)
	if err != nil {
		log.V(1).Info("Failed to get gateway cluster status for reverse connection", "error", err)
		if connectedToExternal > 0 {
			log.Info("Gateway connected to external storage cluster (one-way)", "endpoint", cluster.Spec.ConnectTo.AdminAPIEndpoint, "nodesConnected", connectedToExternal)
		}
		return
	}

	connectedToGateway := 0
	for _, node := range gatewayStatus.Nodes {
		// Derive the operator-known external address for this gateway node. Used to
		// override internal (pod/service) IPs or an empty self-address from Garage.
		overrideAddr := r.deriveGatewayExternalAddrForNode(ctx, cluster, node)

		addr := ""
		if node.Address != nil {
			addr = *node.Address
		}

		if isLikelyInternalAddr(addr) {
			if overrideAddr != "" {
				log.V(1).Info("Gateway node has internal address; using operator-derived external address",
					"nodeID", node.ID[:16]+"...", "reported", addr, "override", overrideAddr)
				addr = overrideAddr
			} else {
				log.V(1).Info("Gateway node address is internal and no publicEndpoint configured; skipping reverse connect",
					"nodeID", node.ID[:16]+"...", "address", addr)
				continue
			}
		} else if addr == "" {
			if overrideAddr != "" {
				addr = overrideAddr
			} else {
				continue
			}
		}

		if _, err := externalClient.ConnectNode(ctx, node.ID, addr); err != nil {
			log.V(1).Info("Failed to connect external cluster to gateway node", "nodeID", node.ID[:16]+"...", "address", addr, "error", err)
		} else {
			connectedToGateway++
		}
	}

	if connectedToExternal > 0 || connectedToGateway > 0 {
		log.Info("Gateway-external bidirectional connection established",
			"endpoint", cluster.Spec.ConnectTo.AdminAPIEndpoint,
			"gatewayToExternal", connectedToExternal,
			"externalToGateway", connectedToGateway)
	}

	meta.SetStatusCondition(&cluster.Status.Conditions,
		gatewayConnectedCondition(cluster, connectedToExternal, connectedToGateway))
}
