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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// updateStatusAfterNodeLocalPoolContention handles the expected overlap between
// a GarageNode health pass and the parent controller's node-local activation
// revalidation. The losing reconciler must retry without presenting the healthy
// cluster as Failed. If this generation had already converged, preserve that
// durable condition and refresh the ordinary live status projection. During an
// actual membership transition, publish an explicit waiting condition instead.
func (r *GarageClusterReconciler) updateStatusAfterNodeLocalPoolContention(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	cause error,
) (ctrl.Result, error) {
	logf.FromContext(ctx).V(1).Info(
		"Node-local pool reconciliation is waiting for the active Garage layout operation",
		"error", cause.Error(),
	)

	condition := findNodeLocalPoolsReadyCondition(cluster)
	converged := condition != nil &&
		condition.Status == metav1.ConditionTrue &&
		condition.ObservedGeneration == cluster.Generation
	if !converged {
		if err := r.setNodeLocalPoolsCondition(
			ctx,
			cluster,
			metav1.ConditionFalse,
			garagev1beta1.ReasonNodeLocalPoolWaitingForLayoutSync,
			"waiting for the active Garage layout operation before continuing node-local-pool reconciliation",
		); err != nil {
			return ctrl.Result{}, fmt.Errorf("recording node-local-pool layout contention: %w", err)
		}
	}

	result, err := r.updateStatusFromCluster(ctx, cluster)
	if err != nil {
		return result, err
	}
	if result.RequeueAfter == 0 || result.RequeueAfter > RequeueAfterError {
		result.RequeueAfter = RequeueAfterError
	}
	return result, nil
}

// updateStatusAfterStorageRolloutContention publishes a retryable wait for a
// persisted rollout that could not acquire the shared layout coordinator. The
// coordinator error is expected overlap between controllers, not a terminal
// GarageCluster failure. Refreshing the live Garage projection here is
// important: this path used to return PhaseFailed before updateStatusFromCluster
// could observe a degraded federated peer or clear stale health.
func (r *GarageClusterReconciler) updateStatusAfterStorageRolloutContention(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	cause error,
) (ctrl.Result, error) {
	logf.FromContext(ctx).V(1).Info(
		"Storage rollout is waiting for the active Garage layout operation",
		"error", cause.Error(),
	)
	if err := r.setStorageRolloutCondition(
		ctx,
		cluster,
		metav1.ConditionFalse,
		garagev1beta1.ReasonStorageRolloutWaiting,
		"waiting for the active Garage layout operation before rolling forward the managed workload: "+cause.Error(),
	); err != nil {
		return ctrl.Result{}, fmt.Errorf("recording storage-rollout layout contention: %w", err)
	}

	result, err := r.updateStatusFromCluster(ctx, cluster)
	if err != nil {
		return result, err
	}
	// Keep the retry bounded even when the live health projection reports a
	// shorter unhealthy interval. This is a coordination wait, not a hot loop.
	if result.RequeueAfter == 0 || result.RequeueAfter > RequeueAfterError {
		result.RequeueAfter = RequeueAfterError
	}
	return result, nil
}

func (r *GarageClusterReconciler) updateStatus(ctx context.Context, cluster *garagev1beta2.GarageCluster, phase string, err error) (ctrl.Result, error) {
	// Assemble the desired status inside a closure so a conflict-driven
	// re-fetch in UpdateStatusWithRetry re-applies it instead of pushing back
	// the stale server copy.
	apply := func() {
		cluster.Status.Phase = phase
		applyLayoutWriterRole(cluster)
		// Only set ObservedGeneration when reconciliation succeeded
		if err == nil {
			cluster.Status.ObservedGeneration = cluster.Generation
		}
		if err != nil {
			// A failed reconcile did not produce a current live Garage
			// observation. Do not leave an older healthy snapshot beside a
			// ReconcileFailed condition and make the CR look trustworthy.
			cluster.Status.Health = nil
			meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
				Type:               PhaseReady,
				Status:             metav1.ConditionFalse,
				Reason:             garagev1beta1.ReasonReconcileFailed,
				Message:            err.Error(),
				ObservedGeneration: cluster.Generation,
			})
		}
	}
	apply()

	if statusErr := UpdateStatusWithRetry(ctx, r.Client, cluster, apply); statusErr != nil {
		return ctrl.Result{}, statusErr
	}

	if err != nil {
		return ctrl.Result{RequeueAfter: RequeueAfterError}, nil
	}
	return ctrl.Result{}, nil
}

func (r *GarageClusterReconciler) updateStatusFromCluster(ctx context.Context, cluster *garagev1beta2.GarageCluster) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	persistedStatus := cluster.Status.DeepCopy()
	scale, err := r.observeGarageClusterScale(ctx, cluster)
	if err != nil {
		return r.updateStatus(ctx, cluster, PhaseUnknown, fmt.Errorf(
			"observe GarageCluster scale status: %w", err,
		))
	}

	// Get workload status
	var readyReplicas int32
	var desiredReplicas int32

	var storageDesired, storageReady int32
	var gatewayDesired, gatewayReady int32
	if cluster.HasStorageTier() && cluster.EffectiveStorageLayoutPolicy() != LayoutPolicyManual {
		storageDesired = cluster.StorageReplicas()
	}
	if cluster.HasGatewayTier() && cluster.Spec.LayoutPolicy != LayoutPolicyManual {
		gatewayDesired = cluster.GatewayReplicas()
	}

	// Match by spec.clusterRef rather than labels: hand-written Manual
	// GarageNodes are not required to carry operator labels. Default-pool
	// Manual nodes contribute their actual declared count; node-local-pool-backed
	// nodes are counted separately against their dynamic workload cardinality.
	gnList := &garagev1beta1.GarageNodeList{}
	var nodeLocalPoolNodeCount int32
	if err := r.List(ctx, gnList, client.InNamespace(cluster.Namespace)); err != nil {
		log.Error(err, "Failed to list child GarageNodes for status aggregation")
		return r.updateStatus(ctx, cluster, "Unknown", fmt.Errorf(
			"listing child GarageNodes for status aggregation: %w", err,
		))
	} else {
		for i := range gnList.Items {
			node := &gnList.Items[i]
			if node.Spec.ClusterRef.Name != cluster.Name {
				continue
			}
			// #544: drain/suspended out-of-layout nodes are retiring; do not keep
			// them in desired/ready tallies that gate StorageRolloutReady dependents.
			if garageNodeExemptFromAdminAndRolloutProof(node) {
				continue
			}
			switch {
			case node.Spec.Gateway:
				if cluster.Spec.LayoutPolicy == LayoutPolicyManual {
					gatewayDesired++
				}
				if garageNodeLayoutReady(node) {
					gatewayReady++
				}
			case node.Spec.Backing == garagev1beta1.NodeBackingNodeLocalPool:
				nodeLocalPoolNodeCount++
				if garageNodeLayoutReady(node) {
					storageReady++
				}
			default:
				// External nodes count as desired under either policy (#553), so a ready one
				// cannot mask an unready Auto ordinal.
				if cluster.EffectiveStorageLayoutPolicy() == LayoutPolicyManual || node.Spec.External != nil {
					storageDesired++
				}
				if garageNodeLayoutReady(node) {
					storageReady++
				}
			}
		}
	}

	// Include every owned pool DaemonSet, including one being retired. Its
	// desired-number-scheduled remains the workload cardinality while old roles
	// drain. GarageNode connectivity plus committed-layout membership, not
	// Kubernetes pod readiness alone, is the authoritative ready signal.
	poolDesired := int32(0)
	daemonSets := &appsv1.DaemonSetList{}
	if err := r.List(ctx, daemonSets,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(map[string]string{labelCluster: cluster.Name, labelTier: tierStorage}),
	); err != nil {
		return r.updateStatus(ctx, cluster, PhaseUnknown, fmt.Errorf(
			"list child node-local-pool DaemonSets for status aggregation: %w", err,
		))
	}
	for i := range daemonSets.Items {
		ds := &daemonSets.Items[i]
		if ds.Labels[labelNodeLocalPool] == "" || !metav1.IsControlledBy(ds, cluster) {
			continue
		}
		poolDesired += ds.Status.DesiredNumberScheduled
	}
	if nodeLocalPoolNodeCount > poolDesired {
		// Status can lag immediately after activation, and a retiring pool keeps
		// a GarageNode until its finalizer completes. Never report fewer desired
		// pool members than identities currently under management.
		poolDesired = nodeLocalPoolNodeCount
	}
	storageDesired += poolDesired

	// Edge gateways use one cluster-owned StatefulSet rather than per-node
	// GarageNodes. Fall back to its rollout status when there are no connected
	// gateway GarageNodes.
	if cluster.HasGatewayTier() && gatewayReady == 0 {
		gwSts := &appsv1.StatefulSet{}
		if err := r.Get(ctx, types.NamespacedName{Name: gatewayWorkloadName(cluster), Namespace: cluster.Namespace}, gwSts); err != nil {
			if !errors.IsNotFound(err) {
				return r.updateStatus(ctx, cluster, PhaseUnknown, fmt.Errorf(
					"get gateway StatefulSet for status aggregation: %w", err,
				))
			}
		} else {
			gatewayReady = gwSts.Status.ReadyReplicas
		}
	}

	// Scale-down finalizers can leave an extra connected role briefly. Status
	// readiness should never exceed its desired cardinality.
	if storageReady > storageDesired {
		storageReady = storageDesired
	}
	if gatewayReady > gatewayDesired {
		gatewayReady = gatewayDesired
	}
	cluster.Status.StorageReplicas = storageDesired
	cluster.Status.StorageReadyReplicas = storageReady
	cluster.Status.GatewayReplicas = gatewayDesired
	cluster.Status.GatewayReadyReplicas = gatewayReady
	desiredReplicas = storageDesired + gatewayDesired
	readyReplicas = storageReady + gatewayReady
	cluster.Status.ReadyReplicas = readyReplicas
	cluster.Status.Replicas = desiredReplicas
	cluster.Status.ScaleReplicas = scale.replicas
	cluster.Status.ScaleSelector = scale.selector
	cluster.Status.Selector = metav1.FormatLabelSelector(&metav1.LabelSelector{
		MatchLabels: r.selectorLabelsForCluster(cluster),
	})
	// Health is a live observation, not durable state. Clear the previous
	// snapshot before attempting this pass so an unavailable Admin API cannot
	// leave a previously healthy value in status and mask a current outage.
	cluster.Status.Health = nil
	if len(cluster.Spec.RemoteClusters) == 0 {
		cluster.Status.RemoteClusters = nil
	}
	// Garage versions reported by nodes that are up this pass; feeds the
	// DiscoveryCompatible condition below.
	var observedGarageVersions []string

	if desiredReplicas == 0 {
		clearBlockResyncStatus(&cluster.Status)
		// Both tiers scaled to 0: owned resources still need periodic drift
		// reconciliation.
		if res, err := r.updateStatus(ctx, cluster, "Pending", nil); err != nil {
			return res, err
		}
		return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
	}

	// Try to get cluster health from Garage Admin API. Prefer the universally
	// verified table-backed token. During initial bootstrap or a static-token
	// rollout, route to one exact Pod with the immutable startup bearer that Pod
	// actually mounts; rereading the mutable source would fail both after source
	// deletion and while different Pod incarnations legitimately use different
	// revisions.
	adminPort := getAdminPort(cluster)
	garageClient := r.healthStatusGarageClient(ctx, cluster, adminPort)
	healthObservationExpected := cluster.Spec.Admin != nil && cluster.Spec.Admin.AdminTokenSecretRef != nil
	healthReadSucceeded := false
	var observedClusterStatus *garage.ClusterStatus
	var observedHealth *garage.ClusterHealth
	var observedHistory *garage.LayoutHistoryResponse
	if garageClient != nil && readyReplicas > 0 {
		health, err := garageClient.GetClusterHealth(ctx)
		if err != nil {
			log.V(1).Info("Failed to get cluster health", "error", err)
		} else {
			healthReadSucceeded = true
			observedHealth = health
			cluster.Status.Health = projectClusterHealth(health)
		}

		status, err := garageClient.GetClusterStatus(ctx)
		if err != nil {
			log.V(1).Info("Failed to get cluster status", "error", err)
		} else {
			observedClusterStatus = status
			// Sustained-unreachable peer detection: the admin API exposes only
			// is_up + lastSeenSecsAgo (not Garage's internal Abandoned state), so
			// we flag peers down longer than the threshold. Transient restarts
			// (below the threshold) don't trip it.
			cluster.Status.UnreachablePeers = computeUnreachablePeers(status.Nodes)

			// Use a stable cluster identifier:
			// - Keep existing ClusterID if still present in the cluster
			// - Otherwise use the lexicographically smallest node ID for consistency
			if len(status.Nodes) > 0 {
				existingIDFound := false
				if cluster.Status.ClusterID != "" {
					for _, node := range status.Nodes {
						if node.ID == cluster.Status.ClusterID {
							existingIDFound = true
							break
						}
					}
				}
				if !existingIDFound {
					// Find lexicographically smallest node ID for stability
					smallestID := status.Nodes[0].ID
					for _, node := range status.Nodes[1:] {
						if node.ID < smallestID {
							smallestID = node.ID
						}
					}
					cluster.Status.ClusterID = smallestID
				}

				for _, node := range status.Nodes {
					if node.IsUp && node.GarageVersion != nil {
						observedGarageVersions = append(observedGarageVersions, *node.GarageVersion)
					}
				}

				// Populate BuildInfo from the first connected node
				for _, node := range status.Nodes {
					if node.IsUp && node.GarageVersion != nil {
						cluster.Status.BuildInfo = &garagev1beta2.GarageBuildInfo{
							Version: *node.GarageVersion,
						}
						break
					}
				}

				// Calculate storage stats and draining node count from all nodes
				var totalData, availableData uint64
				var drainingCount int
				for _, node := range status.Nodes {
					if node.DataPartition != nil {
						totalData += node.DataPartition.Total
						availableData += node.DataPartition.Available
					}
					if node.Draining {
						drainingCount++
					}
				}
				if totalData > 0 {
					cluster.Status.StorageStats = &garagev1beta2.ClusterStorageStats{
						TotalCapacity:     resource.NewQuantity(int64(totalData), resource.BinarySI),
						UsedCapacity:      resource.NewQuantity(int64(totalData-availableData), resource.BinarySI),
						AvailableCapacity: resource.NewQuantity(int64(availableData), resource.BinarySI),
					}
				}
				cluster.Status.DrainingNodes = drainingCount
			}
			cluster.Status.LayoutVersion = int64(status.LayoutVersion)
		}

		// Fetch layout history to track draining versions
		history, err := garageClient.GetClusterLayoutHistory(ctx)
		if err != nil {
			log.V(1).Info("Failed to get cluster layout history", "error", err)
		} else {
			observedHistory = history
			cluster.Status.LayoutHistory = &garagev1beta2.LayoutHistoryStatus{
				CurrentVersion: int64(history.CurrentVersion),
				MinAck:         int64(history.MinAck),
			}
			for _, v := range reportedLayoutHistoryVersions(history.Versions) {
				cluster.Status.LayoutHistory.Versions = append(cluster.Status.LayoutHistory.Versions, garagev1beta2.LayoutVersionInfo{
					Version:      int64(v.Version),
					Status:       string(v.Status),
					StorageNodes: v.StorageNodes,
					GatewayNodes: v.GatewayNodes,
				})
			}

			// A draining version with a dead peer requires explicit recovery. Garage's
			// skip-dead-nodes API is global: one call ACKs every peer the serving
			// daemon currently sees as down, not only the node that prompted it. Status
			// reconciliation therefore observes and reports this state but never
			// manufactures authorization to advance unrelated layout trackers.
			if drainingVersions := history.GetDrainingVersions(); len(drainingVersions) > 0 && status != nil {
				var deadDrainingNodes []string
				for _, node := range status.Nodes {
					if node.Draining && !node.IsUp {
						deadDrainingNodes = append(deadDrainingNodes, node.ID)
					}
				}
				if len(deadDrainingNodes) > 0 {
					log.Info("Garage layout history is waiting on dead draining nodes; explicit upstream recovery is required",
						"deadNodes", deadDrainingNodes,
						"drainingVersions", len(drainingVersions),
						"currentVersion", history.CurrentVersion)
				} else {
					// Draining versions exist but no dead nodes - nodes are still syncing
					for _, dv := range drainingVersions {
						log.V(1).Info("Layout version in Draining state - nodes still syncing",
							"version", dv.Version,
							"storageNodes", dv.StorageNodes,
							"gatewayNodes", dv.GatewayNodes)
					}
				}
			}
		}
	}

	// Skip when health already failed so an unreachable Admin API does not
	// add two more timeouts per pass.
	redundancyResponses := redundancyResponses{
		Health:  observedHealth,
		Status:  observedClusterStatus,
		History: observedHistory,
	}
	if healthReadSucceeded {
		redundancyResponses.Workers, redundancyResponses.BlockErrors = observeBlockResyncStatus(
			ctx, garageClient, &cluster.Status, time.Now(), capacitylessGatewayNodeIDs(observedClusterStatus),
			blockErrorDetailsRequested(cluster))
		// Garage v2.6.0 can lose the wake-up that restarts a table sync after
		// every node acknowledged a new layout version, leaving the old version
		// Draining for up to 10 minutes; see garagecluster_table_sync_nudge.go.
		// Only a cluster that owns storage nudges; edge gateways and
		// management handles leave that to the storage owner.
		if garageClient != nil && cluster.HasStorageTier() {
			r.nudgeStalledTableSync(ctx, cluster, garageClient, observedHistory, observedClusterStatus,
				redundancyResponses.Workers, time.Now())
		}
	} else {
		clearBlockResyncStatus(&cluster.Status)
	}
	// MetadataHealthy (#604): per-node metadata worker failures, read from the
	// ListWorkers answer above. Informational; never gates Ready.
	applyMetadataHealthCondition(r.EventRecorder, cluster, redundancyResponses.Workers,
		observedClusterStatus, capacitylessGatewayNodeIDs(observedClusterStatus))
	// Full-redundancy verification (#474): computed into the in-memory status
	// so it rides the single status write below.
	redundancyBase := redundancyStatusSnapshot(cluster)
	redundancyActive := r.applyRedundancyStatus(ctx, cluster, garageClient, redundancyResponses)

	// Update phase based on readiness
	// Note: desiredReplicas is already computed above (from Spec.Replicas or from GarageNodes in Manual mode)

	phase := "Running"
	if readyReplicas == 0 {
		phase = "Pending"
	} else if readyReplicas < desiredReplicas {
		phase = "Degraded"
	}

	cluster.Status.Phase = phase
	cluster.Status.ObservedGeneration = cluster.Generation

	// Set ready condition
	readyStatus := metav1.ConditionTrue
	readyReason := "ClusterReady"
	readyMessage := "All replicas are ready"
	if readyReplicas < desiredReplicas {
		readyStatus = metav1.ConditionFalse
		readyReason = "NotAllReplicasReady"
		readyMessage = fmt.Sprintf("%d/%d replicas ready", readyReplicas, desiredReplicas)
	} else if topologyCondition := meta.FindStatusCondition(
		cluster.Status.Conditions,
		garagev1beta1.ConditionStorageTopologyReady,
	); topologyCondition != nil && topologyCondition.Status != metav1.ConditionTrue {
		readyStatus = metav1.ConditionFalse
		readyReason = "StorageTopologyNotReady"
		readyMessage = topologyCondition.Message
	} else if poolCondition := meta.FindStatusCondition(
		cluster.Status.Conditions,
		garagev1beta1.ConditionNodeLocalPoolsReady,
	); poolCondition != nil && poolCondition.Status != metav1.ConditionTrue {
		readyStatus = metav1.ConditionFalse
		readyReason = "NodeLocalPoolsNotReady"
		readyMessage = fmt.Sprintf("node-local pools are not ready: %s; see the NodeLocalPoolsReady condition and generated GarageNodes for detail", poolCondition.Reason)
	} else if rolloutCondition := meta.FindStatusCondition(
		cluster.Status.Conditions,
		garagev1beta1.ConditionStorageRolloutReady,
	); rolloutCondition != nil && rolloutCondition.Status != metav1.ConditionTrue {
		readyStatus = metav1.ConditionFalse
		readyReason = "StorageRolloutNotReady"
		readyMessage = rolloutCondition.Message
	} else if scaleDownCondition := meta.FindStatusCondition(
		cluster.Status.Conditions,
		garagev1beta1.ConditionStorageScaleDownBlocked,
	); scaleDownCondition != nil && scaleDownCondition.Status == metav1.ConditionTrue {
		readyStatus = metav1.ConditionFalse
		readyReason = "StorageScaleDownBlocked"
		readyMessage = scaleDownCondition.Message
	} else if cluster.Status.Health != nil && !cluster.Status.Health.Healthy {
		readyStatus = metav1.ConditionFalse
		readyReason = "LayoutNotReady"
		readyMessage = clusterHealthNotReadyMessage(cluster.Status.Health)
	}

	meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
		Type:               PhaseReady,
		Status:             readyStatus,
		Reason:             readyReason,
		Message:            readyMessage,
		ObservedGeneration: cluster.Generation,
	})

	// Detect operator-owned gateway GarageNodes that have lost their layout role
	// (status.inLayout == false). In a unified cluster the gateway tier runs as
	// per-node GarageNodes with a capacity:nil role; if that role is dropped the
	// node loses its locally replicated authentication records and signed requests
	// can fail with "No such key" (#209). Unified clusters read each gateway
	// GarageNode's status.inLayout; edge gateways own no GarageNodes, so their
	// running pods' self-reported node IDs are compared with the layout (#732).
	previousGatewayNodesNotInLayout := cluster.Status.GatewayNodesNotInLayout
	cluster.Status.GatewayNodesNotInLayout = nil
	if isEdgeGatewayWithLayoutTarget(cluster) {
		// #732: edge gateways own no GarageNodes, so compare the live gateway
		// pods' actual node IDs with the roles in the shared layout instead.
		missing, err := r.edgeGatewayPodsWithoutLayoutRole(ctx, cluster)
		if err != nil {
			// Unknown is not healthy: keep the last observation rather than
			// reporting every gateway as holding its role.
			log.V(1).Info("Could not compare edge gateway identities with the layout", "error", err)
			cluster.Status.GatewayNodesNotInLayout = previousGatewayNodesNotInLayout
		} else {
			cluster.Status.GatewayNodesNotInLayout = missing
		}
	} else if cluster.HasStorageTier() && cluster.HasGatewayTier() {
		gwNodes := &garagev1beta1.GarageNodeList{}
		if err := r.List(ctx, gwNodes,
			client.InNamespace(cluster.Namespace),
			client.MatchingLabels(map[string]string{
				labelCluster:      cluster.Name,
				labelTier:         tierGateway,
				labelAppManagedBy: managedByOperatorValue,
			}),
		); err != nil {
			log.V(1).Info("Failed to list gateway GarageNodes for layout-degraded check", "error", err)
			return r.updateStatus(ctx, cluster, PhaseUnknown, fmt.Errorf(
				"list gateway GarageNodes for status aggregation: %w", err,
			))
		} else {
			for i := range gwNodes.Items {
				n := &gwNodes.Items[i]
				if n.Spec.ClusterRef.Name != cluster.Name {
					continue
				}
				// Only judge nodes that have discovered their identity; a node
				// still coming up (no NodeID yet) hasn't had a chance to join.
				if n.Status.NodeID != "" && !n.Status.InLayout {
					cluster.Status.GatewayNodesNotInLayout = append(cluster.Status.GatewayNodesNotInLayout, n.Name)
				}
			}
		}
	}

	// Derive the actionable health conditions (QuorumAtRisk, RemoteClustersHealthy,
	// FederationConfigured, GatewayLayoutDegraded) + the one-line LayoutDiagnosis
	// from the populated status. Runs after Health + RemoteClusters are set above.
	setClusterHealthConditions(cluster, gnList.Items)

	// DiscoveryCompatible: Garage v2.3.0 and v2.4.0 panic at start when peer
	// discovery is configured. This covers what the admission warning cannot see
	// (digest-only images, per-node image overrides). Informational only.
	r.applyDiscoveryCompatibility(cluster, observedGarageVersions)

	// Layout role (#442): status.layoutWriter, LayoutWriter and, on a Follower,
	// AwaitingLayoutWriter. This is informational and never drives Ready.
	applyLayoutWriterRole(cluster)
	if cluster.IsLayoutFollower() && layoutSiteRoleInUse(cluster) {
		var liveParameters *garage.LayoutParameters
		liveParametersKnown := false
		if garageClient != nil && readyReplicas > 0 {
			if layout, layoutErr := garageClient.GetClusterLayout(ctx); layoutErr != nil {
				log.V(1).Info("Could not read the shared layout parameters for AwaitingLayoutWriter", "error", layoutErr)
			} else {
				liveParameters, liveParametersKnown = layout.Parameters, true
			}
		}
		previous, current := applyAwaitingLayoutWriter(
			cluster, computeLayoutWriterAwaiting(cluster, gnList.Items, liveParameters, liveParametersKnown))
		if current != "" && current != previous {
			awaitingCondition := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionAwaitingLayoutWriter)
			emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeNormal, "AwaitingLayoutWriter", "%s: %s",
				current, awaitingCondition.Message)
		}
	}

	// Web admin UI (Garage v2.6.0+): WebUIAvailable from every node's build
	// features, then the spec.admin.webUI Ingress/HTTPRoute and WebUIExposed.
	// Both are informational and never fail the status pass.
	if garageClient != nil && readyReplicas > 0 {
		infos, nodeErr, infoErr := garageClient.GetAllNodesBuildInfo(ctx)
		switch {
		case infoErr != nil:
			log.V(1).Info("Failed to read node build info for WebUIAvailable", "error", infoErr)
		case nodeErr != nil:
			log.V(1).Info("Some nodes did not report build info for WebUIAvailable", "error", nodeErr)
		}
		r.applyWebUIAvailability(cluster, infos)
	}
	webUIExternal := r.reconcileWebUIExposure(ctx, cluster)

	// Update endpoints using configured ports
	s3Port := getS3Port(cluster)
	rpcPort := getRPCPort(cluster)
	cluster.Status.Endpoints = &garagev1beta2.ClusterEndpoints{
		S3:    svcFQDN(cluster.Name, cluster.Namespace, s3Port, r.ClusterDomain),
		Admin: svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain),
		RPC:   svcFQDN(cluster.Name+"-headless", cluster.Namespace, rpcPort, r.ClusterDomain),
		WebUI: &garagev1beta2.WebUIEndpoints{
			InCluster: webUIInClusterURL(cluster, r.ClusterDomain),
			External:  webUIExternal,
		},
	}

	// The full controller-owned health/status projection is assembled above.
	// A GarageNode may concurrently advance the durable storage-drain CAS, and
	// rollout/factor-migration writers own adjacent transaction fields. Preserve
	// those fields and their conditions from the freshly fetched object on a
	// conflict instead of rewinding them with this reconcile's stale snapshot.
	// Skip the write when the projection equals the status this pass started
	// from. Every path below schedules its own requeue, so nothing depends on
	// the write. Connected remoteClusters refresh lastSeen on each pass, so a
	// federated cluster still writes whenever that timestamp moves.
	if !equality.Semantic.DeepEqual(persistedStatus, &cluster.Status) {
		if err := writeComputedClusterStatus(ctx, r.Client, cluster, redundancyBase); err != nil {
			return ctrl.Result{}, err
		}
	}

	// A ready workload without a successful live health observation is still
	// converging (or has lost Admin API access). Retry promptly even for edge
	// gateways: their normal five-minute interval otherwise turns Garage's brief
	// post-layout "Layout not ready" window into several minutes of empty or stale
	// status and can also delay recovery from credential or endpoint failures.
	if healthObservationExpected && readyReplicas > 0 && !healthReadSucceeded {
		return ctrl.Result{RequeueAfter: RequeueAfterUnhealthy}, nil
	}

	// Edge gateway clusters (clusterRef OR adminApiEndpoint) back off to 5m
	// regardless of health: a gateway shows "unavailable" by design (no data
	// stored locally), and the isUp drift check (isClusterRefGatewayConnected /
	// isExternalGatewayConnected) re-establishes dead connections within that
	// window. Without this, a storage-less gateway falls to the 10s unhealthy
	// requeue and re-runs the full O(storage×gateway) connect loop every 10s.
	// A running redundancy proof never backs off past redundancyActiveRequeue
	// (connectTo clusters never run one; the guard keeps that explicit).
	if cluster.HasGatewayTier() && cluster.Spec.ConnectTo != nil && !redundancyActive {
		return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
	}

	// Requeue faster when cluster is unhealthy to speed up recovery
	if cluster.Status.Health != nil && cluster.Status.Health.Status != healthStatusHealthy {
		return ctrl.Result{RequeueAfter: RequeueAfterUnhealthy}, nil
	}
	if redundancyActive {
		return ctrl.Result{RequeueAfter: redundancyActiveRequeue}, nil
	}

	return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
}

// writeComputedClusterStatus persists the status computed by this pass in a
// single write. On a conflict it re-fetches, keeps the fields other writers
// own (mergeComputedClusterStatus), and keeps a redundancy proof that another
// pass advanced since redundancyBase was taken (keepFreshRedundancyOnConflict).
func writeComputedClusterStatus(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	redundancyBase redundancySnapshot,
) error {
	desiredStatus := cluster.DeepCopy()
	apply := func() {
		fresh := redundancyStatusSnapshot(cluster)
		merged := mergeComputedClusterStatus(desiredStatus, cluster)
		cluster.Status = keepFreshRedundancyOnConflict(merged, redundancyBase, fresh)
	}
	return UpdateStatusWithRetry(ctx, c, cluster, apply)
}

func mergeComputedClusterStatus(
	desired *garagev1beta2.GarageCluster,
	fresh *garagev1beta2.GarageCluster,
) garagev1beta2.GarageClusterStatus {
	merged := desired.DeepCopy().Status
	freshStatus := fresh.DeepCopy().Status
	merged.StorageDrain = freshStatus.StorageDrain
	merged.StorageRollout = freshStatus.StorageRollout
	merged.FactorMigration = freshStatus.FactorMigration
	merged.AutoModePVCHandoffs = freshStatus.AutoModePVCHandoffs

	protectedConditions := map[string]struct{}{
		garagev1beta1.ConditionStorageDrainReady:   {},
		garagev1beta1.ConditionStorageRolloutReady: {},
	}
	conditions := make([]metav1.Condition, 0, len(merged.Conditions)+2)
	for i := range merged.Conditions {
		if _, protected := protectedConditions[merged.Conditions[i].Type]; !protected {
			conditions = append(conditions, merged.Conditions[i])
		}
	}
	for i := range freshStatus.Conditions {
		if _, protected := protectedConditions[freshStatus.Conditions[i].Type]; protected {
			conditions = append(conditions, freshStatus.Conditions[i])
		}
	}
	merged.Conditions = conditions
	return merged
}
