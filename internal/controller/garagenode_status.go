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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func (r *GarageNodeReconciler) updateStatus(ctx context.Context, node *garagev1beta1.GarageNode, phase string, err error) (ctrl.Result, error) {
	observedGeneration := node.Generation
	apply := func() {
		node.Status.Phase = phase
		if err == nil {
			node.Status.ObservedGeneration = observedGeneration
			return
		}
		meta.SetStatusCondition(&node.Status.Conditions, metav1.Condition{
			Type:               PhaseReady,
			Status:             metav1.ConditionFalse,
			Reason:             garagev1beta1.ReasonReconcileFailed,
			Message:            err.Error(),
			ObservedGeneration: observedGeneration,
		})
	}
	apply()

	if statusErr := UpdateStatusWithRetry(ctx, r.Client, node, apply); statusErr != nil {
		return ctrl.Result{}, statusErr
	}

	if err != nil {
		return ctrl.Result{RequeueAfter: RequeueAfterError}, nil
	}
	// Still requeue: the only nil-error caller is the identity-less branch of
	// updateStatusFromGarage, which cannot make progress until another actor
	// moves, and no longer self-wakes via its own status write.
	return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
}

func (r *GarageNodeReconciler) updateStatusFromGarage(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	garageClient *garage.Client,
) (ctrl.Result, error) {
	if node.Status.NodeID == "" {
		return r.updateStatus(ctx, node, "Pending", nil)
	}

	// A parent-controlled storage rollout may replace a pod without
	// changing the GarageNode generation. Rediscover the identity directly from
	// the current pod and record its UID only after it agrees with the reconciled
	// node ID. The parent uses this handshake to distinguish fresh evidence from
	// the previous pod's still-cached Connected/InLayout status. Every internally
	// managed GarageNode participates: node-local-pool members use their DaemonSet pod,
	// while PVC, SMB, and unified gateway members use their owned StatefulSet pod.
	observedPodUID := ""
	var buildInfo *garage.NodeBuildInfo
	if node.Spec.External == nil {
		var pod *corev1.Pod
		var err error
		if isNodeLocalPoolBacked(node) {
			pod, err = r.daemonSetPodForNode(ctx, node, cluster)
		} else {
			pod, err = r.statefulSetPodForNode(ctx, node)
		}
		if err != nil {
			return r.updateStatus(ctx, node, PhasePending, fmt.Errorf("waiting to observe current managed pod: %w", err))
		}
		// Probe this exact Pod's Admin API; matching its IP against the shared
		// peer list is insufficient because a replacement identity may reuse
		// the old process's Pod IP.
		identity, err := r.discoverNodeIdentityDirect(ctx, node, cluster)
		if err != nil {
			return r.updateStatus(ctx, node, PhasePending, fmt.Errorf("waiting to verify Garage identity directly from managed pod %s: %w", pod.Name, err))
		}
		liveNodeID := identity.nodeID
		if identity.podUID != pod.UID {
			return r.updateStatus(ctx, node, PhasePending, fmt.Errorf("managed pod %s changed UID during direct identity verification", pod.Name))
		}
		liveNodeID = canonicalGarageNodeID(liveNodeID)
		if liveNodeID != canonicalGarageNodeID(node.Status.NodeID) {
			if err := r.invalidateManagedGarageNodeIdentityObservation(ctx, node); err != nil {
				return ctrl.Result{}, fmt.Errorf("invalidating stale managed-pod identity evidence: %w", err)
			}
			return r.updateStatus(ctx, node, PhasePending, fmt.Errorf(
				"managed pod %s reports Garage identity %s while status still tracks %s",
				pod.Name, shortID(liveNodeID), shortID(node.Status.NodeID),
			))
		}
		observedPodUID = string(pod.UID)
		if identity.dbEngine != "" || len(identity.garageFeatures) > 0 {
			buildInfo = &garage.NodeBuildInfo{
				NodeID:         liveNodeID,
				DBEngine:       identity.dbEngine,
				GarageFeatures: append([]string(nil), identity.garageFeatures...),
			}
		}
	}

	status, err := garageClient.GetClusterStatus(ctx)
	if err != nil {
		return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("failed to get cluster status: %w", err))
	}

	var nodeInfo *garage.NodeInfo
	for i := range status.Nodes {
		if canonicalGarageNodeID(status.Nodes[i].ID) == canonicalGarageNodeID(node.Status.NodeID) {
			nodeInfo = &status.Nodes[i]
			break
		}
	}

	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("failed to get cluster layout: %w", err))
	}

	var layoutRole *garage.LayoutRole
	for i := range layout.Roles {
		if canonicalGarageNodeID(layout.Roles[i].ID) == canonicalGarageNodeID(node.Status.NodeID) {
			layoutRole = &layout.Roles[i]
			break
		}
	}

	inLayout := layoutRole != nil
	connected := nodeInfo != nil && nodeInfo.IsUp
	if buildInfo == nil && connected {
		if info, infoErr := garageClient.GetNodeBuildInfo(ctx, canonicalGarageNodeID(node.Status.NodeID)); infoErr == nil {
			buildInfo = info
		} else {
			logf.FromContext(ctx).V(1).Info("Failed to get node build info", "nodeID", shortID(node.Status.NodeID), "error", infoErr)
		}
	}
	conditionStatus := metav1.ConditionTrue
	reason := "NodeReady"
	message := "Node is ready and in layout"

	if !inLayout {
		conditionStatus = metav1.ConditionFalse
		reason = "NotInLayout"
		message = "Node is not yet in the cluster layout"
	} else if !connected {
		conditionStatus = metav1.ConditionFalse
		reason = "NodeDisconnected"
		message = "Node is in layout but its identity is not currently connected"
	}
	readyCondition := metav1.Condition{
		Type:               PhaseReady,
		Status:             conditionStatus,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: node.Generation,
	}

	// Capture values computed from this exact reconcile. If a concurrent spec or
	// status write causes a conflict, UpdateStatusWithRetry re-fetches the object;
	// this closure reapplies the Pod-identity handshake instead of silently
	// succeeding with the freshly fetched (stale) status.
	observedGeneration := node.Generation
	nodeID := canonicalGarageNodeID(node.Status.NodeID)
	zone := node.Status.Zone
	if layoutRole != nil && layoutRole.Zone != "" {
		zone = layoutRole.Zone
	}
	adminEndpoint := node.Status.ClusterAdminEndpoint
	var adminTokenRef *corev1.SecretKeySelector
	if node.Status.ClusterAdminTokenSecretRef != nil {
		copy := *node.Status.ClusterAdminTokenSecretRef
		adminTokenRef = &copy
	}
	var lastSeen *metav1.Time
	if connected {
		now := metav1.Now()
		lastSeen = &now
	}
	apply := func() {
		node.Status.NodeID = nodeID
		node.Status.Zone = zone
		node.Status.ClusterAdminEndpoint = adminEndpoint
		node.Status.ClusterAdminTokenSecretRef = adminTokenRef
		node.Status.Phase = PhaseReady
		node.Status.ObservedGeneration = observedGeneration
		node.Status.InLayout = inLayout
		if layoutRole != nil {
			node.Status.LayoutVersion = int64(layout.Version)
		}
		node.Status.Connected = connected
		applyGarageNodeObservations(&node.Status, nodeInfo, layoutRole)
		applyGarageNodeBuildInfo(&node.Status, buildInfo)
		if lastSeen != nil {
			copy := *lastSeen
			node.Status.LastSeen = &copy
		}
		if observedPodUID != "" {
			node.Status.ObservedPodUID = observedPodUID
		}
		condition := readyCondition
		condition.ObservedGeneration = observedGeneration
		meta.SetStatusCondition(&node.Status.Conditions, condition)
	}
	apply()
	markGarageNodeObservationWritten(ctx)

	if err := UpdateStatusWithRetry(ctx, r.Client, node, apply); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
}

func applyGarageNodeObservations(status *garagev1beta1.GarageNodeStatus, nodeInfo *garage.NodeInfo, layoutRole *garage.LayoutRole) {
	if status == nil {
		return
	}
	status.Address = ""
	status.Hostname = ""
	status.Version = ""
	status.DBEngine = ""
	status.GarageFeatures = nil
	status.Tags = nil
	status.DataPartition = nil
	status.MetadataPartition = nil
	status.Partitions = 0

	if nodeInfo != nil {
		if nodeInfo.Address != nil {
			status.Address = *nodeInfo.Address
		}
		if nodeInfo.Hostname != nil {
			status.Hostname = *nodeInfo.Hostname
		}
		if nodeInfo.GarageVersion != nil {
			status.Version = *nodeInfo.GarageVersion
		}
		status.DataPartition = garageDiskPartitionStatus(nodeInfo.DataPartition)
		status.MetadataPartition = garageDiskPartitionStatus(nodeInfo.MetadataPartition)
	}
	if layoutRole != nil {
		status.Tags = append([]string(nil), layoutRole.Tags...)
		if layoutRole.StoredPartitions != nil && *layoutRole.StoredPartitions <= uint64(^uint(0)>>1) {
			status.Partitions = int(*layoutRole.StoredPartitions)
		}
	}
}

func applyGarageNodeBuildInfo(status *garagev1beta1.GarageNodeStatus, buildInfo *garage.NodeBuildInfo) {
	if status == nil || buildInfo == nil {
		return
	}
	if buildInfo.DBEngine != "" {
		status.DBEngine = buildInfo.DBEngine
	}
	if len(buildInfo.GarageFeatures) > 0 {
		status.GarageFeatures = append([]string(nil), buildInfo.GarageFeatures...)
	}
	if status.Version == "" && buildInfo.GarageVersion != "" {
		status.Version = buildInfo.GarageVersion
	}
}

func garageDiskPartitionStatus(free *garage.FreeSpaceResp) *garagev1beta1.DiskPartitionStatus {
	if free == nil {
		return nil
	}
	available := resource.MustParse(fmt.Sprintf("%d", free.Available))
	total := resource.MustParse(fmt.Sprintf("%d", free.Total))
	usedPercent := int32(0)
	if free.Total > 0 && free.Available < free.Total {
		usedPercent = int32(float64(free.Total-free.Available) * 100 / float64(free.Total))
	}
	return &garagev1beta1.DiskPartitionStatus{
		Available:   &available,
		Total:       &total,
		UsedPercent: usedPercent,
	}
}
