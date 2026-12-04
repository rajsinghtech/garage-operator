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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

// garageNodeDrainSuspendedBy names the suspension that freezes this node's
// layout reconciliation, or returns "" when none applies. It mirrors the
// maintenance gate in Reconcile so drain preparation (which removes the
// node's Garage role) honors the same contract (#696).
func garageNodeDrainSuspendedBy(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) string {
	if node == nil {
		return ""
	}
	if node.Spec.Maintenance != nil && node.Spec.Maintenance.Suspended {
		return "spec.maintenance.suspended is true"
	}
	if cluster != nil && cluster.Spec.Maintenance != nil && cluster.Spec.Maintenance.Suspended {
		return "the parent GarageCluster spec.maintenance.suspended is true"
	}
	if op, ok := node.Annotations[garagev1beta1.AnnotationOperatorSuspended]; ok {
		return fmt.Sprintf("operation %q has suspended this node", op)
	}
	return ""
}

// refreshDrainingGarageNodeObservation keeps the observed status of a
// drain-requested GarageNode truthful (#696): status.inLayout, status.connected
// (plus lastSeen) and status.observedPodUid. It deliberately never writes
// status.observedGeneration: the drain branch of Reconcile does not apply the
// node's spec (the StatefulSet is frozen while a storage drain is active), so
// claiming the current generation was observed would be a lie.
//
// The drain branch returns before updateStatusFromGarage, the only other
// writer of these fields, so without this refresh they keep whatever values
// they had when the drain started or when spec.maintenance.suspended froze the
// node. Two gates read them:
//
//   - garageNodeExemptFromAdminAndRolloutProof reads status.inLayout. A
//     role-less Garage node stops storing the full-copy admin_token table
//     (upstream src/table/sync.rs:107; TableFullReplication write sets are
//     every node of every active layout version,
//     src/table/replication/fullcopy.rs:113-118) and checks bearer tokens only
//     against its local copy (src/api/admin/api_server.rs:297-300), so it can
//     never pass the operator Admin token proof. A stale true deadlocked
//     OperatorAdminTokenReady, StorageRolloutReady and DrainPrepared.
//   - liveManagedGarageNodePodUID (the storage-drain peer assessment) reads
//     status.observedPodUid and status.connected to map the drain target's
//     Garage identity to its exact live Pod. A stale Pod UID left the drain
//     target itself "unverified" and blocked the drain. That gate also
//     required observedGeneration == generation, which a drain-requested node
//     can never satisfy once its spec changed after the drain or a suspension
//     began; it now relies on the identity-proven Pod UID for such nodes.
//
// Evidence sources, all Garage v2.6.0:
//
//   - inLayout: GetClusterLayout through the cluster Admin endpoint, never the
//     draining Pod. Its roles list holds only the current committed version;
//     staged changes are reported separately (src/api/admin/layout.rs:29-71),
//     so a staged-but-unapplied removal still reads as in-layout.
//   - connected: GetClusterStatus through the same endpoint. Its node list is
//     every peer the serving node knows, with or without a role, each with
//     is_up (src/api/admin/cluster.rs:28-46).
//   - observedPodUid: the exact owned Pod's own GetNodeInfo(self) answer,
//     which is garage.system.id of the process that served it
//     (src/api/admin/node.rs:17-32), obtained by discoverNodeIdentityDirect,
//     which re-reads the Pod and requires the same UID and IP afterwards. It
//     is recorded only when that identity equals the node's durable ID, the
//     same proof updateStatusFromGarage uses. A lost source whose slot now runs
//     a replacement identity is therefore never mapped to the replacement Pod.
//
// Read errors are logged and ignored per field: the next reconcile retries and
// the field keeps its prior value.
func (r *GarageNodeReconciler) refreshDrainingGarageNodeObservation(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return nil
	}
	if node.Annotations[garagev1beta1.AnnotationDrain] != annotationTrue {
		return nil
	}
	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil || nodeID == "" {
		return nil
	}
	nodeID = canonicalGarageNodeID(nodeID)
	log := logf.FromContext(ctx)

	var (
		haveLayout, inLayout bool
		layoutVersion        int64
		haveStatus, up       bool
		observedPodUID       string
	)
	// lostSourceGarageClient is the cluster Admin client (the shared Service,
	// which already excludes draining Pods); its getter is the test seam.
	if garageClient, clientErr := r.lostSourceGarageClient(ctx, cluster); clientErr != nil {
		log.V(1).Info("Draining GarageNode observation: no cluster Admin client", "error", clientErr)
	} else {
		if layout, layoutErr := garageClient.GetClusterLayout(ctx); layoutErr != nil {
			log.V(1).Info("Draining GarageNode observation: layout read failed", "error", layoutErr)
		} else {
			haveLayout = true
			layoutVersion = int64(layout.Version)
			for i := range layout.Roles {
				if canonicalGarageNodeID(layout.Roles[i].ID) == nodeID {
					inLayout = true
					break
				}
			}
		}
		if status, statusErr := garageClient.GetClusterStatus(ctx); statusErr != nil {
			log.V(1).Info("Draining GarageNode observation: cluster status read failed", "error", statusErr)
		} else {
			haveStatus = true
			for i := range status.Nodes {
				if canonicalGarageNodeID(status.Nodes[i].ID) == nodeID {
					up = status.Nodes[i].IsUp
					break
				}
			}
		}
	}
	if identity, identityErr := r.discoverNodeIdentityDirect(ctx, node, cluster); identityErr != nil {
		log.V(1).Info("Draining GarageNode observation: exact Pod identity unavailable", "error", identityErr)
	} else if identity != nil && canonicalGarageNodeID(identity.nodeID) == nodeID && identity.podUID != "" {
		observedPodUID = string(identity.podUID)
	}

	changed := (haveLayout && node.Status.InLayout != inLayout) ||
		(haveStatus && node.Status.Connected != up) ||
		(observedPodUID != "" && node.Status.ObservedPodUID != observedPodUID)
	if !changed {
		return nil
	}
	now := metav1.Now()
	apply := func() {
		if haveLayout {
			node.Status.InLayout = inLayout
			if inLayout {
				node.Status.LayoutVersion = layoutVersion
			}
		}
		if haveStatus {
			node.Status.Connected = up
			if up {
				seen := now
				node.Status.LastSeen = &seen
			}
		}
		if observedPodUID != "" {
			node.Status.ObservedPodUID = observedPodUID
		}
	}
	apply()
	log.V(1).Info("Refreshed draining GarageNode observation",
		"nodeID", shortID(nodeID), "inLayout", node.Status.InLayout, "connected", node.Status.Connected,
		"observedPodUID", node.Status.ObservedPodUID)
	return UpdateStatusWithRetry(ctx, r.Client, node, apply)
}
