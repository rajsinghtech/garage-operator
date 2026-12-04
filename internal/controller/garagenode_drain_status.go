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

// refreshDrainingGarageNodeLayoutMembership keeps status.inLayout truthful for
// a drain-requested GarageNode (#696).
//
// The drain branch of Reconcile returns before updateStatusFromGarage, so
// without this refresh status.inLayout keeps whatever value it had when drain
// started, or when spec.maintenance.suspended froze the node. The #544
// exemption (garageNodeExemptFromAdminAndRolloutProof) relies on that field: a
// drain-requested node whose role is gone must leave the operator Admin token
// proof and the storage rollout member set. A role-less Garage node stops
// storing the full-copy admin_token table (upstream src/table/sync.rs:107,
// TableFullReplication write sets are every node of every active layout
// version, src/table/replication/fullcopy.rs:113-118) and checks bearer tokens
// only against its local copy (src/api/admin/api_server.rs:297-300), so it
// answers 403 "Invalid bearer token" and can never pass that proof. Keeping a
// stale true there deadlocks OperatorAdminTokenReady, StorageRolloutReady,
// and the node's own DrainPrepared.
//
// The read goes through the cluster Admin endpoint, never the draining Pod
// (which is excluded from the API Service and may already be role-less).
// GetClusterLayout's roles list contains only the current committed layout
// version; staged changes are reported separately (upstream
// src/api/admin/layout.rs:29-71, Garage v2.6.0). A staged-but-unapplied removal
// therefore still reads as in-layout. Garage read errors are logged and
// ignored: the next reconcile retries, and the field stays at its prior value.
func (r *GarageNodeReconciler) refreshDrainingGarageNodeLayoutMembership(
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
	log := logf.FromContext(ctx)
	// lostSourceGarageClient is the cluster Admin client (the shared Service,
	// which already excludes draining Pods); its getter is the test seam.
	garageClient, err := r.lostSourceGarageClient(ctx, cluster)
	if err != nil {
		log.V(1).Info("Skipping draining GarageNode layout-membership refresh: no cluster Admin client", "error", err)
		return nil
	}
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		log.V(1).Info("Skipping draining GarageNode layout-membership refresh: layout read failed", "error", err)
		return nil
	}
	inLayout := false
	for i := range layout.Roles {
		if canonicalGarageNodeID(layout.Roles[i].ID) == canonicalGarageNodeID(nodeID) {
			inLayout = true
			break
		}
	}
	if node.Status.InLayout == inLayout {
		return nil
	}
	layoutVersion := int64(layout.Version)
	apply := func() {
		node.Status.InLayout = inLayout
		if inLayout {
			node.Status.LayoutVersion = layoutVersion
		}
	}
	apply()
	log.Info("Refreshed draining GarageNode layout membership from the committed Garage layout",
		"nodeID", shortID(nodeID), "inLayout", inLayout, "layoutVersion", layoutVersion)
	return UpdateStatusWithRetry(ctx, r.Client, node, apply)
}
