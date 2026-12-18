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
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Annotation keys for operational commands
const (
	AnnotationConnectNodes     = "garage.rajsingh.info/connect-nodes"
	connectNodesRequestTimeout = 5 * time.Second
)

// processConnectNodesAnnotation executes the explicit RPC-only recovery request
// and removes it only after every valid entry has been sent successfully. It is
// intentionally separate from the other operational annotations so safety
// waits can admit this non-layout repair without admitting layout mutations.
func (r *GarageClusterReconciler) processConnectNodesAnnotation(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) error {
	if cluster == nil || cluster.Annotations == nil {
		return nil
	}
	connections, ok := cluster.Annotations[AnnotationConnectNodes]
	if !ok || connections == "" {
		return nil
	}
	log := logf.FromContext(ctx)
	connectionCount := connectNodesAnnotationEntryCount(connections)
	log.Info("Observed connect-nodes annotation",
		"cluster", cluster.Name, "namespace", cluster.Namespace, "connectionCount", connectionCount)
	log.Info("Acting on connect-nodes annotation",
		"cluster", cluster.Name, "namespace", cluster.Namespace, "connectionCount", connectionCount)
	if err := r.handleConnectNodes(ctx, cluster, connections); err != nil {
		log.Error(err,
			"Connect-nodes annotation rejected or could not be honored; retaining it for retry",
			"cluster", cluster.Name, "namespace", cluster.Namespace, "connectionCount", connectionCount)
		return err
	}

	delete(cluster.Annotations, AnnotationConnectNodes)
	if err := r.Update(ctx, cluster); err != nil {
		log.Error(err,
			"Connect-nodes annotation was acted on but could not be acknowledged; retaining it for retry",
			"cluster", cluster.Name, "namespace", cluster.Namespace, "connectionCount", connectionCount)
		return fmt.Errorf("removing connect-nodes annotation after successful processing: %w", err)
	}
	log.Info("Processed and removed connect-nodes annotation",
		"cluster", cluster.Name, "namespace", cluster.Namespace, "connectionCount", connectionCount)
	return nil
}

func connectNodesAnnotationEntryCount(connections string) int {
	count := 0
	for _, connection := range strings.Split(connections, ",") {
		if strings.TrimSpace(connection) != "" {
			count++
		}
	}
	return count
}

// tryProcessConnectNodesAnnotationDuringGuard admits only the explicit
// ConnectClusterNodes repair while a layout/workload safety guard is waiting.
// A failed attempt leaves the annotation intact and the guard's bounded
// requeue supplies the retry cadence; it must not turn an RPC repair failure
// into a second layout mutation path.
func (r *GarageClusterReconciler) tryProcessConnectNodesAnnotationDuringGuard(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) {
	if cluster == nil || cluster.Annotations == nil || cluster.Annotations[AnnotationConnectNodes] == "" {
		return
	}
	if err := r.processConnectNodesAnnotation(ctx, cluster); err != nil {
		logf.FromContext(ctx).V(1).Info(
			"Connect-nodes annotation could not be processed while the layout guard is active; retaining it for retry",
			"error", err,
		)
	}
}

// handleOperationalAnnotations processes annotations that trigger operational commands.
// These annotations are removed after processing to prevent re-execution.
func (r *GarageClusterReconciler) handleOperationalAnnotations(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	if cluster.Annotations == nil {
		return nil
	}

	// Handle connect-nodes annotation: "nodeId@addr:port,nodeId2@addr2:port2,..."
	if err := r.processConnectNodesAnnotation(ctx, cluster); err != nil {
		return err
	}

	log := logf.FromContext(ctx)

	// Build a Garage client if any API-calling annotations are set.
	needsClient := cluster.Annotations[garagev1beta1.AnnotationTriggerSnapshot] != "" ||
		cluster.Annotations[garagev1beta1.AnnotationTriggerRepair] != "" ||
		cluster.Annotations[garagev1beta1.AnnotationScrubCommand] != "" ||
		cluster.Annotations[garagev1beta1.AnnotationRevertLayout] != "" ||
		cluster.Annotations[garagev1beta1.AnnotationRetryBlockResync] != "" ||
		cluster.Annotations[garagev1beta1.AnnotationPurgeBlocks] != ""

	var garageClient *garage.Client
	if needsClient {
		adminToken, err := r.getAdminToken(ctx, cluster)
		if err != nil {
			return fmt.Errorf("admin token required for operational annotation: %w", err)
		}
		if adminToken == "" {
			return fmt.Errorf("admin token required for operational annotation")
		}
		adminPort := getAdminPort(cluster)
		adminEndpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain)
		garageClient = garage.NewClient(adminEndpoint, adminToken)
	}

	// recordOp updates status.lastOperation with the result of a triggered operation.
	// On failure the annotation is kept (caller returns the error to trigger a retry).
	// Uses UpdateStatusWithRetry so conflicts are retried and ResourceVersion stays current.
	recordOp := func(opType string, opErr error) {
		now := metav1.Now()
		apply := func() {
			cluster.Status.LastOperation = &garagev1beta2.LastOperationStatus{
				Type:        opType,
				TriggeredAt: &now,
				Succeeded:   opErr == nil,
			}
			if opErr != nil {
				cluster.Status.LastOperation.Error = opErr.Error()
			}
		}
		apply()
		if err := UpdateStatusWithRetry(ctx, r.Client, cluster, apply); err != nil {
			log.Error(err, "Failed to update lastOperation status")
		}
	}

	var toDelete []string

	// trigger-snapshot: triggers metadata snapshot on all nodes. Value must be "true".
	if v, ok := cluster.Annotations[garagev1beta1.AnnotationTriggerSnapshot]; ok {
		if v != annotationTrue {
			recordOp("Snapshot", fmt.Errorf("invalid value %q (expected %q)", v, annotationTrue))
		} else if err := garageClient.CreateMetadataSnapshot(ctx, "*"); err != nil {
			recordOp("Snapshot", err)
			return fmt.Errorf("trigger-snapshot failed: %w", err)
		} else {
			log.Info("Metadata snapshot triggered on all nodes")
			recordOp("Snapshot", nil)
		}
		toDelete = append(toDelete, garagev1beta1.AnnotationTriggerSnapshot)
	}

	// trigger-repair: triggers a repair operation on all nodes.
	// Valid values: Tables, Blocks, Versions, MultipartUploads, BlockRefs, BlockRc,
	// Rebalance, Aliases. "Scrub" is rejected — use scrub-command.
	// ClearResyncQueue first appeared in Garage v2.1, while this operator's
	// supported floor is v2.0; use retry-block-resync instead.
	if repairType, ok := cluster.Annotations[garagev1beta1.AnnotationTriggerRepair]; ok {
		if repairType == garagev1beta1.RepairTypeScrub {
			recordOp("Repair:Scrub", fmt.Errorf("use scrub-command annotation instead"))
		} else if !validRepairTypes[repairType] {
			recordOp("Repair:"+repairType, fmt.Errorf("invalid repair type %q", repairType))
		} else if err := garageClient.LaunchRepair(ctx, "*", repairType); err != nil {
			recordOp("Repair:"+repairType, err)
			return fmt.Errorf("trigger-repair failed: %w", err)
		} else {
			log.Info("Repair operation launched on all nodes", "repairType", repairType)
			recordOp("Repair:"+repairType, nil)
		}
		toDelete = append(toDelete, garagev1beta1.AnnotationTriggerRepair)
	}

	// scrub-command: controls the scrub worker on all nodes.
	// Valid values: start, pause, resume, cancel.
	if cmd, ok := cluster.Annotations[garagev1beta1.AnnotationScrubCommand]; ok {
		if !validScrubCommands[cmd] {
			recordOp("Scrub:"+cmd, fmt.Errorf("invalid scrub command %q", cmd))
		} else if err := garageClient.LaunchScrubCommand(ctx, "*", cmd); err != nil {
			recordOp("Scrub:"+cmd, err)
			return fmt.Errorf("scrub-command failed: %w", err)
		} else {
			log.Info("Scrub command sent to all nodes", "command", cmd)
			recordOp("Scrub:"+cmd, nil)
		}
		toDelete = append(toDelete, garagev1beta1.AnnotationScrubCommand)
	}

	// revert-layout: discards staged layout changes. Value must be "true".
	// Note: this only reverts the staging area — it does not undo an already-applied layout version.
	if v, ok := cluster.Annotations[garagev1beta1.AnnotationRevertLayout]; ok {
		if v != annotationTrue {
			recordOp("RevertLayout", fmt.Errorf("invalid value %q (expected %q)", v, annotationTrue))
		} else if err := runResolvedLayoutAdministrativeMutation(
			ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster,
			func() error { return garageClient.RevertClusterLayout(ctx) },
		); err != nil {
			if stderrors.Is(err, errLayoutMutationBusy) {
				log.V(1).Info("Waiting to revert staged layout behind another layout writer", "reason", err.Error())
				return err
			}
			recordOp("RevertLayout", err)
			return fmt.Errorf("revert-layout failed: %w", err)
		} else {
			log.Info("Staged layout changes reverted")
			recordOp("RevertLayout", nil)
		}
		toDelete = append(toDelete, garagev1beta1.AnnotationRevertLayout)
	}

	// retry-block-resync: clears resync backoff so blocks are retried immediately.
	// Value: "true" to retry all errored blocks, or comma-separated 64-hex-char block hashes.
	if v, ok := cluster.Annotations[garagev1beta1.AnnotationRetryBlockResync]; ok {
		var retryErr error
		var retryCount uint64
		if v == annotationTrue {
			result, err := garageClient.RetryBlockResync(ctx, "*", true, nil)
			if err != nil {
				retryErr = err
			} else {
				retryCount = result.Count
			}
		} else {
			hashes := splitTrimmed(v)
			if len(hashes) == 0 {
				retryErr = fmt.Errorf("invalid value: must be %q or comma-separated block hashes", annotationTrue)
			} else {
				// Retrying by hash lists every block error first to find the
				// nodes that hold them; skip while that listing backs off
				// after a timeout (#604). The annotation stays for a retry.
				key := adminCallBackoffKey(garageClient, adminOperationListBlockErrors)
				if wait := garageAdminBackoff.wait(key); wait > 0 {
					retryErr = fmt.Errorf("%w (ListBlockErrors, retry in %s)", errAdminCallBackingOff, wait.Round(time.Second))
				} else {
					result, err := garageClient.RetryBlockResync(ctx, "*", false, hashes)
					switch {
					case err == nil:
						garageAdminBackoff.observe(key, nil, nil)
						retryCount = result.Count
					case stderrors.Is(err, garage.ErrListingBlockErrors):
						garageAdminBackoff.observe(key, err, nil)
						retryErr = err
					default:
						retryErr = err
					}
				}
			}
		}
		if retryErr != nil {
			recordOp("RetryBlockResync", retryErr)
			return fmt.Errorf("retry-block-resync failed: %w", retryErr)
		}
		log.Info("Block resync retry triggered", "count", retryCount)
		recordOp(fmt.Sprintf("RetryBlockResync:%d", retryCount), nil)
		toDelete = append(toDelete, garagev1beta1.AnnotationRetryBlockResync)
	}

	// purge-blocks: permanently deletes all S3 objects referencing the given blocks.
	// Value: comma-separated 64-hex-char block hashes. WARNING: irreversible data loss.
	if v, ok := cluster.Annotations[garagev1beta1.AnnotationPurgeBlocks]; ok {
		hashes := splitTrimmed(v)
		if len(hashes) == 0 {
			recordOp("PurgeBlocks", fmt.Errorf("invalid value: must be comma-separated block hashes"))
		} else {
			log.Info("Purging blocks — THIS IS IRREVERSIBLE", "count", len(hashes))
			result, err := garageClient.PurgeBlocks(ctx, "*", hashes)
			if err != nil {
				recordOp("PurgeBlocks", err)
				return fmt.Errorf("purge-blocks failed: %w", err)
			}
			log.Info("Blocks purged",
				"blocksPurged", result.BlocksPurged,
				"objectsDeleted", result.ObjectsDeleted,
				"versionsDeleted", result.VersionsDeleted,
			)
			recordOp(fmt.Sprintf("PurgeBlocks:%d-objects", result.ObjectsDeleted), nil)
		}
		toDelete = append(toDelete, garagev1beta1.AnnotationPurgeBlocks)
	}

	for _, k := range toDelete {
		delete(cluster.Annotations, k)
	}
	if len(toDelete) > 0 {
		return r.Update(ctx, cluster)
	}
	return nil
}

// reconcileWorkers applies spec.workers settings to all nodes via SetWorkerVariable.
// Called on every reconcile; idempotent — Garage persists variables to disk so
// re-setting the same value is a no-op in effect.
func (r *GarageClusterReconciler) reconcileWorkers(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	if cluster.Spec.Workers == nil {
		return nil
	}
	adminToken, err := r.getAdminToken(ctx, cluster)
	if err != nil {
		return fmt.Errorf("admin token required for worker variable reconciliation: %w", err)
	}
	if adminToken == "" {
		return fmt.Errorf("admin token required for worker variable reconciliation")
	}
	adminPort := getAdminPort(cluster)
	adminEndpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain)
	c := garage.NewClient(adminEndpoint, adminToken)
	return applyClusterWorkerVariables(ctx, cluster, c)
}

func applyClusterWorkerVariables(ctx context.Context, cluster *garagev1beta2.GarageCluster, c *garage.Client) error {
	w := cluster.Spec.Workers
	if w == nil {
		return nil
	}
	disableScrub := cluster.Spec.Blocks != nil && cluster.Spec.Blocks.DisableScrub
	type workerVar struct {
		name  string
		value *int32
	}
	vars := []workerVar{
		{"scrub-tranquility", w.ScrubTranquility},
		{"resync-worker-count", w.ResyncWorkerCount},
		{"resync-tranquility", w.ResyncTranquility},
	}
	for _, v := range vars {
		if v.value == nil {
			continue
		}
		// Garage only registers scrub-tranquility when disable_scrub is false
		// (src/block/manager.rs:223-229); calling SetWorkerVariable when scrub
		// is disabled fails with "variable does not exist"
		// (src/util/background/vars.rs:66-71) and would abort before applying
		// resync-worker-count and resync-tranquility.
		if v.name == "scrub-tranquility" && disableScrub {
			logf.FromContext(ctx).V(1).Info("Skipping scrub-tranquility worker variable because spec.blocks.disableScrub is true")
			continue
		}
		if err := c.SetWorkerVariable(ctx, "*", v.name, fmt.Sprintf("%d", *v.value)); err != nil {
			return fmt.Errorf("failed to set worker variable %q: %w", v.name, err)
		}
	}
	return nil
}

// handleConnectNodes connects the cluster to external nodes specified in the annotation.
// Format: "nodeId@addr:port,nodeId2@addr2:port2,..."
// This is useful for multi-cluster federation where node IDs are known.
func (r *GarageClusterReconciler) handleConnectNodes(ctx context.Context, cluster *garagev1beta2.GarageCluster, connections string) error {
	garageClient, err := r.connectNodesAdminClient(ctx, cluster)
	if err != nil {
		return err
	}
	return handleConnectNodesWithClient(ctx, garageClient, connections)
}

// connectNodesAdminClient resolves the safest currently usable Admin endpoint
// for an explicit RPC repair. A dynamic token is preferred when it is proven on
// the live Pod set; during a rollout, healthStatusGarageClient instead selects
// one reachable Pod with the immutable startup credential that Pod actually
// mounts. The Service endpoint remains a fallback for clusters with no
// discoverable running Pod yet.
func (r *GarageClusterReconciler) connectNodesAdminClient(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (*garage.Client, error) {
	adminPort := getAdminPort(cluster)
	if garageClient := r.healthStatusGarageClient(ctx, cluster, adminPort); garageClient != nil {
		return garageClient, nil
	}

	adminToken, err := r.getAdminToken(ctx, cluster)
	if err != nil || adminToken == "" {
		if err != nil {
			return nil, fmt.Errorf("admin token required for connect-nodes operation: %w", err)
		}
		return nil, fmt.Errorf("admin token required for connect-nodes operation")
	}
	adminEndpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, r.ClusterDomain)
	return garage.NewClient(adminEndpoint, adminToken), nil
}

func handleConnectNodesWithClient(ctx context.Context, garageClient *garage.Client, connections string) error {
	log := logf.FromContext(ctx)
	if garageClient == nil {
		return fmt.Errorf("admin client required for connect-nodes operation")
	}

	var firstErr error
	failureCount := 0

	// Parse comma-separated connection strings
	for _, conn := range strings.Split(connections, ",") {
		conn = strings.TrimSpace(conn)
		if conn == "" {
			continue
		}

		// Parse nodeId@addr:port format
		atIdx := strings.Index(conn, "@")
		if atIdx == -1 {
			log.Info("Skipping invalid connection string (missing @)", "connection", conn)
			continue
		}

		nodeID := conn[:atIdx]
		addr := conn[atIdx+1:]

		if nodeID == "" || addr == "" {
			log.Info("Skipping invalid connection string", "connection", conn)
			continue
		}

		// Node IDs are 64 hex chars (32-byte Ed25519 key). Reject malformed
		// annotation input before logging/slicing it or sending it to the API —
		// a value shorter than 16 chars would otherwise panic on the [:16] slice
		// below and crash-loop the reconcile (the annotation is only removed on
		// success, so the bad value would be re-read every reconcile).
		if len(nodeID) != 64 {
			log.Info("Skipping connect-nodes entry with invalid node ID length",
				"connection", conn, "nodeIdLength", len(nodeID), "expectedLength", 64)
			continue
		}
		if _, err := hex.DecodeString(nodeID); err != nil {
			log.Info("Skipping connect-nodes entry with non-hex node ID", "connection", conn)
			continue
		}

		log.Info("Connecting to external node", "nodeID", shortID(nodeID), "addr", addr)
		connectCtx, cancel := context.WithTimeout(ctx, connectNodesRequestTimeout)
		result, err := garageClient.ConnectNode(connectCtx, nodeID, addr)
		cancel()
		if err != nil {
			log.Error(err, "Failed to connect to node", "nodeID", shortID(nodeID), "addr", addr)
			failureCount++
			if firstErr == nil {
				firstErr = fmt.Errorf("node %s at %s: %w", shortID(nodeID), addr, err)
			}
			continue
		}

		if result != nil && result.Success {
			log.Info("Successfully connected to external node", "nodeID", shortID(nodeID), "addr", addr)
		} else {
			errMsg := connectErrUnknown
			if result != nil && result.Error != nil {
				errMsg = *result.Error
			}
			connectErr := fmt.Errorf("ConnectClusterNodes failed: %s", errMsg)
			log.Info("Connection to external node failed", "nodeID", shortID(nodeID), "addr", addr, "error", errMsg)
			failureCount++
			if firstErr == nil {
				firstErr = fmt.Errorf("node %s at %s: %w", shortID(nodeID), addr, connectErr)
			}
		}
	}

	if firstErr != nil {
		return fmt.Errorf("connect-nodes failed for %d connection(s): %w", failureCount, firstErr)
	}
	return nil
}

// handleSkipDeadNodes performs the explicitly requested cluster-wide Garage
// recovery operation. Upstream has no target list: every peer the serving node
// currently sees as down may be force-ACKed. allow-missing-data additionally
// force-syncs all lagging trackers, so administrators must assess the complete
// layout and not only the node that prompted recovery.
func (r *GarageClusterReconciler) handleSkipDeadNodes(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	garageClient, err := GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
	if err != nil {
		return fmt.Errorf("resolving Garage Admin client for explicit skip-dead-nodes recovery: %w", err)
	}

	allowMissingData := cluster.Annotations[garagev1beta1.AnnotationAllowMissingData] == annotationTrue
	return runResolvedExplicitDeadNodeRecoveryMutation(ctx, r.safetyReader(), r.layoutMutationCoordinator(), cluster, func() error {
		return skipDeadNodesAtCurrentVersion(ctx, garageClient, allowMissingData)
	})
}

// skipDeadNodesAtCurrentVersion runs ClusterLayoutSkipDeadNodes against the
// current layout version. Callers must hold layout exclusivity: the version is
// read here so a racing Stage/Apply cannot make skip target the wrong history
// version.
func skipDeadNodesAtCurrentVersion(ctx context.Context, garageClient *garage.Client, allowMissingData bool) error {
	log := logf.FromContext(ctx)
	layout, err := garageClient.GetClusterLayout(ctx)
	if err != nil {
		return fmt.Errorf("failed to get cluster layout: %w", err)
	}
	if allowMissingData {
		log.Info("Explicit allow-missing-data is set; Garage may force-sync every lagging tracker in this layout version")
	}
	result, err := garageClient.ClusterLayoutSkipDeadNodes(ctx, garage.SkipDeadNodesRequest{
		Version: layout.Version, AllowMissingData: allowMissingData,
	})
	if err != nil {
		// Only the single-live-version 400 is a no-op (Garage v2.6.0
		// src/api/admin/layout.rs:331-335). Any other 400, such as a version
		// the serving node does not hold as live (:337-346), must fail so the
		// one-shot annotation stays and the request is retried instead of being
		// reported as done.
		if garage.IsSingleLiveLayoutVersion(err) {
			log.Info("Skip-dead-nodes: no draining versions to process (single layout version)")
			return nil
		}
		return fmt.Errorf("failed to skip dead nodes: %w", err)
	}
	log.Info("Explicit cluster-wide skip-dead-nodes recovery completed",
		"ackUpdated", len(result.AckUpdated), "syncUpdated", len(result.SyncUpdated), "version", layout.Version)
	return nil
}
