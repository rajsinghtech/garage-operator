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
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// finalizeOrphanedTimeout caps the best-effort layout-removal call made when
// the parent GarageCluster CR has already vanished. We don't want a hung
// external admin API to deadlock GarageNode finalization, so cap aggressively.
const finalizeOrphanedTimeout = 5 * time.Second

const (
	garageNodeFinalizer               = "garagenode.garage.rajsingh.info/finalizer"
	managedPVCNodeUIDAnnotation       = "garage.rajsingh.info/garage-node-uid"
	managedPVCNonceAnnotation         = "garage.rajsingh.info/pvc-reservation-nonce"
	autoModePVCHandoffNonceAnnotation = "garage.rajsingh.info/auto-mode-pvc-handoff-nonce"
	managedPVCFinalizer               = "garagenode.garage.rajsingh.info/pvc-reservation"
	nodeValue                         = "node"
)

// errUnsafeLayoutRoleRemoval marks a finalization failure that must not consume
// the generic retry budget. Dropping the finalizer after five deterministic
// replication-constraint failures would delete the GarageNode CR while leaving
// its capacity-bearing role permanently orphaned in Garage's layout.
var errUnsafeLayoutRoleRemoval = stderrors.New("unsafe Garage layout role removal")

// errLayoutRoleDraining means Garage accepted a storage role removal but an
// older active layout version still depends on that node. The pod and
// GarageNode finalizer must remain until Garage's layout-history trackers no
// longer include the identity; stopping it earlier can interrupt the block
// synchronization that makes the new layout safe.
var errLayoutRoleDraining = stderrors.New("garage layout role is still draining")

// errManagedPodAbsent distinguishes a proven workload gap from an ambiguous
// read or ownership failure. Only a proven absence may use a previously
// observed Garage identity without a current Pod UID to bind it to.
var errManagedPodAbsent = stderrors.New("managed Pod is absent")

// errNoExistingGaragePeer means that no sibling GarageNode has durable
// evidence of a committed layout yet. This is the initial-cluster bootstrap
// case (possibly with several sibling objects already created), so the normal
// Service client remains the only available bootstrap path.
var errNoExistingGaragePeer = stderrors.New("no existing managed GarageNode peer")

// GarageNodeReconciler reconciles a GarageNode object
type GarageNodeReconciler struct {
	client.Client
	APIReader     client.Reader
	Scheme        *runtime.Scheme
	ClusterDomain string
	DefaultImage  string
	// ManagedPVCAdmissionDisabled must be true in production when the PVC
	// finalizer validating webhook is not installed. Such deployments may use
	// EmptyDir or explicit existingClaim volumes, but cannot safely create
	// predictable convention-named persistent claims.
	ManagedPVCAdmissionDisabled bool
	// ClusterScoped controls whether canonical rollout-source discovery may list
	// GarageClusters across namespaces. Namespace-scoped installs retain full
	// PVC/SMB support without requiring a cluster-wide List permission.
	ClusterScoped bool
	// LayoutMutations is shared with GarageClusterReconciler so Manual,
	// automatic, gateway, federation, and node-local-pool writers cannot race.
	LayoutMutations *LayoutMutationCoordinator
	// vacBackoff rate-limits retries of a VolumeAttributesClass update the API
	// server rejected (feature unavailable).
	vacBackoff vacUnsupportedBackoff
	// Test seams for the object-block resync quiet-period barrier.
	blockResyncObservationGetter func(context.Context, *garage.Client) (*blockResyncObservation, error)
	blockRepairLauncher          func(context.Context, *garage.Client, string) error
	clusterHealthGetter          func(context.Context, *garage.Client) (*garage.ClusterHealth, error)
	blockResyncQuietPeriod       time.Duration
	// Test seam for the exact rollout-actor lost-source transfer. Production
	// resolves the Admin client from the GarageCluster connection contract.
	lostSourceGarageClientGetter func(context.Context, *garagev1beta2.GarageCluster) (*garage.Client, error)
	// Test seam for direct, process-local identity discovery during node-local-pool
	// cold recovery. Production reads the selected DaemonSet Pod's own Admin API;
	// cluster status or a stale GarageNode status is not sufficient evidence.
	nodeLocalPoolRecoveryNodeIDGetter func(context.Context, *garagev1beta1.GarageNode, *garagev1beta2.GarageCluster, []string) (string, error)
	// Test seam for a managed spec.nodeId expected-pin proof. Production always
	// asks the exact owned Pod's Admin API for its self identity.
	managedNodeIDGetter func(context.Context, *garagev1beta1.GarageNode, *garagev1beta2.GarageCluster) (string, error)
	// Test seam for the cycle replacement's per-node layout sync proof.
	cycleLayoutHistoryGetter func(context.Context, *garagev1beta2.GarageCluster) (*garage.LayoutHistoryResponse, error)
	// observationReads rate-limits the end-of-pass observed-status refresh's
	// own Admin reads per GarageNode UID (see garagenode_observation.go).
	observationReads sync.Map
}

func (r *GarageNodeReconciler) nodeLocalPoolReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garagenodes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garagenodes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garagenodes/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=pods,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=core,resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete

// reconcileGarageNode is one GarageNode pass. Reconcile wraps it so every pass,
// whichever branch returns, ends with refreshGarageNodeObservation.
func (r *GarageNodeReconciler) reconcileGarageNode(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	node := &garagev1beta1.GarageNode{}
	if err := r.Get(ctx, req.NamespacedName, node); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if node.DeletionTimestamp.IsZero() {
		if err := garagev1beta1.ValidateClusterReference(node.Spec.ClusterRef, "spec.clusterRef"); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, err)
		}
		if node.Spec.ClusterRef.Namespace != "" && node.Spec.ClusterRef.Namespace != node.Namespace {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf(
				"spec.clusterRef.namespace is not permitted: GarageNode requires a same-namespace GarageCluster",
			))
		}
		if node.Spec.External != nil && node.Spec.External.RemoteClusterRef != nil {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("spec.external.remoteClusterRef is not supported"))
		}
		if err := garagev1beta1.ValidateSupportedPublicEndpoint(node.Spec.PublicEndpoint, "spec.publicEndpoint"); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, err)
		}
		if node.Spec.Storage != nil {
			if err := garageconfig.ValidateMetadataSnapshotInterval(
				node.Spec.Storage.MetadataAutoSnapshotInterval,
				"spec.storage.metadataAutoSnapshotInterval",
			); err != nil {
				return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("invalid Garage configuration: %w", err))
			}
		}
	}
	if canonicalNodeID := canonicalGarageNodeID(node.Status.NodeID); canonicalNodeID != node.Status.NodeID {
		apply := func() { node.Status.NodeID = canonicalNodeID }
		apply()
		markGarageNodeObservationWritten(ctx)
		if err := UpdateStatusWithRetry(ctx, r.Client, node, apply); err != nil {
			return ctrl.Result{}, fmt.Errorf("canonicalizing GarageNode status.nodeId: %w", err)
		}
		return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
	}

	// Get the cluster reference
	cluster := &garagev1beta2.GarageCluster{}
	clusterNamespace := node.Namespace
	if node.Spec.ClusterRef.Namespace != "" {
		clusterNamespace = node.Spec.ClusterRef.Namespace
	}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      node.Spec.ClusterRef.Name,
		Namespace: clusterNamespace,
	}, cluster); err != nil {
		// Cluster gone (the cluster-level finalizer ran ahead of GC catching up to
		// this GarageNode) → no admin API to talk to via the cluster spec; for
		// unified clusters the layout entries were already drained by the cluster
		// finalizer's removeNodesFromLayout call, so nothing to do. For edge
		// gateways (spec.connectTo.adminApiEndpoint), the layout entry still lives
		// on the *remote* cluster — make a best-effort attempt against the admin
		// endpoint we captured on the last successful reconcile so we don't leave
		// a dead capacity-less layout entry on the federated peer. A storage node
		// is different: without the durable parent transaction there is nowhere to
		// record or recover block-migration evidence, so retain its finalizer for
		// explicit manual recovery instead of silently orphaning positive capacity.
		if errors.IsNotFound(err) {
			if !node.DeletionTimestamp.IsZero() {
				if controllerutil.ContainsFinalizer(node, garageNodeFinalizer) {
					if !node.Spec.Gateway {
						return r.updateStatus(ctx, node, PhaseDeleting, fmt.Errorf(
							"referenced GarageCluster %q is absent; refusing to release a storage identity without its durable cluster-wide drain transaction; restore the parent or complete documented manual recovery",
							node.Spec.ClusterRef.Name,
						))
					}
					if err := r.attemptOrphanedFinalize(ctx, node); err != nil {
						log.Info("Best-effort layout cleanup against captured admin endpoint failed; releasing finalizer anyway",
							nodeValue, node.Name, "endpoint", node.Status.ClusterAdminEndpoint, "error", err.Error())
					} else if node.Status.ClusterAdminEndpoint != "" {
						log.Info("Removed node from layout via captured admin endpoint after parent cluster deletion",
							nodeValue, node.Name, "endpoint", node.Status.ClusterAdminEndpoint)
					} else {
						log.Info("Parent cluster already deleted; releasing GarageNode finalizer", nodeValue, node.Name)
					}
					// The missing parent no longer provides a retention policy. Preserve
					// claims (Retain fallback), but release any exact reservation barrier
					// so the PVC does not inherit an orphaned controller finalizer.
					retainedCluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Namespace: node.Namespace}}
					if err := r.cleanupOwnerlessManagedNodePVCs(ctx, node, retainedCluster); err != nil {
						return r.updateStatus(ctx, node, PhaseDeleting, err)
					}
					controllerutil.RemoveFinalizer(node, garageNodeFinalizer)
					if updateErr := r.Update(ctx, node); updateErr != nil {
						return ctrl.Result{}, updateErr
					}
				}
				return ctrl.Result{}, nil
			}
			// Cluster CR absent but this node is NOT being deleted. This is a
			// transient/ordering state — e.g. a Flux apply that briefly removes
			// the cluster, or a user-owned (Manual) GarageNode whose parent
			// cluster was deleted out from under it. The node's StatefulSet,
			// pods and PVCs keep running (the STS is owned by the GarageNode, not
			// the cluster), so this is NOT a failure: surface Pending and requeue
			// so the node self-heals when the cluster reappears, rather than
			// flapping to Failed.
			log.Info("Referenced GarageCluster not found; node keeps running, requeueing",
				nodeValue, node.Name, "clusterRef", node.Spec.ClusterRef.Name)
			return r.updateStatus(ctx, node, PhasePending,
				fmt.Errorf("waiting for referenced GarageCluster %q to exist", node.Spec.ClusterRef.Name))
		}
		return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("failed to get cluster: %w", err))
	}
	if node.Spec.ZoneFrom != nil && node.Spec.ZoneFrom.NodeLabel != "" &&
		node.Spec.External == nil && !r.ClusterScoped && node.DeletionTimestamp.IsZero() {
		return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf(
			"spec.zoneFrom requires a cluster-scoped operator install because Kubernetes Node labels are the topology source; redeploy without --watch-namespaces/WATCH_NAMESPACE",
		))
	}
	// Rehydrate the process-wide exclusion before doing any spec-driven work.
	// This is required in the GarageNode controller too: after a manager restart
	// it may reconcile before the parent and must not render h2 over a persisted
	// h1 OnDelete handoff. A gateway-only parent with clusterRef mutates the
	// referenced storage GarageCluster's layout, so load that durable owner status
	// rather than trusting the gateway object's unrelated status.
	var layoutOwner *garagev1beta2.GarageCluster
	var err error
	if node.DeletionTimestamp.IsZero() {
		layoutOwner, err = resolveGarageLayoutOwner(ctx, r.nodeLocalPoolReader(), cluster)
	} else {
		layoutOwner, err = resolveGarageLayoutOwnerForCleanup(ctx, r.nodeLocalPoolReader(), cluster)
	}
	if err != nil {
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("reading canonical layout-owner GarageCluster before GarageNode reconciliation: %w", err))
	}
	// layoutManagement.siteRole: Follower (#442): refuse every Garage layout write
	// made on behalf of this GarageNode, including through the connectTo chain of
	// an edge gateway whose canonical layout owner is a Follower.
	ctx = withLayoutSiteGuardForOwner(ctx, cluster, layoutOwner)
	coordinator := r.layoutMutationCoordinator()
	key := layoutOwnerKey(layoutOwner)
	if err := rehydrateNodeLocalPoolRolloutsForOwner(ctx, r.nodeLocalPoolReader(), coordinator, layoutOwner, r.ClusterScoped); err != nil {
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("rehydrating canonical managed-Pod rollout transactions: %w", err))
	}
	if err := rehydrateStorageDrainsForOwner(ctx, r.nodeLocalPoolReader(), coordinator, layoutOwner, r.ClusterScoped, r.APIReader != nil); err != nil {
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("rehydrating canonical storage-drain transactions: %w", err))
	}
	transferred, err := r.recoverOrTransferStorageRolloutLostSource(ctx, node, cluster, layoutOwner)
	if err != nil {
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("waiting for safe lost-source recovery of the exact storage rollout actor: %w", err))
	}
	if transferred {
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}
	// A generation-wide rollout transition starts as soon as the last converged
	// condition becomes stale. During that prepare phase GarageNodes must still
	// be able to publish their desired ConfigMaps/StatefulSets and finish additive
	// layout joins; no process has been selected for deletion yet. The narrower
	// handoff boundary starts only after status.storageRollout (or its durable
	// RollingOut condition) records one exact Pod incarnation. At that point the
	// parent owns workload publication and every non-actor layout writer freezes.
	storageRolloutTransitionActive := storageRolloutMutationBoundaryActive(cluster) ||
		storageRolloutMutationBoundaryActive(layoutOwner) || coordinator.NodeLocalPoolRolloutActive(key)
	storageRolloutHandoffActive := nodeLocalPoolRolloutConditionActive(cluster) ||
		nodeLocalPoolRolloutConditionActive(layoutOwner) || coordinator.NodeLocalPoolRolloutActive(key)
	storageDrainActor := storageDrainActorForNode(node)
	storageDrainActorActive := storageDrainActorMatches(layoutOwner.Status.StorageDrain, storageDrainActor)
	storageDrainActive := storageDrainConditionActive(layoutOwner) ||
		coordinator.StorageDrainActive(key)
	// User-created GarageNodes still require Manual layout for their tier —
	// operator-managed CRs (controllerOwnerRef on the GarageCluster, generated by
	// Auto mode in #190) are allowed regardless of policy. Storage nodes honor the
	// per-tier effective policy (spec.storage.layoutPolicy), so a cluster can be
	// Manual-storage + Auto-gateway; gateway nodes follow the cluster policy.
	//
	// A cycle sibling (#231) is operator-generated — owned by the GarageNode it is
	// replacing, not by the cluster — so it is exempt from the Manual-only gate the
	// same way an Auto ordinal is; otherwise an Auto cluster's sibling would be
	// rejected before it could ever join and sync.
	//
	// An external storage GarageNode is exempt (#553): it runs no workload for
	// Auto mode to own, and Auto membership never lists it. Without a storage
	// tier, bootstrapCluster's stale-role sweep would remove its role.
	isOperatorOwned := hasExactGarageClusterControllerReference(node, cluster) || isCycleSibling(node)
	externalStorage := node.Spec.External != nil && !node.Spec.Gateway && garageNodesOwnStorageLayout(cluster)
	tierPolicy := effectiveStorageLayoutPolicy(cluster)
	tierName := tierStorage
	if node.Spec.Gateway {
		tierPolicy = cluster.Spec.LayoutPolicy
		tierName = tierGateway
	}
	if !isOperatorOwned && !externalStorage && tierPolicy != LayoutPolicyManual {
		return r.updateStatus(ctx, node, PhaseFailed,
			fmt.Errorf("user-created %s GarageNode requires its tier layoutPolicy: Manual (set spec.storage.layoutPolicy for storage, spec.layoutPolicy for gateway)", tierName))
	}
	// Replication-factor migration temporarily owns the entire cluster layout.
	// This gate covers Manual and gateway GarageNodes as well as the storage
	// nodes explicitly marked operator-suspended by the migration state machine.
	if factorMigrationActive(cluster) {
		if !node.DeletionTimestamp.IsZero() {
			return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
		}
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("waiting for GarageCluster replication-factor migration to finish before reconciling the layout role"))
	}
	// A deleting canonical layout owner has already serialized the entire
	// cluster-wide drain. Nodes reached through surviving management handles are
	// not the drain actor, but must still reach the deletion handoff below so a
	// validated terminal root proof can release them.
	canonicalParentDeleting := !node.DeletionTimestamp.IsZero() && !layoutOwner.DeletionTimestamp.IsZero()
	if storageDrainActive && !storageDrainActorActive && !canonicalParentDeleting {
		actorDescription := "whose durable status is still publishing"
		if layoutOwner.Status.StorageDrain != nil {
			actorDescription = fmt.Sprintf("%+v", layoutOwner.Status.StorageDrain.Actor)
		}
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("waiting for GarageCluster storage drain actor %s before changing this GarageNode or its workload", actorDescription))
	}

	// Handle deletion
	if !node.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(node, garageNodeFinalizer) {
			// A Drain-deleting parent owns one cluster-wide transaction. Foreground
			// garbage collection may mark child GarageNodes deleting before the
			// parent finalizer has proved block migration, so keep this finalizer (and
			// therefore the identity-bearing workload) until that proof completes.
			if !layoutOwner.DeletionTimestamp.IsZero() {
				parentDrain := layoutOwner.EffectiveDeletionPolicy() == garagev1beta2.DeletionPolicyDrain && layoutOwner.HasStorageTier()
				safeParentHandoff := false
				var parentHandoffErr error
				if parentDrain {
					safeParentHandoff, parentHandoffErr = completedGarageClusterDrainAuthorizesFinalization(layoutOwner)
				}
				switch {
				case storageDrainActorActive:
					// Admission normally prevents this race. If deletion was forced or
					// admission was bypassed, let the exact node actor finish first.
				case parentDrain && parentHandoffErr != nil:
					_, _ = r.updateStatus(ctx, node, PhaseDeleting,
						fmt.Errorf("parent GarageCluster terminal drain proof is invalid: %w", parentHandoffErr))
					return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
				case parentDrain && !safeParentHandoff:
					_, _ = r.updateStatus(ctx, node, PhaseDeleting,
						fmt.Errorf("waiting for parent GarageCluster storage drain to complete before releasing this workload"))
					return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
				default:
					log.Info("Parent cluster layout cleanup is complete or Destroy was selected; releasing per-node finalizer")
					if err := r.cleanupOwnerlessManagedNodePVCs(ctx, node, cluster); err != nil {
						return r.updateStatus(ctx, node, PhaseDeleting, err)
					}
					controllerutil.RemoveFinalizer(node, garageNodeFinalizer)
					if err := r.Update(ctx, node); err != nil {
						return ctrl.Result{}, err
					}
					return ctrl.Result{}, nil
				}
			}
			// A reversible drain removes the role and completes its durable block
			// proof before DELETE is admitted. Once that exact handoff is terminal,
			// the source Pod is expected to disappear and must never be used as a
			// fresh peer-proof prerequisite. In particular, the deletion boundary
			// can race a newer GarageNode generation past status.observedGeneration;
			// re-running peer discovery here would then deadlock a safe teardown.
			preparedWithoutLayout := garageNodePreparedWithoutLayout(node)
			preparedHandoff := preparedWithoutLayout
			if storageDrainActorActive {
				preparedHandoff, err = completedGarageNodeDrainAuthorizesFinalization(node, layoutOwner)
			}
			if err == nil && preparedHandoff {
				if preparedWithoutLayout {
					log.Info("Generation-bound no-layout drain preparation authorizes finalizer release",
						"nodeID", node.Status.NodeID)
				} else {
					log.Info("Exact terminal storage-drain handoff authorizes finalizer release",
						"nodeID", node.Status.NodeID,
						"transactionID", layoutOwner.Status.StorageDrain.TransactionID)
				}
			} else if err == nil {
				// No terminal handoff exists. This covers gateway deletion, forced or
				// admission-bypassed deletion, and an ordinary in-progress drain; keep
				// driving the existing live layout finalization state machine.
				garageClient, clientErr := r.garageNodeFinalizationClient(ctx, node, cluster)
				if clientErr != nil {
					log.Error(clientErr, "Failed to get garage client for finalization")
					err = fmt.Errorf("get Garage client for finalization: %w", clientErr)
				} else {
					mutate := func() error { return r.finalize(ctx, node, layoutOwner, garageClient) }
					if node.Spec.Gateway {
						err = runCapacitylessGarageNodeRoleRetirementMutation(
							r.layoutMutationCoordinator(), layoutOwner, node, mutate,
						)
					} else if storageDrainActorActive {
						err = runLayoutMutationIgnoringStorageDrain(
							ctx, r.layoutMutationCoordinator(), layoutOwner, storageDrainActor, garageClient, mutate,
						)
					} else {
						err = runLayoutMutation(ctx, r.layoutMutationCoordinator(), layoutOwner, garageClient, mutate)
					}
				}
			}
			if err != nil {
				if stderrors.Is(err, errLayoutMutationPending) || requiresDurableLayoutFinalization(node, err) {
					log.Info("GarageNode layout role cannot be removed safely yet; retaining finalizer",
						"error", err)
					_, _ = r.updateStatus(ctx, node, PhaseDeleting,
						fmt.Errorf("waiting for a safe Garage layout role removal: %w", err))
					return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
				}
				patch := client.MergeFrom(node.DeepCopy())
				IncrementFinalizationRetryCount(node)
				retryCount := GetFinalizationRetryCount(node)
				if patchErr := r.Patch(ctx, node, patch); patchErr != nil {
					if errors.IsNotFound(patchErr) {
						return ctrl.Result{}, nil
					}
					log.Error(patchErr, "Failed to update retry count annotation")
				}
				log.Error(err, "Failed to finalize node, retaining finalizer", "retries", retryCount)
				_, _ = r.updateStatus(ctx, node, PhaseDeleting, fmt.Errorf("finalization failed (retry %d): %w", retryCount, err))
				return ctrl.Result{RequeueAfter: RequeueAfterError}, nil
			}
			if err := r.prepareAutoModePVCHandoffBeforeFinalization(ctx, node, cluster); err != nil {
				return r.updateStatus(ctx, node, PhaseDeleting, err)
			}
			if err := r.cleanupOwnerlessManagedNodePVCs(ctx, node, cluster); err != nil {
				return r.updateStatus(ctx, node, PhaseDeleting, err)
			}
			controllerutil.RemoveFinalizer(node, garageNodeFinalizer)
			if err := r.Update(ctx, node); err != nil {
				return ctrl.Result{}, err
			}
			if storageDrainActorActive {
				if err := r.clearCompletedNodeStorageDrain(ctx, node, layoutOwner); err != nil {
					return ctrl.Result{}, err
				}
			}
		}
		return ctrl.Result{}, nil
	}
	// Add finalizer
	if !controllerutil.ContainsFinalizer(node, garageNodeFinalizer) {
		controllerutil.AddFinalizer(node, garageNodeFinalizer)
		if err := r.Update(ctx, node); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
	}
	if err := validateGarageClusterRuntimeSafety(cluster); err != nil {
		return r.updateStatus(ctx, node, PhaseFailed,
			fmt.Errorf("refusing ordinary GarageNode reconciliation for an unsafe parent GarageCluster: %w", err))
	}
	if err := validateGarageNodeRuntimeSafety(node); err != nil {
		return r.updateStatus(ctx, node, PhaseFailed, err)
	}
	clusterGuard := &GarageClusterReconciler{
		Client: r.Client, APIReader: r.APIReader, Scheme: r.Scheme,
	}
	needsLegacyEnvironmentProof, err := clusterGuard.legacyEnvironmentMigrationNeeded(ctx, cluster, false)
	if err == nil && !needsLegacyEnvironmentProof {
		needsLegacyEnvironmentProof, err = garageNodeNeedsLegacyEnvironmentEvaluation(
			ctx, r.nodeLocalPoolReader(), node, cluster,
		)
	}
	if err != nil {
		return r.updateStatus(ctx, node, PhaseFailed, err)
	}
	if needsLegacyEnvironmentProof {
		migration, err := clusterGuard.evaluateLegacyEnvironmentMigration(ctx, cluster, true)
		if err != nil {
			return r.updateStatus(ctx, node, PhaseFailed,
				fmt.Errorf("released Garage environment migration is blocked: %w", err))
		}
		if migration.blocked {
			return r.updateStatus(ctx, node, PhaseFailed,
				fmt.Errorf("released Garage environment migration is waiting: %s", migration.message))
		}
	}

	// Parent-owned Auto/node-local-pool retirement is bound to the exact parent spec
	// generation that selected this node. If the user changes the parent before
	// a durable storage-drain transaction starts, cancel the metadata request
	// before ordinary drain handling can remove a still-desired role. A parent
	// that still wants the deletion will re-issue the handoff at its new
	// generation; a user-authored drain never has this status field set.
	if requestedGeneration := node.Status.ParentDeletionRequestGeneration; requestedGeneration != 0 &&
		requestedGeneration != cluster.Generation &&
		node.Annotations[garagev1beta1.AnnotationAcknowledgeLostSource] == "" {
		if node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue {
			delete(node.Annotations, garagev1beta1.AnnotationDrain)
			if err := r.Update(ctx, node); err != nil {
				return ctrl.Result{}, fmt.Errorf("canceling stale parent-owned GarageNode drain request: %w", err)
			}
		}
		apply := func() {
			node.Status.ParentDeletionRequestGeneration = 0
		}
		apply()
		if err := UpdateStatusWithRetry(ctx, r.Client, node, apply); err != nil {
			return ctrl.Result{}, fmt.Errorf("clearing stale parent-owned GarageNode deletion intent: %w", err)
		}
		return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
	}

	// garage.rajsingh.info/drain is a reversible prepare operation, not an
	// alias for DELETE. Keep the object, finalizer, and identity-bearing process
	// alive while removing its role and proving that its local blocks reached the
	// current destinations. The parent controller or user performs DELETE only
	// after the exact transaction is terminal.
	drainPreparationRequested := node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue
	if drainPreparationRequested {
		if suspendedBy := garageNodeDrainSuspendedBy(node, cluster); suspendedBy != "" {
			// #696: spec.maintenance.suspended (and the parent/operator
			// equivalents) freeze this node's layout reconciliation. Drain
			// preparation removes the node's Garage role, so it must wait for the
			// suspension to clear instead of running ahead of the maintenance
			// gate below. Status observation is still read-only and allowed.
			message := fmt.Sprintf("drain preparation is paused while %s; clear the suspension to let the operator remove this node's Garage role", suspendedBy)
			if err := setGarageNodeDrainPreparedCondition(
				ctx, r.Client, node, metav1.ConditionFalse,
				garagev1beta1.ReasonNodeDrainPreparing, message,
			); err != nil {
				return ctrl.Result{}, err
			}
			// Fall through: the maintenance block below records Suspended and
			// returns without touching the workload or layout.
		} else if storageRolloutTransitionActive {
			message := "waiting for the parent managed pod rollout to finish before preparing this GarageNode for deletion"
			if err := setGarageNodeDrainPreparedCondition(
				ctx, r.Client, node, metav1.ConditionFalse,
				garagev1beta1.ReasonNodeDrainPreparing, message,
			); err != nil {
				return ctrl.Result{}, err
			}
			// Do not return here. A parent-owned scale-down changes the parent
			// generation before it requests this reversible drain. The existing
			// StatefulSet must still publish its exact current-generation rollout
			// input acknowledgment; otherwise the parent rollout waits for that
			// acknowledgment while this node waits for the rollout, and neither
			// state machine can advance. The rollout-prepare boundary below permits
			// workload publication and serialized no-op/current-role reconciliation,
			// but it still prevents drain preparation until the rollout converges.
		} else {
			prepared, preparedWithoutLayout, err := r.prepareGarageNodeDrain(ctx, node, cluster, layoutOwner)
			if err != nil {
				reason := garagev1beta1.ReasonNodeDrainPreparing
				if !stderrors.Is(err, errLayoutMutationPending) && !stderrors.Is(err, errLayoutRoleDraining) {
					reason = garagev1beta1.ReasonNodeDrainBlocked
				}
				if statusErr := setGarageNodeDrainPreparedCondition(
					ctx, r.Client, node, metav1.ConditionFalse, reason, err.Error(),
				); statusErr != nil {
					return ctrl.Result{}, statusErr
				}
				if exclErr := r.reconcileDrainAPIServiceExclusion(ctx, node, cluster); exclErr != nil {
					return ctrl.Result{}, exclErr
				}
				return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
			}
			if !prepared {
				if exclErr := r.reconcileDrainAPIServiceExclusion(ctx, node, cluster); exclErr != nil {
					return ctrl.Result{}, exclErr
				}
				return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
			}
			reason := garagev1beta1.ReasonNodeDrainPrepared
			message := "Garage role is absent and the exact removed-source/current-destination block proof is complete; background/default deletion is now safe"
			if preparedWithoutLayout {
				reason = garagev1beta1.ReasonNodeDrainPreparedNotInLayout
				message = "GarageNode has no live managed process or its never-committed exact identity is absent from the settled Garage layout; no block drain is required"
			}
			if err := setGarageNodeDrainPreparedCondition(
				ctx, r.Client, node, metav1.ConditionTrue, reason, message,
			); err != nil {
				return ctrl.Result{}, err
			}
			if exclErr := r.reconcileDrainAPIServiceExclusion(ctx, node, cluster); exclErr != nil {
				return ctrl.Result{}, exclErr
			}
			// A graceful cycle requested this same preparation and owns the final
			// promotion + Delete step. Ordinary Auto/node-local-pool/manual preparation
			// holds here until its parent or user issues the now-admissible DELETE.
			if !isCycleRequested(node) && node.Status.CyclePhase == "" {
				return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
			}
		}
	} else {
		meta.RemoveStatusCondition(&node.Status.Conditions, garagev1beta1.ConditionDrainPrepared)
	}
	// Keep the live Pod's tier label aligned with drain exclusion even while the
	// StatefulSet reconcile path is frozen for an active storage drain (#535).
	if node.Spec.External == nil {
		if err := r.reconcileDrainAPIServiceExclusion(ctx, node, cluster); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Maintenance mode: skip ALL reconciliation (STS, ConfigMap, Service, layout) so
	// operators can perform PVC swaps or hardware work without the operator fighting them.
	// Runs AFTER the deletion/finalizer block so a suspended node can still be deleted.
	//
	// Three sources of suspension, all with identical effect:
	//   - spec.maintenance.suspended  — user-facing, for manual PVC/hardware work.
	//   - parent spec.maintenance.suspended — freezes every local process and
	//     layout writer for site-wide/federated maintenance.
	//   - garage.rajsingh.info/operator-suspended annotation — INTERNAL, set by a
	//     cluster-level coordinated operation (factor migration) that needs to own
	//     this node's StatefulSet without the per-node controller fighting it.
	userSuspended := node.Spec.Maintenance != nil && node.Spec.Maintenance.Suspended
	parentSuspended := cluster.Spec.Maintenance != nil && cluster.Spec.Maintenance.Suspended
	op, operatorSuspended := node.Annotations[garagev1beta1.AnnotationOperatorSuspended]
	if userSuspended || parentSuspended || operatorSuspended {
		reason, message := "MaintenanceSuspended", "Reconciliation paused by spec.maintenance.suspended"
		if parentSuspended && !userSuspended {
			reason, message = "ClusterMaintenanceSuspended", "Reconciliation paused by parent GarageCluster spec.maintenance.suspended"
		}
		if operatorSuspended && !userSuspended && !parentSuspended {
			reason, message = "OperatorSuspended", fmt.Sprintf("Reconciliation paused by operation %q", op)
		}
		applySuspended := func() {
			meta.SetStatusCondition(&node.Status.Conditions, metav1.Condition{
				Type:               "Suspended",
				Status:             metav1.ConditionTrue,
				Reason:             reason,
				Message:            message,
				ObservedGeneration: node.Generation,
			})
		}
		applySuspended()
		if err := UpdateStatusWithRetry(ctx, r.Client, node, applySuspended); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("GarageNode reconciliation paused", "reason", reason)
		return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
	}
	// Clear Suspended condition when not suspended.
	meta.RemoveStatusCondition(&node.Status.Conditions, "Suspended")

	// A node-local-pool DaemonSet cannot put the Kubernetes Node name in its
	// template: one template produces Pods for multiple Nodes. The cluster
	// lifecycle normally repairs that per-Pod routing label, but the
	// GarageNode controller is the component that continues reconciling and
	// discovering each generated identity. Repair the exact current Pod here as
	// a backstop before any identity or layout work. This makes a missed create
	// event self-healing and preserves the Service endpoint across the Pod's
	// lifetime without changing Garage state.
	if isNodeLocalPoolBacked(node) {
		if err := r.reconcileNodeLocalPoolPodNodeLabel(ctx, node, cluster); err != nil &&
			!stderrors.Is(err, errManagedPodAbsent) {
			return r.updateStatus(ctx, node, PhasePending,
				fmt.Errorf("repairing node-local-pool Pod routing label: %w", err))
		}
	}

	// Graceful node cycle (#231): the garage.rajsingh.info/cycle annotation does an
	// add-before-remove swap — provision a sibling, wait for it to sync, then drain
	// + remove this node. Resumable via status.cyclePhase. When a cycle is active or
	// requested, reconcileCycle owns the rest of this reconcile (it may delete this
	// node when the swap completes), so return on its result.
	cycleActive := isCycleRequested(node) || node.Status.CyclePhase != ""
	// A non-actor storage drain must pause the cycle entirely: the drain owns the
	// layout and this node is not the drain actor. Returning is safe because drain
	// progress does not wait on this node's observedPodUid. A storage-rollout
	// handoff must NOT early-return here (#536).
	if cycleActive && cyclePausedForNonActorStorageDrain(storageDrainActive, storageDrainActorActive) {
		return r.updateStatus(ctx, node, PhasePending,
			fmt.Errorf("waiting for the parent storage rollout/drain transaction to finish before cycling this GarageNode"))
	}
	// A broad rollout-prepare boundary (before an exact Pod handoff exists) must
	// pause the cycle state machine without returning from reconciliation. The
	// ordinary managed-workload path below is the only writer that can publish
	// this node's exact current-generation rollout input acknowledgment. Running
	// the cycle would cross the single-flight layout boundary; returning here
	// would make the parent rollout and cycle wait on each other forever.
	//
	// The same fall-through applies once an exact Pod handoff is recorded (#536):
	// the parent waits for this node's observedPodUid of the restarted pod.
	// Returning on storageRolloutHandoffActive deadlocked against that wait.
	// reconcileCycle stays paused until storageRolloutTransitionActive clears.
	if cycleActive && !storageRolloutTransitionActive {
		return r.reconcileCycle(ctx, node, cluster, layoutOwner)
	}

	// Reconcile per-node RPC service when publicEndpoint is configured. Not
	// applicable to node-local-pool-backed nodes (webhook-rejected already, but
	// guarded here too): the Service would select on a pod label the shared
	// DaemonSet template never stamps and would sit with zero endpoints.
	if !storageRolloutHandoffActive && !storageDrainActive && node.Spec.External == nil && !isNodeLocalPoolBacked(node) && node.Spec.PublicEndpoint != nil {
		if err := r.reconcileNodeService(ctx, node, cluster); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("reconciling node service: %w", err))
		}
	}

	// Reconcile per-node ConfigMap when any node-specific config overrides are
	// present. Not applicable to node-local-pool-backed nodes (webhook-rejected
	// already, but guarded here too): their pods always mount the shared
	// cluster ConfigMap, never a per-node one.
	if !storageRolloutHandoffActive && !storageDrainActive && node.Spec.External == nil && !isNodeLocalPoolBacked(node) && nodeHasConfigOverrides(node) {
		if err := r.reconcileNodeConfigMap(ctx, node, cluster); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("reconciling node config: %w", err))
		}
	}

	// For managed nodes (not external, not node-local-pool-backed), create/update the
	// StatefulSet. Node-local pool-backed nodes get their pod from a named,
	// cluster-owned node-local pool — this controller only manages the layout role
	// for them.
	if !storageRolloutHandoffActive && !storageDrainActive && node.Spec.External == nil && !isNodeLocalPoolBacked(node) {
		// Expand bound PVCs first if the spec grew. StatefulSet selectors are
		// immutable but PVCs can be resized in place when the StorageClass has
		// allowVolumeExpansion=true. Order matters: the STS template carries the
		// new size, so without expanding the existing PVCs first the new
		// template would silently disagree with the bound claims.
		if err := r.expandNodePVCs(ctx, node, cluster); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("expanding PVCs: %w", err))
		}
		// Apply a changed volumeAttributesClassName to the bound claims in place
		// (the StatefulSet template is immutable and only a create-time hint).
		// Only an unprovable claim identity is fatal; an unsupported or
		// infeasible class is reported on the VolumeAttributesClassApplied
		// condition and never blocks layout, rollout, or scaling.
		if err := r.reconcileNodePVCAttributes(ctx, node, cluster); err != nil {
			return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("reconciling PVC volume attributes: %w", err))
		}
		if err := r.reconcileStatefulSet(ctx, node, cluster); err != nil {
			result, statusErr := r.updateStatus(ctx, node, PhaseFailed, err)
			if _, extras := asPodExtrasError(err); extras && statusErr == nil {
				// Invalid pod extras need a spec edit, not a fast retry. The existing
				// StatefulSet and its pod keep their previous spec.
				result.RequeueAfter = RequeueAfterLong
			}
			return result, statusErr
		}
	}

	// Get the Admin client for layout management. A joining/recovering managed
	// node must use one exact, already-committed sibling for the whole reconcile:
	// ConnectNode, layout reads, layout writes, and the final status observation.
	// Otherwise the shared Service can route successive calls to different Pods,
	// including the new process before it has received the current layout.
	var garageClient *garage.Client
	if managedGarageNodeNeedsExistingPeer(node) {
		garageClient, err = r.exactExistingGarageNodeAdminClient(ctx, node, cluster)
		if err != nil && !stderrors.Is(err, errNoExistingGaragePeer) {
			// Sibling Admin probes are intentionally exact-Pod and short-lived. Under
			// CI load a single miss used to park the join behind RequeueAfterError
			// (30s), so a Manual GarageNode beside healthy node-local peers could sit
			// Connected=false for the whole e2e Eventually window. Keep the status
			// message, but wake at the pending layout cadence instead.
			if _, statusErr := r.updateStatus(ctx, node, PhasePending,
				fmt.Errorf("waiting for an exact existing GarageNode peer: %w", err)); statusErr != nil {
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{RequeueAfter: RequeueAfterPending}, nil
		}
	}
	if garageClient == nil {
		garageClient, err = GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
		if err != nil && garageNodeCanUseExactOperatorTokenBridge(node) {
			// During additive joins (and identity-replacing recovery) a new process
			// cannot receive the FullReplication token row until it has a layout role,
			// while the cluster-wide token proof deliberately waits for that process
			// to accept the token. Break that cycle through an exact existing Pod that
			// proves it accepts the authoritative dynamic token; never send a fallback
			// credential through the load-balanced cluster Service.
			if direct, directErr := directVerifiedOperatorAdminClient(
				ctx, r.nodeLocalPoolReader(), cluster, getAdminPort(cluster),
			); directErr == nil {
				garageClient = direct
				err = nil
			} else {
				err = fmt.Errorf("%w; exact existing-Pod operator-token bridge is unavailable: %v", err, directErr)
			}
		}
	}
	if err != nil {
		return r.updateStatus(ctx, node, PhaseFailed, fmt.Errorf("failed to create garage client: %w", err))
	}
	if isNodeLocalPoolBacked(node) && node.Status.NodeID != "" {
		completed, replacementErr := r.finalizeNodeLocalIdentityReplacement(ctx, node, cluster, garageClient, layoutOwner)
		if replacementErr != nil {
			return r.updateStatus(ctx, node, PhasePending, replacementErr)
		}
		if completed {
			return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
		}
	}

	// Capture the resolved admin endpoint + token ref on status so the
	// orphaned-finalize path can still reach the right Garage admin API
	// (especially the *remote* one for edge gateways) when the parent
	// GarageCluster CR has been deleted before we get a chance to clean up.
	captureAdminEndpoint(node, cluster, r.ClusterDomain)

	// Plan layout work from a read first and take the coordinator only when
	// there is something to stage or apply. Healthy no-op passes must not
	// contend with federation import or gateway tombstone cleanup.
	//
	// Garage applies only at current.version+1 and then clears the single
	// global staging area (upstream src/rpc/layout/history.rs:273-292, v2.6.0),
	// so two writers still have to serialize when they both have work. A
	// second read under the lock prevents a stale plan from being applied.
	// Non-actors must not take the layout coordinator during an exact Pod
	// handoff. The recorded rollout candidate itself must keep reconciling:
	// the parent waits for its fresh Connected and InLayout identity before
	// releasing the exclusion. Returning here for the actor deadlocks that
	// wait (#536; e2e "prepare and complete deletion after replacement").
	if node.Spec.External == nil && storageRolloutHandoffActive &&
		!nodeLocalPoolRolloutCandidateMatches(cluster, node) {
		// A second managed pod may have been restarted manually while the
		// recorded candidate owns the rollout. It may refresh read-only
		// connectivity and exact pod-UID evidence, but it cannot stage layout
		// changes. A stale generation would require such a change, so fail closed
		// until the active candidate completes.
		if node.Status.ObservedGeneration < node.Generation {
			return r.updateStatus(ctx, node, PhasePending,
				fmt.Errorf("waiting for storage rollout actor %+v before reconciling this GarageNode generation", cluster.Status.StorageRollout))
		}
		return r.updateStatusFromGarage(ctx, node, cluster, garageClient)
	}
	runLocked := func(mutate func() error) error {
		switch {
		case storageDrainActorActive:
			return runLayoutMutationIgnoringStorageDrain(
				ctx, r.layoutMutationCoordinator(), layoutOwner, storageDrainActor, garageClient, mutate,
			)
		case nodeLocalPoolRolloutCandidateMatches(cluster, node):
			return runLayoutMutationIgnoringNodeLocalPoolRollout(
				ctx, r.layoutMutationCoordinator(), layoutOwner, garageClient, mutate,
			)
		case node.Spec.External == nil && storageRolloutTransitionActive && !storageRolloutHandoffActive:
			// Before an exact Pod UID is selected, managed GarageNodes still own the
			// joins and capacity/zone updates required to make their desired generation
			// rollout-ready. Keep these mutations serialized and history-gated while
			// the broader transition boundary freezes every unrelated writer.
			return runLayoutMutationDuringStorageRolloutPrepare(
				ctx, r.layoutMutationCoordinator(), layoutOwner, garageClient, mutate,
			)
		default:
			return runLayoutMutation(ctx, r.layoutMutationCoordinator(), layoutOwner, garageClient, mutate)
		}
	}
	layoutErr := r.reconcileNodeWithLayoutLock(ctx, node, cluster, garageClient, layoutOwner, runLocked)
	if layoutErr != nil {
		if stderrors.Is(layoutErr, errLayoutMutationBusy) {
			// Another writer holds the coordinator. Refresh observed status so
			// Ready does not flap to ReconcileFailed, then retry shortly.
			log.V(1).Info("Waiting to apply GarageNode layout behind another layout writer", "reason", layoutErr.Error())
			result, statusErr := r.updateStatusFromGarage(ctx, node, cluster, garageClient)
			if statusErr != nil {
				return result, statusErr
			}
			if result.RequeueAfter == 0 || result.RequeueAfter > RequeueAfterPending {
				result.RequeueAfter = RequeueAfterPending
			}
			return result, nil
		}
		if stderrors.Is(layoutErr, errLayoutMutationPending) {
			_, statusErr := r.updateStatus(ctx, node, PhasePending, layoutErr)
			if statusErr != nil {
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{RequeueAfter: RequeueAfterPending}, nil
		}
		return r.updateStatus(ctx, node, PhaseFailed, layoutErr)
	}

	result, statusErr := r.updateStatusFromGarage(ctx, node, cluster, garageClient)
	if statusErr != nil {
		return result, statusErr
	}
	if storageDrainActorActive {
		proof := clusterStorageDrainProof(layoutOwner.Status.StorageDrain)
		if proof != nil && proof.CompletedAt != nil {
			if err := r.clearCompletedNodeStorageDrain(ctx, node, layoutOwner); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	return result, nil
}

// garageNodeCanUseExactOperatorTokenBridge covers every operator-managed local
// Garage process represented by a GarageNode, including Manual edge gateways.
// Cluster-owned Auto gateway StatefulSets are not GarageNodes and therefore
// cannot enter this path; external GarageNodes have no exact local Pod endpoint.
func garageNodeCanUseExactOperatorTokenBridge(node *garagev1beta1.GarageNode) bool {
	return node != nil && node.Spec.External == nil
}

// managedGarageNodeNeedsExistingPeer reports whether this node may still be
// joining or recovering. During that interval a request through the shared
// Admin Service can land on this node itself, whose local layout may not yet
// include the committed layout held by the existing cluster members.
func managedGarageNodeNeedsExistingPeer(node *garagev1beta1.GarageNode) bool {
	return node != nil && node.Spec.External == nil &&
		(canonicalGarageNodeID(node.Status.NodeID) == "" || !node.Status.Connected || !node.Status.InLayout)
}

// exactExistingGarageNodeAdminClient returns a direct Admin client for one
// already-running sibling GarageNode. The shared Service is deliberately not
// used for this probe: while a node is joining, kube-proxy may send successive
// requests to different Pods, and the joining process can expose an older or
// uncommitted layout. Each candidate is resolved through its exact owned
// StatefulSet/DaemonSet Pod and authenticated with the static token that Pod
// actually mounted.
//
// A sibling object can exist before its first layout observation is persisted.
// Only when no sibling has durable evidence of a committed layout is the
// shared Service safe as the initial-cluster bootstrap path. Once any sibling
// has such evidence, an unavailable exact peer must remain a bounded retry.
func (r *GarageNodeReconciler) exactExistingGarageNodeAdminClient(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (*garage.Client, error) {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return nil, fmt.Errorf("exact existing GarageNode peer requires a local managed node and parent cluster")
	}
	reader := r.nodeLocalPoolReader()
	if reader == nil {
		return nil, fmt.Errorf("exact existing GarageNode peer requires a Kubernetes reader")
	}

	nodes := &garagev1beta1.GarageNodeList{}
	if err := reader.List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, fmt.Errorf("listing sibling GarageNodes for an exact Admin peer: %w", err)
	}

	candidates := make([]*garagev1beta1.GarageNode, 0, len(nodes.Items))
	for i := range nodes.Items {
		candidate := &nodes.Items[i]
		if candidate.Name == node.Name && candidate.Namespace == node.Namespace {
			continue
		}
		if !garageNodeReferencesCluster(candidate, cluster) || candidate.Spec.External != nil || !candidate.DeletionTimestamp.IsZero() {
			continue
		}
		candidates = append(candidates, candidate)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: no eligible sibling GarageNode exists", errNoExistingGaragePeer)
	}

	// API list order is not a selection contract. Keep peer choice stable so a
	// transient probe failure cannot make successive reconciles bounce between
	// different Admin endpoints.
	slices.SortFunc(candidates, func(left, right *garagev1beta1.GarageNode) int {
		if byName := strings.Compare(left.Name, right.Name); byName != 0 {
			return byName
		}
		return strings.Compare(string(left.UID), string(right.UID))
	})

	log := logf.FromContext(ctx)
	hasCommittedLayoutEvidence := false
	for _, candidate := range candidates {
		if candidate.Status.LayoutVersion > 0 || (candidate.Status.Connected && candidate.Status.InLayout) {
			hasCommittedLayoutEvidence = true
		}
		pod, err := r.managedPodForNode(ctx, candidate, cluster)
		if err != nil {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", err.Error())
			continue
		}
		if !garagePodReady(pod) {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", "owned Pod is not Running and Ready")
			continue
		}
		podIPs, err := managedPodIPs(pod)
		if err != nil {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", err.Error())
			continue
		}
		adminToken, err := mountedStaticAdminToken(ctx, reader, pod)
		if err != nil {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", err.Error())
			continue
		}

		peer := garage.NewClient(adminEndpoint(podIPs[0], getAdminPort(cluster)), adminToken)
		// Joining nodes probe siblings under the same Kind/CPU contention as the
		// e2e suite. Five seconds was enough for token verification on an idle
		// manager, but GetClusterStatus regularly timed out during node-local +
		// Manual join flakes; fifteen seconds still bounds the reconcile.
		probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		status, probeErr := peer.GetClusterStatus(probeCtx)
		cancel()
		if probeErr != nil {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", probeErr.Error())
			continue
		}
		if status == nil || status.LayoutVersion == 0 {
			log.V(1).Info("Skipping sibling GarageNode as exact Admin peer", nodeValue, candidate.Name, "reason", "Pod has no committed layout")
			continue
		}
		return peer, nil
	}

	// Do not return individual probe errors here. They can contain endpoint or
	// server details and, more importantly, can grow with the number of sibling
	// Pods. The next reconciliation will retry the same deterministic set.
	if !hasCommittedLayoutEvidence {
		return nil, fmt.Errorf("%w: no sibling has durable evidence of a committed layout", errNoExistingGaragePeer)
	}
	return nil, fmt.Errorf("no existing GarageNode peer is currently Running, Ready, and serving a committed layout")
}

// exactManagedGarageNodeAdminClient binds a safety-critical Admin transaction
// to the exact identity-bearing Pod and the immutable startup credential that
// Pod actually mounted. A table-backed operator token is FullReplication data:
// once this actor's role is removed, that local process may stop serving the
// token even though it must remain online while layout history and block drain
// complete. A shared Service can also select that just-removed process between
// requests. Keeping one exact Pod IP plus its mounted static bearer avoids both
// failure modes without weakening Pod ownership or durable identity checks.
func (r *GarageNodeReconciler) exactManagedGarageNodeAdminClient(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	expectedNodeID string,
) (*garage.Client, error) {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return nil, fmt.Errorf("exact managed GarageNode Admin client requires a local managed node and parent cluster")
	}
	expectedNodeID = canonicalGarageNodeID(expectedNodeID)
	if expectedNodeID == "" {
		return nil, fmt.Errorf("exact managed GarageNode Admin client requires a durable Garage node ID")
	}

	identity, err := r.discoverNodeIdentityDirect(ctx, node, cluster)
	if err != nil {
		return nil, fmt.Errorf("proving exact managed Garage process identity: %w", err)
	}
	if identity == nil || canonicalGarageNodeID(identity.nodeID) != expectedNodeID {
		actual := ""
		if identity != nil {
			actual = canonicalGarageNodeID(identity.nodeID)
		}
		return nil, fmt.Errorf(
			"exact managed Pod reports Garage identity %s, expected durable identity %s",
			shortID(actual), shortID(expectedNodeID),
		)
	}

	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		return nil, fmt.Errorf("re-reading exact managed Pod before Admin transaction: %w", err)
	}
	if pod.UID != identity.podUID {
		return nil, fmt.Errorf("managed Pod changed UID from %s to %s before Admin transaction", identity.podUID, pod.UID)
	}
	podIPs, err := managedPodIPs(pod)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(podIPs, identity.podIP) {
		return nil, fmt.Errorf("managed Pod %s/%s no longer owns authenticated IP %s", pod.Namespace, pod.Name, identity.podIP)
	}
	adminToken, err := mountedStaticAdminToken(ctx, r.nodeLocalPoolReader(), pod)
	if err != nil {
		return nil, fmt.Errorf("reading exact Pod startup Admin token: %w", err)
	}
	return garage.NewClient(adminEndpoint(identity.podIP, getAdminPort(cluster)), adminToken), nil
}

func (r *GarageNodeReconciler) garageNodeFinalizationClient(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (*garage.Client, error) {
	if node != nil && node.Spec.External == nil {
		nodeID, err := node.ResolvedGarageNodeID()
		if err != nil {
			return nil, err
		}
		if nodeID != "" && !garageNodeAcknowledgesLostSource(node, nodeID) {
			return r.exactManagedGarageNodeAdminClient(ctx, node, cluster, nodeID)
		}
	}
	return GetGarageClientForCleanup(ctx, r.Client, cluster, r.ClusterDomain)
}

// fenceManagedGarageNodeLostSource creates a durable stop boundary before the
// operator omits an acknowledged unavailable source from block verification.
// The immutable drain/lost-source annotations keep ordinary GarageNode
// reconciliation from restoring a StatefulSet replica. For node-local pools the
// parent reconciler separately suppresses activation-label restoration.
func (r *GarageNodeReconciler) fenceManagedGarageNodeLostSource(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return false, fmt.Errorf("managed lost-source fencing requires an operator-managed GarageNode and parent GarageCluster")
	}
	if isNodeLocalPoolBacked(node) {
		k8sNode := &corev1.Node{}
		err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{Name: node.Spec.KubernetesNodeName}, k8sNode)
		if err != nil && !errors.IsNotFound(err) {
			return false, fmt.Errorf("reading Kubernetes Node before lost-source fencing: %w", err)
		}
		if err == nil {
			activationLabel := nodeLocalPoolActivationLabel(cluster, node.Spec.NodeLocalPoolName)
			recoveryAnnotation := nodeLocalPoolRecoveryNodeIDAnnotation(cluster, node.Spec.NodeLocalPoolName)
			_, activationExists := k8sNode.Labels[activationLabel]
			if activationExists || k8sNode.Annotations[recoveryAnnotation] != "" {
				before := k8sNode.DeepCopy()
				delete(k8sNode.Labels, activationLabel)
				delete(k8sNode.Annotations, recoveryAnnotation)
				if err := r.Patch(ctx, k8sNode, client.MergeFrom(before)); err != nil {
					return false, fmt.Errorf("removing node-local-pool activation and identity records before lost-source recovery: %w", err)
				}
				return false, nil
			}
		}
		pods := &corev1.PodList{}
		if err := r.nodeLocalPoolReader().List(ctx, pods,
			client.InNamespace(node.Namespace),
			client.MatchingLabels(map[string]string{
				labelCluster:       cluster.Name,
				labelTier:          tierStorage,
				labelNodeLocalPool: node.Spec.NodeLocalPoolName,
			}),
		); err != nil {
			return false, fmt.Errorf("listing node-local-pool Pods during lost-source fencing: %w", err)
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Spec.NodeName != node.Spec.KubernetesNodeName {
				continue
			}
			owner := metav1.GetControllerOf(pod)
			if owner == nil || owner.Kind != daemonSetKind {
				return false, fmt.Errorf("%w: refusing to fence unexpected Pod %s on lost-source Kubernetes Node %s", errLayoutMutationPending, pod.Name, node.Spec.KubernetesNodeName)
			}
			uid := pod.UID
			zero := int64(0)
			if err := r.Delete(ctx, pod, &client.DeleteOptions{
				GracePeriodSeconds: &zero,
				Preconditions:      &metav1.Preconditions{UID: &uid},
			}); err != nil && !errors.IsNotFound(err) && !errors.IsConflict(err) {
				return false, fmt.Errorf("deleting exact node-local-pool Pod %s during lost-source fencing: %w", pod.Name, err)
			}
			return false, nil
		}
		return true, nil
	}

	statefulSet := &appsv1.StatefulSet{}
	err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name}, statefulSet)
	if err != nil && !errors.IsNotFound(err) {
		return false, fmt.Errorf("reading GarageNode StatefulSet before lost-source fencing: %w", err)
	}
	if err == nil {
		if !metav1.IsControlledBy(statefulSet, node) {
			return false, fmt.Errorf("%w: StatefulSet %s is not controlled by acknowledged lost-source GarageNode %s", errLayoutMutationPending, statefulSet.Name, node.Name)
		}
		if statefulSet.Spec.Replicas == nil || *statefulSet.Spec.Replicas != 0 {
			before := statefulSet.DeepCopy()
			statefulSet.Spec.Replicas = ptr.To[int32](0)
			if err := r.Patch(ctx, statefulSet, client.MergeFrom(before)); err != nil {
				return false, fmt.Errorf("scaling GarageNode StatefulSet to zero for lost-source recovery: %w", err)
			}
			return false, nil
		}
	}
	pod := &corev1.Pod{}
	err = r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{Namespace: node.Namespace, Name: node.Name + "-0"}, pod)
	if errors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading GarageNode Pod during lost-source fencing: %w", err)
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil || owner.Kind != kindStatefulSet || owner.Name != node.Name {
		return false, fmt.Errorf("%w: refusing to fence unexpected Pod %s for lost-source GarageNode %s", errLayoutMutationPending, pod.Name, node.Name)
	}
	uid := pod.UID
	zero := int64(0)
	if err := r.Delete(ctx, pod, &client.DeleteOptions{
		GracePeriodSeconds: &zero,
		Preconditions:      &metav1.Preconditions{UID: &uid},
	}); err != nil && !errors.IsNotFound(err) && !errors.IsConflict(err) {
		return false, fmt.Errorf("deleting exact GarageNode Pod during lost-source fencing: %w", err)
	}
	return false, nil
}

// requiresDurableLayoutFinalization keeps every known Garage identity behind
// its finalizer until the Admin API proves role retirement. Gateways carry no
// object blocks, but they do carry full-copy metadata and must stay online long
// enough to ACK the version that removes them. The explicit orphaned-parent
// recovery path remains the only bounded best-effort exception.
func requiresDurableLayoutFinalization(node *garagev1beta1.GarageNode, err error) bool {
	return err != nil && node != nil
}

// isNodeLocalPoolBacked reports whether this GarageNode's pod comes from a
// cluster-owned node-local-pool workload (spec.backing: NodeLocalPool) rather than a per-node
// StatefulSet owned by this controller.
func isNodeLocalPoolBacked(node *garagev1beta1.GarageNode) bool {
	return node.Spec.Backing == garagev1beta1.NodeBackingNodeLocalPool
}

// SetupWithManager sets up the controller with the Manager.
//
// Watches in addition to the per-node Owns:
//
//   - GarageCluster (with GenerationChangedPredicate): cluster-level spec
//     changes that rewrite the cluster-shared ConfigMap need to fan out so
//     every per-node StatefulSet picks up the new config-hash annotation.
//     Not every spec change goes through a CM regen (e.g.,
//     spec.replication.factor, layoutManagement toggles) — watching the CR
//     covers those too.
//
//   - corev1.ConfigMap (label-gated): the cluster-shared CM `<cluster>-config`
//     is owned by the cluster controller, not by GarageNode, so the
//     controller's own Owns(ConfigMap) (which is for the per-node override
//     CM, absent on Auto-mode nodes without overrides) does NOT wake us
//     when the cluster CM is rewritten. Without this, a CM rewrite would
//     have to wait for the GarageCluster generation bump to fan out, which
//     means a CM edit by hand or by a non-spec-changing code path would sit
//     unrolled until the next periodic requeue.
//
//   - corev1.Pod (label- and owner-gated): pods are indirectly owned by a
//     GarageNode through a StatefulSet, or by its parent GarageCluster through
//     a node-local-pool DaemonSet. Owns() does not follow either relationship.
//     Waking the exact GarageNode when one of those pods is replaced lets it
//     publish the new Pod UID and directly verified Garage identity without
//     making a healthy serialized rollout wait for the periodic safety tick.
//
//   - corev1.Node (cluster-scoped installs only, label changes only): maps the
//     managed Pods scheduled on that Kubernetes Node back to their GarageNodes.
//     This makes spec.zoneFrom update and fall back immediately when a topology
//     label changes or is removed.
//
// Both predicates are intentionally narrow — generation predicate on the CR
// + label gating in the CM mapper — to avoid waking GarageNode reconciles
// for unrelated objects.
func (r *GarageNodeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	clusterTemplatePredicate := predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldCluster, oldOK := e.ObjectOld.(*garagev1beta2.GarageCluster)
			newCluster, newOK := e.ObjectNew.(*garagev1beta2.GarageCluster)
			if !oldOK || !newOK {
				return false
			}
			return oldCluster.Generation != newCluster.Generation ||
				currentStaticCredentialsSecretName(oldCluster) != currentStaticCredentialsSecretName(newCluster) ||
				oldCluster.Annotations[annotationStaticCredentialsRevision] != newCluster.Annotations[annotationStaticCredentialsRevision]
		},
	}
	// status.lastSeen is refreshed on every connected observation, so an
	// unfiltered primary watch re-enters Reconcile on its own status write and
	// RequeueAfterShort never paces anything. /status writes do not bump
	// generation; metadata-only edits are picked up by that periodic tick.
	bldr := ctrl.NewControllerManagedBy(mgr).
		For(&garagev1beta1.GarageNode{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&appsv1.StatefulSet{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.Secret{}).
		Owns(&corev1.Service{}).
		Watches(
			&garagev1beta2.GarageCluster{},
			handler.EnqueueRequestsFromMapFunc(r.nodesForCluster),
			builder.WithPredicates(clusterTemplatePredicate),
		).
		Watches(
			&corev1.ConfigMap{},
			handler.EnqueueRequestsFromMapFunc(r.nodesForClusterConfigResource),
		).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(r.nodesForClusterConfigResource),
		).
		Watches(
			&corev1.Pod{},
			handler.EnqueueRequestsFromMapFunc(r.nodeForManagedPod),
		).
		// Completion or failure of a CSI ModifyVolume call changes only PVC
		// status, so the condition would otherwise lag by the periodic requeue.
		Watches(
			&corev1.PersistentVolumeClaim{},
			handler.EnqueueRequestsFromMapFunc(r.nodeForManagedPVC),
			builder.WithPredicates(pvcVolumeAttributesPredicate()),
		)
	if r.ClusterScoped {
		bldr = bldr.Watches(
			&corev1.Node{},
			handler.EnqueueRequestsFromMapFunc(r.nodesForKubernetesNode),
			builder.WithPredicates(predicate.LabelChangedPredicate{}),
		)
	}
	return bldr.
		Named("garagenode").
		Complete(r)
}

// nodesForKubernetesNode fans a topology-label event out only to operator
// managed Pods that are currently scheduled on that exact Kubernetes Node.
// nodeForManagedPod preserves the StatefulSet/DaemonSet ownership boundary and
// derives the durable GarageNode key for both workload shapes.
func (r *GarageNodeReconciler) nodesForKubernetesNode(ctx context.Context, obj client.Object) []reconcile.Request {
	kubernetesNode, ok := obj.(*corev1.Node)
	if !ok || kubernetesNode.Name == "" {
		return nil
	}
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.MatchingLabels{labelAppManagedBy: operatorName}); err != nil {
		return nil
	}
	seen := make(map[types.NamespacedName]struct{})
	out := make([]reconcile.Request, 0)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Spec.NodeName != kubernetesNode.Name {
			continue
		}
		for _, request := range r.nodeForManagedPod(ctx, pod) {
			if _, duplicate := seen[request.NamespacedName]; duplicate {
				continue
			}
			seen[request.NamespacedName] = struct{}{}
			out = append(out, request)
		}
	}
	return out
}

// nodeForManagedPod maps both managed storage implementations back to their
// durable GarageNode identity. The map is intentionally label- and
// controller-owner-gated: a matching event only enqueues reconciliation, while
// daemonSetPodForNode/statefulSetPodForNode still prove the exact live workload
// UID before any status or layout change is accepted.
func (r *GarageNodeReconciler) nodeForManagedPod(_ context.Context, obj client.Object) []reconcile.Request {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return nil
	}
	labels := pod.GetLabels()
	if labels[labelAppManagedBy] != operatorName {
		return nil
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return nil
	}

	// PVC, SMB, and unified gateway Pods are indirectly owned by GarageNode
	// through a same-name StatefulSet. labelGarageNode is stable across Pod
	// replacement and avoids depending on the `<node>-0` naming convention.
	if nodeName := labels[labelGarageNode]; nodeName != "" {
		if owner.Kind != kindStatefulSet {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{
			Name: nodeName, Namespace: pod.Namespace,
		}}}
	}

	// A node-local-pool Pod is directly owned by a DaemonSet and has no
	// labelGarageNode because one template represents many identities. Its
	// deterministic GarageNode name is keyed by the cluster, pool, and the
	// Kubernetes Node on which the Pod was scheduled.
	clusterName := labels[labelCluster]
	nodeLocalPoolName := labels[labelNodeLocalPool]
	if owner.Kind != daemonSetKind ||
		labels[labelTier] != tierStorage ||
		labels[labelStorageGroup] != storageGroupNodeLocal ||
		clusterName == "" || nodeLocalPoolName == "" || pod.Spec.NodeName == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{
		Name:      nodeLocalPoolGarageNodeName(clusterName, nodeLocalPoolName, pod.Spec.NodeName),
		Namespace: pod.Namespace,
	}}}
}

// nodesForCluster maps a GarageCluster event to reconcile requests for every
// GarageNode whose ClusterRef points at it.
func (r *GarageNodeReconciler) nodesForCluster(ctx context.Context, obj client.Object) []reconcile.Request {
	cluster, ok := obj.(*garagev1beta2.GarageCluster)
	if !ok {
		return nil
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := r.List(ctx, nodes, client.InNamespace(cluster.Namespace)); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range nodes.Items {
		n := &nodes.Items[i]
		// Cross-namespace ClusterRef is supported, but the common case keeps
		// node + cluster co-located. Match by name (and matching namespace
		// when ClusterRef.Namespace is explicitly set).
		if n.Spec.ClusterRef.Name != cluster.Name {
			continue
		}
		if n.Spec.ClusterRef.Namespace != "" && n.Spec.ClusterRef.Namespace != cluster.Namespace {
			continue
		}
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: n.Name, Namespace: n.Namespace}})
	}
	return out
}

// nodesForClusterConfigMap maps a cluster-shared ConfigMap (<cluster>-config)
// to reconcile requests for every GarageNode in the same namespace whose
// ClusterRef matches. Gated on operator-stamped labels so unrelated CMs in
// the namespace don't wake every GarageNode on every CM change.
//
// Naming: the cluster controller writes the shared CM as `<cluster>-config`
// (see labelsForCluster + writeConfigMap in garagecluster_controller.go),
// labelled with {labelCluster: <cluster>, labelAppManagedBy: operator}. We
// match on the labels first to avoid useless wake-ups, then verify the
// name matches the cluster-shared convention so we don't fan out for the
// `<cluster>-gateway-config` CM (which only the edge gateway StatefulSet consumes).
func (r *GarageNodeReconciler) nodesForClusterConfigResource(ctx context.Context, obj client.Object) []reconcile.Request {
	if _, configMap := obj.(*corev1.ConfigMap); !configMap {
		if _, secret := obj.(*corev1.Secret); !secret {
			return nil
		}
	}
	if obj == nil {
		return nil
	}
	labels := obj.GetLabels()
	clusterName := labels[labelCluster]
	if clusterName == "" || labels[labelAppManagedBy] != operatorName {
		return nil
	}
	// Per-node revisions are already covered by Owns for both kinds. Fan out
	// only the exact shared base revision (plus its legacy fixed-name form); the
	// historical gateway-only resource has no GarageNode consumer.
	sharedBaseName := clusterName + "-config"
	baseName := obj.GetAnnotations()[annotationGarageConfigBaseName]
	if baseName == "" && obj.GetName() == sharedBaseName {
		baseName = sharedBaseName
	}
	if baseName != sharedBaseName {
		return nil
	}
	cluster := &garagev1beta2.GarageCluster{}
	if err := r.Get(ctx, types.NamespacedName{Name: clusterName, Namespace: obj.GetNamespace()}, cluster); err != nil ||
		!metav1.IsControlledBy(obj, cluster) {
		return nil
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := r.List(ctx, nodes, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if n.Spec.ClusterRef.Name != clusterName {
			continue
		}
		if n.Spec.ClusterRef.Namespace != "" && n.Spec.ClusterRef.Namespace != obj.GetNamespace() {
			continue
		}
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: n.Name, Namespace: n.Namespace}})
	}
	return out
}
