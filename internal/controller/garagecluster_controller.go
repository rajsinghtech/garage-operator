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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"net/url"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

const (
	garageClusterFinalizer = "garagecluster.garage.rajsingh.info/finalizer"
	defaultGarageImage     = "dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013"
	defaultGarageTag       = "v2.6.0"
	defaultS3Region        = "garage"
	defaultAppName         = "garage"

	// envGarageNodeHost is the name of the env var Garage reads at startup to
	// learn its own externally-routable host (set from the pod IP via downward API).
	envGarageNodeHost = "GARAGE_NODE_HOST"

	// Garage, by default looks for a config file at /etc/garage.toml
	// Exposing the config map there is not possible without a subPath mount, meaning
	// changes to the configmap would not be propagated to existing pods.
	// So we use a different path and set the appropriate env var instead
	envGarageConfigFile      = "GARAGE_CONFIG_FILE"
	garageConfigFileLocation = configMountPath + "/" + configFileName

	// Health status constants
	healthStatusHealthy = "healthy"

	// connectErrUnknown is the fallback message when ConnectClusterNodes
	// returns Success=false without an explicit error string.
	connectErrUnknown = "unknown"

	annotationRPCIdentitySHA256 = "garage.rajsingh.info/rpc-identity-sha256"
	annotationRPCIdentitySource = "garage.rajsingh.info/rpc-identity-source"
)

// GarageClusterReconciler reconciles a GarageCluster object
type GarageClusterReconciler struct {
	client.Client
	APIReader     client.Reader
	Scheme        *runtime.Scheme
	ClusterDomain string
	DefaultImage  string
	// EventRecorder, when set, publishes Kubernetes Events such as
	// LayoutWriteBlocked. It is optional; a nil recorder only skips events.
	EventRecorder record.EventRecorder
	// ManagedPVCAdmissionDisabled is propagated to GarageNode workload and
	// storage-rollout recovery paths when the PVC finalizer admission boundary
	// is not installed.
	ManagedPVCAdmissionDisabled bool
	// LayoutMutations is shared with GarageNodeReconciler so every same-cluster
	// Garage layout writer uses one critical section.
	LayoutMutations *LayoutMutationCoordinator
	// vacBackoff rate-limits retries of an edge-gateway VolumeAttributesClass
	// update the API server rejected (feature unavailable).
	vacBackoff vacUnsupportedBackoff
	// NodeLocalPoolPrerequisites proves that the API server implements the Pod
	// scheduling-gate behavior used as the HostPath activation boundary.
	NodeLocalPoolPrerequisites NodeLocalPoolPrerequisiteChecker
	// EnableIngress and EnableGatewayAPI gate spec.admin.webUI exposure the
	// same way they gate GarageBucket website exposure (--enable-ingress,
	// --enable-gateway-api): without them the operator holds no RBAC on the
	// kind and creates nothing, reporting WebUIExposed=False instead.
	EnableIngress    bool
	EnableGatewayAPI bool
	// layoutHistoryGetter is a test seam for the automatic layout-mutation
	// barrier. Production reconcilers leave it nil and read Garage's live Admin
	// API through GetGarageClient.
	layoutHistoryGetter func(context.Context, *garagev1beta2.GarageCluster) (*garage.LayoutHistoryResponse, error)
	// nodeLocalPoolLayoutGetter is a test seam for cold-start recovery. Production
	// uses Garage's live committed layout to identify selected HostPath members
	// whose roles already exist and whose processes therefore need to start
	// together before that layout can converge.
	nodeLocalPoolLayoutGetter func(context.Context, *garagev1beta2.GarageCluster) (*garage.ClusterLayout, error)
	// nodeLocalServiceHoldHealthCheck is a test seam for the live Garage health
	// check immediately before stopping one node-local Pod.
	nodeLocalServiceHoldHealthCheck func(context.Context, *garagev1beta2.GarageCluster) error
	// nodeLocalPoolRolloutStateGetter is a test seam for the live Garage evidence
	// required before an OnDelete node-local-pool rollout stops one identity.
	nodeLocalPoolRolloutStateGetter func(context.Context, *garagev1beta2.GarageCluster) (*nodeLocalPoolRolloutGarageState, error)
	// garagePeerHealthGetter is a test seam for reading one exact Pod's own
	// GetClusterHealth view before a deliberate process stop (#733).
	garagePeerHealthGetter func(context.Context, *corev1.Pod) (*garage.ClusterHealth, error)
	// Test seams for the upstream object-block migration barrier. Production
	// reads workers from every current storage node, launches exact Blocks repair
	// transactions, and uses the RPC-derived default quiet period.
	blockResyncObservationGetter func(context.Context, *garage.Client) (*blockResyncObservation, error)
	blockRepairLauncher          func(context.Context, *garage.Client, string) error
	clusterHealthGetter          func(context.Context, *garage.Client) (*garage.ClusterHealth, error)
	blockResyncQuietPeriod       time.Duration
	// redundancyClock is a test seam for the full-redundancy proof (#474).
	redundancyClock func() time.Time
	// importDeferrals tracks bounded deferrals of a federated import to the
	// peer site chosen by the import tie-break; federatedImportClock is its
	// test seam.
	importDeferrals      federatedImportDeferrals
	federatedImportClock func() time.Time
	// Test seam for first-upgrade static Admin-token verification. Production
	// sends the token only to the exact ownership-proven Pod set.
	staticAdminTokenProbe func(context.Context, string, string) error
	// ClusterScoped is true when the manager caches/watches all namespaces
	// (no --watch-namespaces). A namespace-scoped Role cannot authorize
	// access to the cluster-scoped Node resource, so the Node watch/List used
	// by clusters with DaemonSet node-local pools is only safe to use when this is true.
	ClusterScoped bool
	// WatchNamespaces is the exact namespace set configured on a namespace-scoped
	// manager. Finalization uses it for authoritative per-namespace APIReader
	// discovery without requiring an unauthorized cluster-wide List.
	WatchNamespaces []string
}

// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garageclusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garageclusters/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=garage.rajsingh.info,resources=garageclusters/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=get;list;watch;create;update;patch;delete
// ReplicaSets are read-only: the released-environment migration walks
// Deployment -> ReplicaSet -> Pod to prove which live Garage processes share an
// RPC identity. The operator never creates or mutates a ReplicaSet.
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=pods,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups=core,resources=nodes,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=core,resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=monitoring.coreos.com,resources=servicemonitors,verbs=get;list;watch;create;update;patch;delete

func (r *GarageClusterReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	result, err := r.reconcileGarageCluster(ctx, req)
	return r.requeueSuccessfulGarageClusterResult(ctx, req, result, err)
}

// reconcileGarageCluster is the body of Reconcile. Its successful results are
// passed through requeueSuccessfulGarageClusterResult, because the primary
// watch ignores status-only updates (garageClusterPrimaryPredicate).
func (r *GarageClusterReconciler) reconcileGarageCluster(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = withNodeLocalPoolPrerequisiteSession(ctx)
	log := logf.FromContext(ctx)
	_ = log // Used in sub-functions via context

	cluster := &garagev1beta2.GarageCluster{}
	if err := r.Get(ctx, req.NamespacedName, cluster); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	// Finalization can persist a storage-drain transaction and immediately be
	// requeued by an older informer event. Re-read deleting objects directly from
	// the API server so a stale cached snapshot cannot forget that transaction and
	// release workloads while Garage's role-removal layout is still draining.
	if !cluster.DeletionTimestamp.IsZero() && r.APIReader != nil {
		authoritative := &garagev1beta2.GarageCluster{}
		if err := r.APIReader.Get(ctx, req.NamespacedName, authoritative); err != nil {
			if errors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, fmt.Errorf("re-reading deleting GarageCluster from the API server: %w", err)
		}
		adoptGarageClusterSnapshot(cluster, authoritative)
	}
	// layoutManagement.siteRole: Follower (#442). Mark the context so that every
	// Garage layout write below, in this reconcile and in everything it calls,
	// is refused by garage.Client. This also covers an edge/management object
	// whose canonical layout owner (connectTo.clusterRef chain) is a Follower.
	ctx = withLayoutSiteGuard(ctx, r.safetyReader(), cluster)
	if cluster.DeletionTimestamp.IsZero() && cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.ClusterRef != nil {
		if cluster.Spec.ConnectTo.ClusterRef.KubeConfigSecretRef != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf(
				"spec.connectTo.clusterRef.kubeConfigSecretRef is not supported; the operator can reference GarageClusters only through its configured Kubernetes client",
			))
		}
		if namespace := cluster.Spec.ConnectTo.ClusterRef.Namespace; namespace != "" && namespace != cluster.Namespace {
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf(
				"spec.connectTo.clusterRef.namespace must be empty or match metadata.namespace",
			))
		}
		if err := garageconfig.ValidateNamespacedObjectReference(
			cluster.Spec.ConnectTo.ClusterRef.Name,
			cluster.Spec.ConnectTo.ClusterRef.Namespace,
			"spec.connectTo.clusterRef",
		); err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, err)
		}
	}
	if cluster.DeletionTimestamp.IsZero() {
		if err := validateGarageClusterRuntimeConfig(cluster); err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("invalid Garage configuration: %w", err))
		}
	}
	if cluster.DeletionTimestamp.IsZero() {
		// Strictly re-validate user-supplied pod extras before any workload is
		// rendered: admission may be disabled, and the managed-claim check needs
		// the API. Invalid extras fail closed (PodExtrasValid=False, no workload
		// update, slow retry) without changing the phase.
		blocked, err := r.reconcilePodExtrasCondition(ctx, cluster)
		if err != nil {
			return ctrl.Result{}, err
		}
		if blocked {
			return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
		}
	}
	referencedLayoutBoundaryActive, err := r.rehydrateLayoutOwnerRollout(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Handle deletion
	if !cluster.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(cluster, garageClusterFinalizer) {
			blocked, retryAfter, prerequisiteErr := r.blockForNodeLocalPoolPrerequisites(ctx, cluster)
			if prerequisiteErr != nil {
				return ctrl.Result{}, prerequisiteErr
			}
			if blocked {
				if retryAfter <= 0 {
					retryAfter = RequeueAfterLong
				}
				return ctrl.Result{RequeueAfter: retryAfter}, nil
			}
			if err := r.finalize(ctx, cluster); err != nil {
				return ctrl.Result{}, err
			}
			controllerutil.RemoveFinalizer(cluster, garageClusterFinalizer)
			if err := r.Update(ctx, cluster); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer
	if !controllerutil.ContainsFinalizer(cluster, garageClusterFinalizer) {
		controllerutil.AddFinalizer(cluster, garageClusterFinalizer)
		if err := r.Update(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
	}
	prerequisiteBlocked, prerequisiteRetryAfter, err := r.blockForNodeLocalPoolPrerequisites(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}
	if prerequisiteBlocked {
		if prerequisiteRetryAfter <= 0 {
			prerequisiteRetryAfter = RequeueAfterLong
		}
		return ctrl.Result{RequeueAfter: prerequisiteRetryAfter}, nil
	}
	// A layout Follower cannot honor one-shot layout administration requests:
	// consume them with an event instead of leaving them to fire after a later
	// promotion.
	if layoutWritesBlocked(ctx) {
		consumed, err := r.blockLayoutAnnotationsOnFollower(ctx, cluster)
		if err != nil {
			return ctrl.Result{}, err
		}
		if consumed {
			return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
		}
		if factorMigrationActive(cluster) && cluster.Annotations[garagev1beta1.AnnotationPurgeClusterLayoutAbort] != annotationTrue {
			// Never reached through admission (demotion is rejected while a migration
			// runs); possible only if admission was bypassed. The migration state
			// machine writes the layout, so do not advance it from a Follower.
			emitLayoutEvent(r.EventRecorder, cluster, corev1.EventTypeWarning, eventReasonLayoutWriteBlocked,
				"a replication-factor migration is recorded on this layout Follower and cannot advance; promote this site or abort the migration with %s",
				garagev1beta1.AnnotationPurgeClusterLayoutAbort)
			return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
		}
	}
	// Explicit dead-node recovery must remain reachable while the durable drain
	// it is intended to unblock is active. Process it before ordinary rollout and
	// drain boundaries, then remove the one-shot annotations only after Garage
	// confirms the cluster-wide operation.
	if cluster.Annotations != nil {
		if _, requested := cluster.Annotations[garagev1beta1.AnnotationSkipDeadNodes]; requested {
			if err := r.handleSkipDeadNodes(ctx, cluster); err != nil {
				if stderrors.Is(err, errLayoutMutationBusy) {
					log.V(1).Info("Waiting to skip dead nodes behind another layout writer", "reason", err.Error())
					return ctrl.Result{RequeueAfter: RequeueAfterPending}, nil
				}
				return ctrl.Result{}, err
			}
			delete(cluster.Annotations, garagev1beta1.AnnotationSkipDeadNodes)
			delete(cluster.Annotations, garagev1beta1.AnnotationAllowMissingData)
			if err := r.Update(ctx, cluster); err != nil {
				return ctrl.Result{}, fmt.Errorf("removing processed skip-dead-nodes annotations: %w", err)
			}
			return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
		}
	}
	if referencedLayoutBoundaryActive {
		// A clusterRef edge/management object shares the referenced Garage layout.
		// Freeze all ordinary reconciliation—including repair annotations and worker
		// variables—while that durable owner rolls a process or proves a removal.
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}

	// deletionPolicy: Drain is prepared while the GarageCluster is still a
	// normal, editable object. The annotation freezes ordinary reconciliation,
	// removes every exact local role while all processes remain online, and
	// holds here until the source/destination proof is terminal. DELETE admission
	// requires that proof, eliminating an irreversible deletionTimestamp failure
	// if Garage rejects Apply or a source disappears.
	if cluster.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue {
		prepared, err := r.prepareGarageClusterDrain(ctx, cluster)
		if !prepared {
			r.repairLocalStoragePeerMesh(ctx, cluster, "GarageCluster drain")
		}
		if err != nil {
			if stderrors.Is(err, errLayoutMutationPending) || stderrors.Is(err, errLayoutRoleDraining) ||
				stderrors.Is(err, errUnsafeLayoutRoleRemoval) {
				return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
			}
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("preparing GarageCluster Drain deletion: %w", err))
		}
		if prepared {
			return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
		}
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}

	// A positive-capacity removal owns the whole layout and freezes every
	// ordinary workload, federation, worker, annotation, and factor-migration
	// mutation. The GarageNode actor advances it; this controller only recovers
	// the post-finalizer crash window described by recoverOrphanedStorageDrain.
	storageDrainBlocked, err := r.recoverOrphanedStorageDrain(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}
	if storageDrainBlocked {
		// The drain actor waits for every storage node and partition to be
		// healthy, which needs a full RPC mesh. Keep the connect-only nudge
		// running while ordinary reconciliation is frozen.
		r.repairLocalStoragePeerMesh(ctx, cluster, "storage drain")
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}
	legacyEnvironmentMigration := legacyEnvironmentMigrationState{}
	legacyEnvironmentCheckNeeded, err := r.legacyEnvironmentMigrationNeeded(ctx, cluster, true)
	if err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed,
			fmt.Errorf("inventorying released Garage environments: %w", err))
	}
	if legacyEnvironmentCheckNeeded {
		legacyEnvironmentMigration, err = r.evaluateLegacyEnvironmentMigration(ctx, cluster, false)
		if err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed,
				fmt.Errorf("released Garage environment migration is blocked: %w", err))
		}
		if legacyEnvironmentMigration.blocked {
			return r.updateStatus(ctx, cluster, PhaseFailed,
				fmt.Errorf("released Garage environment migration is waiting: %s", legacyEnvironmentMigration.message))
		}
	}
	if err := validateGarageClusterRuntimeSafety(cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed,
			fmt.Errorf("refusing ordinary reconciliation of a released unsafe GarageCluster: %w", err))
	}

	// Replay a persisted pod handoff before rendering ConfigMaps or workload
	// templates. This ordering makes recovery stable across manager/operator
	// upgrades: the recorded desired hashes remain authoritative until the exact
	// h1 replacement completes, then normal reconciliation may render h2.
	rolloutRecoveryTokenAttempted := false
	var rolloutRecoveryTokenErr error
	if cluster.Status.StorageRollout != nil {
		if err := r.rollForwardStorageRollout(ctx, cluster); err != nil {
			if stderrors.Is(err, errLayoutMutationPending) {
				// Coordinator contention is a safety wait, not a failed
				// reconciliation. Keep the durable rollout boundary intact, but
				// allow the connection-only federation pass to repair stale RPC
				// addresses while the rollout waits for its exact actor or layout
				// writer. It deliberately does not import roles or stage/apply a
				// layout change.
				r.tryProcessConnectNodesAnnotationDuringGuard(ctx, cluster)
				r.reconcileFederationConnections(ctx, cluster)
				r.repairLocalStoragePeerMesh(ctx, cluster, "storage rollout")
				return r.updateStatusAfterStorageRolloutContention(ctx, cluster, err)
			}
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("rolling forward failed storage workload: %w", err))
		}
		// A replacement normally retains its metadata, but storage backends are
		// heterogeneous and need not preserve the full-copy token row. Reconnect
		// the rolled-forward process with its mounted static credential before
		// asking that exact Pod set to authenticate dynamically.
		if clusterControllerOwnsBootstrap(cluster) && garageNodesOwnStorageLayout(cluster) {
			if err := r.bootstrapCluster(ctx, cluster); err != nil {
				log.V(1).Info("Local storage peers are not connected on the active rollout Pod set yet", "error", err)
			}
		}
		// A replacement GarageNode publishes its new observedPodUid through an
		// Admin client. Once a dynamic operator token is authoritative, that
		// client deliberately rejects a Pod set whose exact UID hash has not yet
		// been verified. Refresh the token proof before rollout recovery waits on
		// the GarageNode status, otherwise both controllers wait on one another:
		// the node needs the refreshed token to publish the UID, and recovery
		// needs the published UID before normal token reconciliation can resume.
		// Verification is retryable just like the ordinary post-bootstrap path;
		// the durable rollout actor remains the safety boundary while the token
		// row reaches the replacement process.
		rolloutRecoveryTokenAttempted = true
		rolloutRecoveryTokenErr = r.reconcileOperatorAdminToken(ctx, cluster)
		if rolloutRecoveryTokenErr != nil {
			log.V(1).Info("Operator dynamic Admin token is not ready on the active storage rollout Pod set", "error", rolloutRecoveryTokenErr)
		}
	}
	rolloutBlocked, err := r.recoverStorageRollout(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}
	if rolloutBlocked {
		if rolloutRecoveryTokenAttempted {
			r.reportOperatorAdminTokenCondition(ctx, cluster, rolloutRecoveryTokenErr)
		}
		// A persisted rollout can be waiting on an unreachable federated peer.
		// RPC reconnect is a read/repair operation and is safe during this
		// boundary; layout imports and mutations remain blocked until the exact
		// rollout proof completes.
		r.tryProcessConnectNodesAnnotationDuringGuard(ctx, cluster)
		r.reconcileFederationConnections(ctx, cluster)
		result, statusErr := r.updateStatusFromCluster(ctx, cluster)
		if statusErr != nil {
			return result, statusErr
		}
		if result.RequeueAfter == 0 || result.RequeueAfter > RequeueAfterError {
			result.RequeueAfter = RequeueAfterError
		}
		return result, nil
	}

	if cluster.Spec.Maintenance != nil && cluster.Spec.Maintenance.Suspended {
		log.Info("Reconciliation paused")
		return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
	}
	usesNodeDerivedZones := cluster.Spec.ZoneFrom != nil &&
		(hasNodeLocalPools(cluster) || (cluster.HasStorageTier() &&
			effectiveStorageLayoutPolicy(cluster) != LayoutPolicyManual && cluster.Spec.Storage.Replicas > 0))
	if usesNodeDerivedZones && !r.ClusterScoped {
		return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf(
			"spec.zoneFrom requires a cluster-scoped operator install because Kubernetes Node labels are the topology source; redeploy without --watch-namespaces/WATCH_NAMESPACE",
		))
	}

	// Management handle (#269): spec.connectTo only, no storage/gateway tier. The
	// operator owns no workload here — it only manages the external Garage's
	// Admin-API state (buckets/keys/layout). Handle it before the tier reconcile,
	// which would otherwise try to build a managed Service, ConfigMap, RPC secret,
	// and StatefulSets that must not exist for a handle.
	if cluster.IsManagementHandle() {
		return r.reconcileManagementHandle(ctx, cluster)
	}
	// Ensure RPC secret exists
	if _, err := r.ensureRPCSecret(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}
	if legacyEnvironmentMigration.completeRPCSnapshot {
		if err := r.completeLegacyRPCEnvironmentMigration(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
	}
	// Create or update ConfigMap(s) and get config hashes for pod restart triggering.
	// Storage and gateway tiers may use different rpc_public_addr values when both
	// are declared with a gateway-specific spec.gateway.rpcPublicAddr.
	//
	// This deliberately runs before the first static credential snapshot. The
	// snapshot's first-upgrade proof requires the exact managed StatefulSet/Pod
	// set, while a manually declared GarageNode cannot create that workload until
	// this immutable ConfigMap revision exists. buildConfigContext is safe here:
	// without a persisted snapshot it reads the configured Consul source directly,
	// and the RPC identity was ensured above. This ordering lets one GitOps wave
	// make progress instead of leaving the cluster and nodes waiting on each other.
	// The cluster-level Reconcile no longer drives a default storage STS
	// directly, but its ConfigMap must still be reconciled so per-node
	// StatefulSets pick it up. Named node-local pools receive independent hashes.
	gatewayConfigHash, nodeLocalPoolConfigHashes, err := r.reconcileConfigMap(ctx, cluster)
	if err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}

	// Garage reads static admin/metrics and Consul credentials only at startup.
	// Publish one immutable content-addressed revision before rendering any
	// workload so kubelet source projection cannot change bytes underneath a
	// process that will never reload them. The first pass above intentionally
	// makes the workload possible; if publishing the snapshot changes the pin,
	// render once more so credential rotation and the first successful bootstrap
	// use the new snapshot in the same reconcile.
	pinnedRevisionBeforeSnapshot := cluster.Annotations[annotationStaticCredentialsRevision]
	if _, err := r.ensureStaticCredentialSnapshot(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}
	if err := r.retireUndesiredOperatorTokens(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}
	if cluster.Annotations[annotationStaticCredentialsRevision] != pinnedRevisionBeforeSnapshot {
		gatewayConfigHash, nodeLocalPoolConfigHashes, err = r.reconcileConfigMap(ctx, cluster)
		if err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, err)
		}
	}

	// Headless RPC Service, publicEndpoint RPC Service(s), then the primary
	// API Service — see reconcileClusterServices for why the order matters.
	if err := r.reconcileClusterServices(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}

	// Reconcile PodDisruptionBudget for the storage tier (covers all per-node
	// STSes via cluster+tier label selector, since each per-node STS has 1
	// replica and a per-STS PDB would be meaningless).
	if err := r.reconcileTierPodDisruptionBudget(ctx, cluster, tierStorage); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}
	// Reconcile PodDisruptionBudget for the gateway tier (gateway pods serve
	// S3/Admin traffic but hold no data, so a PDB protects request availability
	// across node drains, not durability).
	if err := r.reconcileTierPodDisruptionBudget(ctx, cluster, tierGateway); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}

	// Per-tier gateway Service is created only for unified clusters (both
	// storage + gateway). Without a storage tier the primary <cr> already
	// targets the gateway pods, so a sibling Service would be redundant.
	if cluster.HasStorageTier() && cluster.HasGatewayTier() {
		if err := r.reconcileGatewayAPIService(ctx, cluster); err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, err)
		}
	} else {
		if err := r.deleteGatewayAPIService(ctx, cluster); err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, err)
		}
	}

	// Coordinated replication-factor migration (purge-cluster-layout). When active,
	// the operator owns the storage StatefulSets and drives a multi-phase purge +
	// layout rebuild. It runs AFTER the ConfigMap is refreshed with the new factor
	// (so restarted pods read it) but BEFORE the per-tier workload reconciliation,
	// returning early so the normal path does not race the purge.
	if factorMigrationActive(cluster) {
		// Refresh the dynamic operator token proof first, for the same reason
		// rollout recovery does above: once that token is authoritative, an Admin
		// client rejects a Pod set whose exact UID hash has not been verified. The
		// purge deliberately restarts every storage process, so the incarnation set
		// always changes — and because this branch returns early, the ordinary token
		// reconciliation below is never reached. Without this, RebuildingLayout
		// waits forever for an Admin client that nothing can re-verify while the
		// per-node controllers are suspended. Best-effort: during ScalingDown and
		// Purging the pods are intentionally gone, so failure here is expected and
		// the phase handlers keep their own retry/stuck bounds.
		tokenErr := r.reconcileOperatorAdminToken(ctx, cluster)
		if tokenErr != nil {
			log.V(1).Info("Operator dynamic Admin token is not ready on the factor-migration Pod set", "error", tokenErr)
		}
		r.reportOperatorAdminTokenCondition(ctx, cluster, tokenErr)
		return r.reconcileFactorMigration(ctx, cluster)
	}

	// Reconcile workloads for each declared tier.
	//
	// Layout policy semantics (post-#190):
	//   - Manual: user-managed GarageNode CRs own each node's StatefulSet; the
	//     operator skips storage-tier workload reconciliation entirely.
	//   - Auto:   operator-managed GarageNode CRs (one per storage replica) own
	//     each node's StatefulSet. Existing pre-#190 single-STS clusters are
	//     migrated automatically on first reconcile.
	//
	// In both cases the cluster-level storage StatefulSet (`<name>`) is no
	// longer created post-#190. Unified gateways likewise use one GarageNode-owned
	// StatefulSet per identity; edge gateways retain one cluster-level StatefulSet.
	// Default StatefulSet/PVC group — gated on the STORAGE tier's effective layout
	// policy (spec.storage.layoutPolicy, else the cluster default). Named
	// node-local pools are additive and reconciled independently below, so a
	// Manual default pool (for SMB/heterogeneous GarageNodes) can coexist with
	// operator-managed local-disk pools.
	if effectiveStorageLayoutPolicy(cluster) != LayoutPolicyManual {
		switch {
		case cluster.HasStorageTier():
			// Auto mode: migrate any pre-#190 legacy storage STS, then reconcile
			// the per-node GarageNodes that replace it.
			if err := r.migrateLegacyStorageSTSIfNeeded(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("legacy STS migration: %w", err))
			}
			if err := r.reconcileAutoModeStorageNodes(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, err)
			}
		default:
			// No storage tier declared — clean up any leftover legacy STS and
			// default-pool operator-owned child GarageNodes. Retired DaemonSet
			// pools drain through their independent reconciler below.
			if err := r.deleteStorageStatefulSet(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, err)
			}
			if err := r.deleteAutoModeStorageNodes(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, err)
			}
		}
	} else if err := r.ejectAutoModeStorageNodes(ctx, cluster); err != nil {
		// Manual storage: if the previous policy was Auto and operator-owned
		// storage GarageNodes still exist, eject them so the user can take over.
		return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("ejecting Auto-mode storage GarageNodes: %w", err))
	}
	if storageDrainConditionActive(cluster) {
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}

	// Named local-disk pools remain operator-managed under either Auto or
	// Manual default-pool policy. Calling this with an empty desired list is
	// intentional: removed pools keep their pods online while GarageNode
	// finalizers drain roles, then their activation labels/resources are
	// cleaned up.
	if err := r.reconcileNodeLocalPools(ctx, cluster, nodeLocalPoolConfigHashes); err != nil {
		if stderrors.Is(err, errLayoutMutationPending) {
			r.tryProcessConnectNodesAnnotationDuringGuard(ctx, cluster)
			r.repairLocalStoragePeerMesh(ctx, cluster, "node-local pool layout operation")
			return r.updateStatusAfterNodeLocalPoolContention(ctx, cluster, err)
		}
		return r.updateStatus(ctx, cluster, PhaseFailed, err)
	}
	if storageDrainConditionActive(cluster) {
		r.repairLocalStoragePeerMesh(ctx, cluster, "storage drain")
		return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
	}

	// Gateway tier — gated on the cluster-level layout policy (no per-tier
	// override; the gateway tier follows spec.layoutPolicy).
	//   - Unified cluster (storage + gateway): the gateway tier runs as
	//     per-node GarageNodes (gateway:true) whose layout lives on the LOCAL
	//     cluster, exactly like the storage tier. The legacy cluster-level
	//     gateway StatefulSet is removed; gateway pods get capacity=nil layout
	//     roles via the GarageNode controller (the #209 fix).
	//   - Edge / standalone gateway (gateway-only + connectTo): the layout
	//     lives on a REMOTE storage cluster, so we keep the cluster-level
	//     StatefulSet + gateway-connection path that already handles remote
	//     admin routing.
	var gatewayVolumeAttributeStates []vacClaimState
	if cluster.Spec.LayoutPolicy != LayoutPolicyManual {
		if cluster.HasGatewayTier() {
			if cluster.HasStorageTier() {
				// #221: before tearing down the pre-#210 cluster-level gateway STS,
				// adopt its metadata PVCs into per-node GarageNodes so the gateway
				// node_key (identity) survives the upgrade. The migration
				// orphan-deletes the old STS itself, so the subsequent
				// deleteGatewayStatefulSet is a no-op (NotFound) on the happy path.
				if err := r.migrateLegacyGatewaySTSIfNeeded(ctx, cluster); err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("legacy gateway STS migration: %w", err))
				}
				if err := r.deleteGatewayStatefulSet(ctx, cluster); err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, err)
				}
				if err := r.reconcileAutoModeGatewayNodes(ctx, cluster); err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, err)
				}
			} else {
				if err := r.deleteAutoModeGatewayNodes(ctx, cluster); err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, err)
				}
				if err := r.reconcileGatewayStatefulSet(ctx, cluster, gatewayConfigHash); err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, err)
				}
				// The gateway claim template is immutable and only a create-time
				// hint: apply a changed volumeAttributesClassName to the bound
				// claims in place. Only an unprovable claim identity is fatal.
				states, err := r.reconcileGatewayPVCAttributes(ctx, cluster)
				if err != nil {
					return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("reconciling gateway PVC volume attributes: %w", err))
				}
				gatewayVolumeAttributeStates = states
			}
		} else {
			if err := r.deleteGatewayStatefulSet(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, err)
			}
			if err := r.deleteAutoModeGatewayNodes(ctx, cluster); err != nil {
				return r.updateStatus(ctx, cluster, PhaseFailed, err)
			}
		}
	} else if err := r.ejectAutoModeGatewayNodes(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("ejecting Auto-mode gateway GarageNodes: %w", err))
	}
	// Informational aggregate of every generated claim's VolumeAttributesClass
	// state. It never feeds Ready/Phase, so a failure here only costs a log line.
	if err := r.reconcileStorageVolumeAttributesCondition(ctx, cluster, gatewayVolumeAttributeStates); err != nil {
		log.V(1).Info("Could not update StorageVolumeAttributesReady", "error", err.Error())
	}
	// Informational aggregate of rejected PVC expansions (#537). Never feeds
	// Ready/Phase; a failure here only costs a log line.
	if err := r.reconcileStoragePVCExpansionCondition(ctx, cluster); err != nil {
		log.V(1).Info("Could not update StoragePVCExpansionReady", "error", err.Error())
	}

	// New local storage processes must join the RPC mesh before Garage can
	// replicate and verify the table-backed operator token on them. Do this with
	// each Pod's mounted static credential before rollout readiness can return
	// early. bootstrapCluster delegates all layout writes back to GarageNode for
	// these topologies, so this is only a peer-connect nudge across Auto,
	// Manual/SMB, and named node-local pools.
	storagePeerBootstrapAttempted := false
	if clusterControllerOwnsBootstrap(cluster) && garageNodesOwnStorageLayout(cluster) {
		storagePeerBootstrapAttempted = true
		if err := r.bootstrapCluster(ctx, cluster); err != nil {
			log.V(1).Info("Local storage peers are not connected on the desired managed Pod set yet", "error", err)
		}
	}

	// GarageNode and node-local-pool reconciliation authenticates through the
	// dynamic operator token once it is authoritative. Refresh its exact Pod-set
	// proof after all desired workloads have been rendered but before rollout
	// readiness can return early. This covers additive scale-out, whose new
	// GarageNode/Pod is an initializing topology member rather than a persisted
	// replacement actor: without this boundary the node cannot publish its first
	// observedPodUid, while rollout readiness waits for exactly that status.
	operatorAdminTokenErr := r.reconcileOperatorAdminToken(ctx, cluster)
	if operatorAdminTokenErr != nil {
		log.V(1).Info("Operator dynamic Admin token is not ready on the desired managed Pod set", "error", operatorAdminTokenErr)
	} else {
		r.reportOperatorAdminTokenCondition(ctx, cluster, nil)
	}

	// Every GarageNode StatefulSet and node-local-pool DaemonSet is OnDelete. Drive one
	// cluster-wide handoff for PVC, Manual SMB, node-local, mixed, and unified
	// GarageNode topologies after all controllers have published their desired
	// templates. A cluster-level edge gateway StatefulSet has no per-ordinal
	// GarageNode identity record, so it retains Kubernetes' ordered Ready-gated
	// RollingUpdate behavior in this API version.
	transitionBoundary := storageRolloutMutationBoundaryActive(cluster)
	rolloutActorWasActive := cluster.Status.StorageRollout != nil
	rolloutComplete, rolloutMessage, err := r.reconcileStorageRollout(ctx, cluster)
	if err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("reconciling storage rollout: %w", err))
	}
	if !rolloutComplete {
		if cluster.Status.StorageRollout != nil {
			// ensureNodeLocalPoolRolloutExclusion already persisted the exact actor and
			// RollingOut condition atomically. Do not run bootstrap, federation, or
			// operational layout actions after beginning the outage. The explicit
			// connect-nodes request is the exception: it only repairs an RPC peer
			// address and does not touch Garage layout or workloads.
			r.tryProcessConnectNodesAnnotationDuringGuard(ctx, cluster)
			// Early returns skip the token retry below, so report this attempt.
			if operatorAdminTokenErr != nil {
				r.reportOperatorAdminTokenCondition(ctx, cluster, operatorAdminTokenErr)
			}
			if !rolloutActorWasActive {
				// Cross an immediate reconciliation boundary after the status write.
				// Durability comes from the persisted actor, not from sleeping for the
				// periodic safety interval before deleting its old Pod.
				return ctrl.Result{RequeueAfter: time.Nanosecond}, nil
			}
			return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
		}
		reason := garagev1beta1.ReasonStorageRolloutInitializing
		if transitionBoundary {
			reason = garagev1beta1.ReasonStorageRolloutWaiting
		}
		if err := r.setStorageRolloutCondition(ctx, cluster, metav1.ConditionFalse,
			reason, rolloutMessage); err != nil {
			return ctrl.Result{}, err
		}
		if transitionBoundary {
			// Do not let federation, tombstones, operational annotations, or
			// worker mutations overtake a configuration generation whose managed
			// processes have not converged. The connect-nodes annotation is an
			// RPC-only repair and has already been handled above this boundary.
			r.tryProcessConnectNodesAnnotationDuringGuard(ctx, cluster)
			if operatorAdminTokenErr != nil {
				r.reportOperatorAdminTokenCondition(ctx, cluster, operatorAdminTokenErr)
			}
			return ctrl.Result{RequeueAfter: RequeueAfterShort}, nil
		}
	} else {
		if err := r.setStorageRolloutCondition(ctx, cluster, metav1.ConditionTrue,
			garagev1beta1.ReasonStorageRolloutConverged,
			"all GarageNode and node-local-pool identities are Ready on the desired workload and configuration revisions"); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.finishNodeLocalPoolRolloutExclusion(ctx, cluster); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.cleanupObsoleteGarageConfigResources(ctx, cluster); err != nil {
			return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("cleaning obsolete Garage config resources: %w", err))
		}
	}

	// Bootstrap cluster nodes if pods are running but cluster isn't formed.
	// Storage-tier clusters now also enter this path (issue #203): per-pod RPC
	// addresses change across restarts, Garage's on-disk peer_list cache holds
	// the stale IPs, and bootstrap_peers in garage.toml is empty unless the
	// user set spec.network.bootstrapPeers. Without a periodic ConnectClusterNodes
	// nudge from the operator, post-restart pods see siblings with addr: null
	// and never reconverge. bootstrapCluster skips layout assignment for
	// storage-tier clusters internally (the per-GarageNode controller owns it),
	// so only the connect-nodes half runs here.
	if clusterControllerOwnsBootstrap(cluster) && !storagePeerBootstrapAttempted {
		if err := r.bootstrapCluster(ctx, cluster); err != nil {
			if stderrors.Is(err, errLayoutMutationBusy) {
				log.V(1).Info("Waiting to assign layout roles behind another layout writer", "reason", err.Error())
			} else {
				log.Error(err, "Failed to bootstrap cluster (will retry)")
			}
			// Don't fail reconciliation, just log and continue
		}
	}

	// Connect to remote clusters for multi-cluster federation
	r.reconcileFederation(ctx, cluster)

	// Connect gateway tier pods to storage (local or remote). Gateway pods
	// participate in the layout with capacity=nil so FullReplication writes
	// reach their local DB — required by the S3 sig-auth get_local() path.
	if cluster.HasGatewayTier() {
		r.reconcileGatewayConnection(ctx, cluster)
		r.reconcileGatewayTombstones(ctx, cluster)
	}

	// Once the initial layout and federation connections exist, bootstrap a
	// table-backed full-scope token for operator control. Failure is reported and
	// retried, but does not prevent the static bootstrap token from continuing to
	// form/connect the cluster on this pass.
	if operatorAdminTokenErr != nil {
		operatorAdminTokenErr = r.reconcileOperatorAdminToken(ctx, cluster)
		if operatorAdminTokenErr != nil {
			log.Error(operatorAdminTokenErr, "Operator dynamic Admin token is not ready yet")
		}
		r.reportOperatorAdminTokenCondition(ctx, cluster, operatorAdminTokenErr)
	}
	if err := r.reconcileOperatorMetricsToken(ctx, cluster); err != nil {
		log.Error(err, "Operator dynamic metrics token is not ready yet")
	}

	// Handle operational annotations — return error so controller-runtime requeues with backoff.
	// The annotation is retained on failure so the next reconcile retries the operation.
	if err := r.handleOperationalAnnotations(ctx, cluster); err != nil {
		if stderrors.Is(err, errLayoutMutationBusy) {
			return ctrl.Result{RequeueAfter: RequeueAfterPending}, nil
		}
		return ctrl.Result{}, err
	}

	// Reconcile worker variables (scrub/resync tuning) from spec.workers
	if err := r.reconcileWorkers(ctx, cluster); err != nil {
		log.Error(err, "Failed to reconcile worker variables")
		// Non-fatal: worker tuning failure shouldn't block storage reconciliation
	}

	// Reconcile Prometheus ServiceMonitor
	monitoringErr := r.reconcileMonitoring(ctx, cluster)
	if monitoringErr != nil {
		log.Error(monitoringErr, "Failed to reconcile monitoring resources")
		// Non-fatal: monitoring failure shouldn't block storage reconciliation
	} else if err := r.cleanupUnusedStaticCredentialSnapshots(ctx, cluster); err != nil {
		return r.updateStatus(ctx, cluster, PhaseFailed, fmt.Errorf("cleaning obsolete static credential revisions: %w", err))
	}

	// Update status with cluster health
	return r.updateStatusFromCluster(ctx, cluster)
}

func clusterControllerOwnsBootstrap(cluster *garagev1beta2.GarageCluster) bool {
	if cluster == nil {
		return false
	}
	// Manual/SMB and node-local processes need the same RPC reconnect nudge as
	// Auto storage. This does not transfer layout ownership: bootstrapCluster
	// stops after peer connection for every GarageNode-owned storage topology.
	localStorageNodes := garageNodesOwnStorageLayout(cluster)
	gatewayAuto := cluster.HasGatewayTier() && cluster.Spec.LayoutPolicy != LayoutPolicyManual
	return localStorageNodes || gatewayAuto
}

func garageNodesOwnStorageLayout(cluster *garagev1beta2.GarageCluster) bool {
	return cluster != nil && (cluster.HasStorageTier() || cluster.HasNodeLocalPools())
}

// repairLocalStoragePeerMesh runs the connect-only half of bootstrapCluster
// while a rollout, drain or layout wait returns before the ordinary bootstrap
// call. Those waits require Garage to report every storage node and partition
// healthy, and Garage health is per node (src/rpc/system.rs:458-471). Garage
// itself stops redialing a peer after CONN_MAX_RETRIES failed attempts
// (src/net/peering.rs:24-25,574) and only resumes when it learns a new address
// (src/net/peering.rs:96-118); peers that advertise a stable rpc_public_addr
// never produce one. ConnectClusterNodes dials directly and marks the peer
// Connected on success (src/rpc/system.rs:430-443, src/net/peering.rs:622-650),
// so without this nudge such a wait can never be satisfied.
//
// For GarageNode-owned storage topologies bootstrapCluster returns right after
// the reconnect step, so this never writes the layout.
func (r *GarageClusterReconciler) repairLocalStoragePeerMesh(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	waitingFor string,
) {
	if !clusterControllerOwnsBootstrap(cluster) || !garageNodesOwnStorageLayout(cluster) {
		return
	}
	if err := r.bootstrapCluster(ctx, cluster); err != nil {
		logf.FromContext(ctx).V(1).Info("Local storage peers are not connected yet",
			"waitingFor", waitingFor, "error", err)
	}
}

// rehydrateLayoutOwnerRollout closes the manager-restart ordering gap for an
// edge gateway whose layout owner is another in-cluster GarageCluster. The
// gateway object does not carry the storage cluster's durable rollout or drain
// status, so load it before any gateway finalizer/tombstone/bootstrap path can
// acquire that shared layout key.
func (r *GarageClusterReconciler) rehydrateLayoutOwnerRollout(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (bool, error) {
	owner, err := resolveGarageLayoutOwner(ctx, r.safetyReader(), cluster)
	if err != nil {
		// Deletion must still reach finalize when a referenced storage CR was
		// removed first. A management handle owns nothing locally, and an edge
		// gateway's finalizer already treats unreachable referenced layout
		// cleanup as best effort. Live reconciliation remains fail closed.
		if errors.IsNotFound(err) && !cluster.DeletionTimestamp.IsZero() {
			return false, nil
		}
		return false, fmt.Errorf("reading canonical layout-owner GarageCluster before reconciliation: %w", err)
	}
	referencedOwner := owner.UID != cluster.UID || owner.Name != cluster.Name || owner.Namespace != cluster.Namespace
	coordinator := r.layoutMutationCoordinator()
	key := layoutOwnerKey(owner)
	if err := rehydrateNodeLocalPoolRolloutsForOwner(ctx, r.safetyReader(), coordinator, owner, r.ClusterScoped); err != nil {
		return false, err
	}
	if err := rehydrateStorageDrainsForOwner(ctx, r.safetyReader(), coordinator, owner, r.ClusterScoped, r.APIReader != nil); err != nil {
		return false, err
	}
	markerOwnedBySource, markerStatusConfirmed := coordinator.NodeLocalPoolRolloutSourceActive(key, cluster.UID)
	markerBlocksSource := coordinator.NodeLocalPoolRolloutActive(key) &&
		(!markerOwnedBySource || !markerStatusConfirmed)
	return markerBlocksSource || referencedOwner && (coordinator.StorageDrainActive(key) ||
		storageRolloutMutationBoundaryActive(owner)), nil
}

func completedCapacitylessGatewayRetirement(cluster *garagev1beta2.GarageCluster) bool {
	if cluster == nil || !cluster.HasGatewayTier() || cluster.HasStorageTier() || cluster.HasNodeLocalPools() {
		return false
	}
	proof := clusterStorageDrainProof(cluster.Status.StorageDrain)
	return proof != nil && proof.CompletedAt != nil && len(proof.RemovedStorageNodeIDs) == 0 &&
		sameStorageDrainActor(proof.Actor, storageDrainActorForCluster(cluster))
}

// reconcileManagementHandle reconciles a connection-only GarageCluster (#269):
// spec.connectTo with no storage/gateway tier. It provisions no workload — it
// resolves the external Admin API from spec.connectTo, probes reachability, and
// reflects the result on Status.Phase (Running/Pending) plus the
// ManagementHandleReady condition. Dependent GarageBucket/GarageKey CRs gate on
// Phase == Running, so this is what makes them start managing the external
// cluster's state.
func (r *GarageClusterReconciler) reconcileManagementHandle(ctx context.Context, cluster *garagev1beta2.GarageCluster) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	// Endpoints has no in-cluster Service to derive from for a management
	// handle; set by the caller before the terminal setPhase(PhaseRunning, ...)
	// call so it survives UpdateStatusWithRetry's re-fetch-and-reapply.
	var endpoints *garagev1beta2.ClusterEndpoints
	setPhase := func(phase string, cond metav1.Condition) (ctrl.Result, error) {
		apply := func() {
			cluster.Status.Phase = phase
			cond.ObservedGeneration = cluster.Generation
			meta.SetStatusCondition(&cluster.Status.Conditions, cond)
			if phase == PhaseRunning {
				cluster.Status.ObservedGeneration = cluster.Generation
			}
			if endpoints != nil {
				cluster.Status.Endpoints = endpoints
			}
		}
		apply()
		if err := UpdateStatusWithRetry(ctx, r.Client, cluster, apply); err != nil {
			return ctrl.Result{}, err
		}
		if phase == PhaseRunning {
			return ctrl.Result{RequeueAfter: RequeueAfterLong}, nil
		}
		return ctrl.Result{RequeueAfter: RequeueAfterUnhealthy}, nil
	}

	// A handle does not need an RPC identity merely to manage buckets, imported
	// keys, or layout through the Admin API. When the user does provide one,
	// however, generated GarageKey credentials must derive from the exact same
	// immutable bytes as the external cluster. Pin that source before declaring
	// the handle ready, just as managed workloads do, without inventing a
	// meaningless identity for Admin-only handles.
	rpcSource, err := r.resolveRPCSecretSource(ctx, cluster)
	if err != nil {
		return setPhase(PhasePending, metav1.Condition{
			Type:    garagev1beta1.ConditionManagementHandleReady,
			Status:  metav1.ConditionFalse,
			Reason:  garagev1beta1.ReasonReconcileFailed,
			Message: fmt.Sprintf("failed to resolve the external Garage RPC identity: %v", err),
		})
	}
	if rpcSource != nil {
		if _, err := r.ensureRPCSecret(ctx, cluster); err != nil {
			return setPhase(PhasePending, metav1.Condition{
				Type:    garagev1beta1.ConditionManagementHandleReady,
				Status:  metav1.ConditionFalse,
				Reason:  garagev1beta1.ReasonReconcileFailed,
				Message: fmt.Sprintf("failed to pin the external Garage RPC identity: %v", err),
			})
		}
	}

	client, err := GetGarageClient(ctx, r.Client, cluster, r.ClusterDomain)
	if err != nil {
		log.Info("Management handle: cannot build admin client", "error", err.Error())
		return setPhase(PhasePending, metav1.Condition{
			Type:    garagev1beta1.ConditionManagementHandleReady,
			Status:  metav1.ConditionFalse,
			Reason:  garagev1beta1.ReasonAdminTokenMissing,
			Message: fmt.Sprintf("failed to build admin client from spec.connectTo: %v", err),
		})
	}

	if _, err := client.GetClusterStatus(ctx); err != nil {
		log.Info("Management handle: external Garage Admin API not reachable", "error", err.Error())
		return setPhase(PhasePending, metav1.Condition{
			Type:    garagev1beta1.ConditionManagementHandleReady,
			Status:  metav1.ConditionFalse,
			Reason:  garagev1beta1.ReasonAdminUnreachable,
			Message: fmt.Sprintf("external Garage Admin API not reachable (will retry): %v", err),
		})
	}

	// Derive the S3 endpoint from the Admin API host (same host, S3 port)
	// so COSI's getS3Endpoint has something to read. Best effort: assumes
	// both APIs share a host, which doesn't hold for every topology.
	if cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.AdminAPIEndpoint != "" {
		if adminURL, err := url.Parse(cluster.Spec.ConnectTo.AdminAPIEndpoint); err == nil && adminURL.Hostname() != "" {
			s3URL := *adminURL
			s3URL.Host = rpcAddr(adminURL.Hostname(), getS3Port(cluster))
			endpoints = &garagev1beta2.ClusterEndpoints{
				S3:    s3URL.String(),
				Admin: cluster.Spec.ConnectTo.AdminAPIEndpoint,
			}
		} else if err != nil {
			log.Info("could not derive S3 endpoint from spec.connectTo.adminApiEndpoint", "error", err.Error())
		}
	}

	return setPhase(PhaseRunning, metav1.Condition{
		Type:    garagev1beta1.ConditionManagementHandleReady,
		Status:  metav1.ConditionTrue,
		Reason:  garagev1beta1.ReasonReconcileSuccess,
		Message: "external Garage Admin API reachable; managing buckets/keys/layout via spec.connectTo",
	})
}

// labelsForCluster returns the default operator-managed labels for cluster-scoped
// resources (ConfigMap, headless service, API service, RPC secret) that span both
// storage and gateway tiers. Component is taken from whichever tier exists; when
// both tiers exist, "storage" wins.
func (r *GarageClusterReconciler) labelsForCluster(cluster *garagev1beta2.GarageCluster) map[string]string {
	component := tierStorage
	if !cluster.HasStorageTier() && cluster.HasGatewayTier() {
		component = tierGateway
	}
	return map[string]string{
		labelAppName:      defaultAppName,
		labelAppInstance:  cluster.Name,
		labelAppManagedBy: operatorName,
		labelAppComponent: component,
		labelCluster:      cluster.Name,
	}
}

func (r *GarageClusterReconciler) selectorLabelsForCluster(cluster *garagev1beta2.GarageCluster) map[string]string {
	// Post-#190, both Manual and Auto storage tiers are GarageNode-owned per-node
	// StatefulSets. Those pods carry app.kubernetes.io/name=garagenode and
	// app.kubernetes.io/instance=<node-name> (not the cluster name), so the only
	// stable selector that spans the tier is the shared ownership label.
	// Gateway-tier workloads keep the shared cluster/tier labels and are reached
	// via tier-specific selectors (selectorLabelsForTier).
	return map[string]string{
		labelCluster: cluster.Name,
	}
}

// getAdminToken resolves the established-process control credential. Direct
// calls to a specific Pod must instead use mountedStaticAdminToken so a fresh
// metadata DB and mixed immutable-snapshot rollout authenticate correctly.
func (r *GarageClusterReconciler) getAdminToken(ctx context.Context, cluster *garagev1beta2.GarageCluster) (string, error) {
	if cluster.Spec.Admin == nil || cluster.Spec.Admin.AdminTokenSecretRef == nil {
		return "", nil
	}
	return GetAdminToken(ctx, r.Client, cluster)
}

// SetupWithManager sets up the controller with the Manager.
func (r *GarageClusterReconciler) SetupWithManager(mgr ctrl.Manager) error {
	secretSourceMapper := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		secret, ok := obj.(*corev1.Secret)
		if !ok {
			return nil
		}
		clusters := &garagev1beta2.GarageClusterList{}
		if err := r.List(ctx, clusters, client.InNamespace(secret.Namespace)); err != nil {
			return nil
		}
		var requests []reconcile.Request
		for i := range clusters.Items {
			cluster := &clusters.Items[i]
			references := garageClusterReferencesSecretName(cluster, secret.Name)
			if !references && cluster.Spec.ConnectTo != nil && cluster.Spec.ConnectTo.ClusterRef != nil {
				ref := cluster.Spec.ConnectTo.ClusterRef
				namespace := ref.Namespace
				if namespace == "" {
					namespace = cluster.Namespace
				}
				storage := &garagev1beta2.GarageCluster{}
				if err := r.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: namespace}, storage); err == nil {
					references = secret.Name == managedRPCSecretName(storage)
				}
			}
			if references {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
			}
		}
		return requests
	})
	secretSourcePredicate := predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSecret, oldOK := e.ObjectOld.(*corev1.Secret)
			newSecret, newOK := e.ObjectNew.(*corev1.Secret)
			return oldOK && newOK && (!equality.Semantic.DeepEqual(oldSecret.Data, newSecret.Data) ||
				!equality.Semantic.DeepEqual(oldSecret.Immutable, newSecret.Immutable) || oldSecret.Type != newSecret.Type)
		},
	}
	// PVCs are created by the StatefulSet's volumeClaimTemplates and are therefore not
	// directly owned by GarageCluster (the ownerRef points to the StatefulSet). Use a
	// label-based mapper so PVC status changes (e.g., resize completing) retrigger
	// reconciliation of the owning cluster without waiting for the next scheduled requeue.
	pvcMapper := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, obj client.Object) []reconcile.Request {
		clusterName, ok := obj.GetLabels()[labelCluster]
		if !ok || clusterName == "" {
			return nil
		}
		return []reconcile.Request{{
			NamespacedName: types.NamespacedName{Name: clusterName, Namespace: obj.GetNamespace()},
		}}
	})

	// EnqueueRequestsFromMapFunc evaluates both the old and new Node on Update.
	// That lets selector filtering retain removal/NotIn/DoesNotExist semantics
	// without waking every node-local GarageCluster for every Node label change.
	nodeMapper := handler.EnqueueRequestsFromMapFunc(r.clustersForKubernetesNode)

	// Managed pod handoffs are materialized only after a pod is scheduled. Pod
	// create/delete, UID, and readiness changes therefore enqueue the parent for
	// both node-local-pool DaemonSets and GarageNode-owned StatefulSets while a desired
	// or retiring pool keeps the cluster-wide OnDelete boundary active.
	managedStoragePodMapper := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return nil
		}
		clusterName := obj.GetLabels()[labelCluster]
		if clusterName == "" {
			return nil
		}
		cluster := &garagev1beta2.GarageCluster{}
		key := types.NamespacedName{Name: clusterName, Namespace: obj.GetNamespace()}
		if err := r.Get(ctx, key, cluster); err != nil || !storageRolloutBoundaryActive(cluster) {
			return nil
		}
		if isStorageDaemonSetPod(cluster, pod) {
			return []reconcile.Request{{NamespacedName: key}}
		}
		owner := metav1.GetControllerOf(pod)
		if pod.Labels[labelGarageNode] == "" || owner == nil || owner.Kind != kindStatefulSet {
			return nil
		}
		return []reconcile.Request{{NamespacedName: key}}
	})

	garageNodeStatefulSetMapper := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		statefulSet, ok := obj.(*appsv1.StatefulSet)
		if !ok || statefulSet.Labels[labelGarageNode] == "" {
			return nil
		}
		clusterName := statefulSet.Labels[labelCluster]
		if clusterName == "" {
			return nil
		}
		key := types.NamespacedName{Name: clusterName, Namespace: statefulSet.Namespace}
		cluster := &garagev1beta2.GarageCluster{}
		if err := r.Get(ctx, key, cluster); err != nil || !storageRolloutBoundaryActive(cluster) {
			return nil
		}
		owner := metav1.GetControllerOf(statefulSet)
		if owner == nil || owner.Kind != kindGarageNode {
			return nil
		}
		return []reconcile.Request{{NamespacedName: key}}
	})

	// An exact Manual/SMB GarageNode workload correction is an atomic new spec
	// generation and must wake its active parent rollout immediately. Filter out
	// status-only ticks (LastSeen, Conditions, ObservedPodUID), which previously
	// caused Admin API amplification and disrupted scale-down timing, and map only
	// the immutable UID recorded as the current StatefulSet actor.
	garageNodeGenerationMapper := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		node, ok := obj.(*garagev1beta1.GarageNode)
		if !ok {
			return nil
		}
		clusterNamespace := node.Namespace
		if node.Spec.ClusterRef.Namespace != "" {
			clusterNamespace = node.Spec.ClusterRef.Namespace
		}
		key := types.NamespacedName{Name: node.Spec.ClusterRef.Name, Namespace: clusterNamespace}
		cluster := &garagev1beta2.GarageCluster{}
		if err := r.Get(ctx, key, cluster); err != nil || cluster.Status.StorageRollout == nil {
			return nil
		}
		record := cluster.Status.StorageRollout
		if record.GarageNodeName != node.Name || record.GarageNodeUID != string(node.UID) {
			return nil
		}
		return []reconcile.Request{{NamespacedName: key}}
	})

	// A replacement Pod's GarageNode status handshake is part of the durable
	// rollout protocol, but status-only updates do not pass
	// GenerationChangedPredicate. Wake the parent only when one of the exact
	// fields consumed by the layout/rollout barriers changes. While an actor is
	// persisted, restrict this to that immutable GarageNode UID; during the
	// preflight phase any managed member may be the join that unblocks rollout.
	garageNodeProgressMapper := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		node, ok := obj.(*garagev1beta1.GarageNode)
		if !ok || node.Spec.External != nil {
			return nil
		}
		clusterNamespace := node.Namespace
		if node.Spec.ClusterRef.Namespace != "" {
			clusterNamespace = node.Spec.ClusterRef.Namespace
		}
		key := types.NamespacedName{Name: node.Spec.ClusterRef.Name, Namespace: clusterNamespace}
		cluster := &garagev1beta2.GarageCluster{}
		if err := r.Get(ctx, key, cluster); err != nil || !storageRolloutBoundaryActive(cluster) {
			return nil
		}
		if record := cluster.Status.StorageRollout; record != nil &&
			(record.GarageNodeName != node.Name || record.GarageNodeUID != string(node.UID)) {
			return nil
		}
		return []reconcile.Request{{NamespacedName: key}}
	})
	garageNodeProgressPredicate := predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldNode, oldOK := e.ObjectOld.(*garagev1beta1.GarageNode)
			newNode, newOK := e.ObjectNew.(*garagev1beta1.GarageNode)
			return oldOK && newOK && garageNodeRolloutProgressChanged(oldNode, newNode)
		},
	}

	bldr := ctrl.NewControllerManagedBy(mgr).
		// Status-only writes must not re-enter Reconcile; see
		// garageClusterPrimaryPredicate for what still wakes it.
		For(&garagev1beta2.GarageCluster{}, builder.WithPredicates(garageClusterPrimaryPredicate())).
		Owns(&appsv1.StatefulSet{}).
		Owns(&appsv1.Deployment{}).
		Owns(&appsv1.DaemonSet{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.Secret{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		Watches(&corev1.PersistentVolumeClaim{}, pvcMapper).
		Watches(&appsv1.StatefulSet{}, garageNodeStatefulSetMapper).
		Watches(&garagev1beta1.GarageNode{}, garageNodeGenerationMapper, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&garagev1beta1.GarageNode{}, garageNodeProgressMapper, builder.WithPredicates(garageNodeProgressPredicate)).
		Watches(&corev1.Pod{}, managedStoragePodMapper).
		Watches(&corev1.Secret{}, secretSourceMapper, builder.WithPredicates(secretSourcePredicate))

	// spec.admin.webUI routing resources: watched back to the cluster so an
	// HTTPRoute status change (Gateway Accepted/ResolvedRefs) refreshes
	// WebUIExposed. Registered only when the kind may be used, so an operator
	// without --enable-ingress / --enable-gateway-api (or without the Gateway
	// API CRDs) starts no informer and needs no RBAC for it.
	if r.EnableIngress {
		bldr = bldr.Owns(&networkingv1.Ingress{})
	}
	if r.webUIGatewayAPIEnabled() {
		bldr = bldr.Owns(&gatewayv1.HTTPRoute{})
	}

	// Node is cluster-scoped: a namespace-scoped Role can never authorize
	// List/Watch on it (RBAC only evaluates namespaced-resource requests
	// against a Role), so registering this watch there would hang cache sync
	// and crash-loop the manager. Only safe when the manager watches all
	// namespaces (see ClusterScoped). Clusters with DaemonSet node-local pools are
	// refused with an actionable error in Reconcile when running namespace-scoped;
	// zoneFrom also requires the same cluster-scoped Node read/watch contract.
	if r.ClusterScoped {
		// LabelChangedPredicate lets Create/Delete through unconditionally
		// (node join/leave) but drops Update events unless labels changed —
		// without it, routine Node status churn (kubelet heartbeats,
		// condition/capacity updates) would trigger a full GarageClusterList +
		// reconcile of every DaemonSet-storage cluster on nearly every Node
		// update, since nodeSelector matching only depends on labels.
		bldr = bldr.Watches(&corev1.Node{}, nodeMapper, builder.WithPredicates(predicate.LabelChangedPredicate{}))
	}

	return bldr.
		Named("garagecluster").
		Complete(r)
}

func garageClusterReferencesSecretName(cluster *garagev1beta2.GarageCluster, name string) bool {
	if cluster == nil || name == "" {
		return false
	}
	selectors := []*corev1.SecretKeySelector{cluster.Spec.Network.RPCSecretRef}
	if cluster.Spec.Admin != nil {
		selectors = append(selectors, cluster.Spec.Admin.AdminTokenSecretRef, cluster.Spec.Admin.MetricsTokenSecretRef)
	}
	if cluster.Spec.Discovery != nil && cluster.Spec.Discovery.Consul != nil {
		consul := cluster.Spec.Discovery.Consul
		selectors = append(selectors, consul.CACertSecretRef, consul.ClientCertSecretRef, consul.ClientKeySecretRef, consul.TokenSecretRef)
	}
	if cluster.Spec.Security != nil && cluster.Spec.Security.TLS != nil {
		tls := cluster.Spec.Security.TLS
		selectors = append(selectors, tls.CertSecretRef, tls.KeySecretRef, tls.CASecretRef)
	}
	if cluster.Spec.ConnectTo != nil {
		selectors = append(selectors, cluster.Spec.ConnectTo.RPCSecretRef, cluster.Spec.ConnectTo.AdminTokenSecretRef)
	}
	for i := range cluster.Spec.RemoteClusters {
		selectors = append(selectors, cluster.Spec.RemoteClusters[i].Connection.AdminTokenSecretRef)
	}
	for _, selector := range selectors {
		if selector != nil && selector.Name == name {
			return true
		}
	}
	for i := range cluster.Spec.ImagePullSecrets {
		if cluster.Spec.ImagePullSecrets[i].Name == name {
			return true
		}
	}
	return false
}

// garageNodeRolloutProgressChanged contains only the status fields consumed by
// the parent storage membership and exact-Pod handoff barriers. LastSeen and
// unrelated conditions deliberately do not wake a GarageCluster reconcile.
func garageNodeRolloutProgressChanged(oldNode, newNode *garagev1beta1.GarageNode) bool {
	if oldNode == nil || newNode == nil {
		return false
	}
	return oldNode.Status.NodeID != newNode.Status.NodeID ||
		oldNode.Status.ObservedPodUID != newNode.Status.ObservedPodUID ||
		oldNode.Status.ObservedGeneration != newNode.Status.ObservedGeneration ||
		oldNode.Status.Connected != newNode.Status.Connected ||
		oldNode.Status.InLayout != newNode.Status.InLayout
}

// Tier identifiers used in labels and tags.
const (
	tierStorage = "storage"
	tierGateway = "gateway"
	// tierDraining is stamped on a storage Pod that has left the layout during
	// an annotated drain so the cluster API Service (selector tier=storage)
	// stops routing S3/Admin traffic to it. The headless RPC Service selects
	// only on labelCluster, so mesh traffic continues (#535).
	tierDraining          = "draining"
	storageGroupDefault   = "default"
	storageGroupNodeLocal = "node-local"
)

// labelTier is the operator's per-tier label key.
const labelTier = "garage.rajsingh.info/tier"

// labelAPIServing marks a storage Pod that should receive the cluster API
// Service selector. Cleared during an annotated drain so node-local-pool Pods
// can leave the API Service without changing labelTier (DaemonSet selectors
// and daemonSetPodForNode require tier=storage) (#535).
const labelAPIServing = "garage.rajsingh.info/api-serving"

// labelGarageNode is the per-pod label written by the GarageNode controller
// onto its StatefulSet's pod template. Stable across pod restarts and
// independent of the StatefulSet's pod-name convention, so it's the right
// selector for per-pod Services (e.g. per-node LoadBalancer RPC).
const labelGarageNode = "garage.rajsingh.info/node"

// labelStorageGroup distinguishes the default StatefulSet/PVC/manual storage
// group from node-local pools. Services that provide one RPC address for the
// default group must not accidentally route a node-local-pool identity.
const labelStorageGroup = "garage.rajsingh.info/storage-group"

// labelCycleSibling marks a GarageNode that was provisioned by the graceful
// node-cycle state machine (#231) as the in-progress replacement for another
// node. While set, the cluster's Auto-mode scale loop must NOT manage the node
// as one of its ordinals — listAutoModeStorageNodes deliberately filters it out
// (the sibling carries no labelAppManagedBy=operator until it is promoted at the
// end of the cycle). Cleared when the original node is drained and the sibling
// takes over the layout slot.
const labelCycleSibling = "garage.rajsingh.info/cycle-sibling"

// labelAutoNodeSlot binds a promoted cycle replacement to the canonical Auto
// storage/gateway ordinal it satisfies. Names are only object identities and
// may be hash-bounded after repeated cycles; this controller-owned label is the
// stable membership slot contract. Parent ownership is always verified before
// the label is trusted.
const labelAutoNodeSlot = "garage.rajsingh.info/auto-node-slot"

// labelsForTier returns operator-managed labels scoped to a single tier. Use this
// when labelling tier-owned resources (StatefulSet / per-tier service /
// PDB) so the label selectors can target one tier without matching the other.
func (r *GarageClusterReconciler) labelsForTier(cluster *garagev1beta2.GarageCluster, tier string) map[string]string {
	labels := map[string]string{
		labelAppName:      defaultAppName,
		labelAppInstance:  cluster.Name,
		labelAppManagedBy: operatorName,
		labelAppComponent: tier,
		labelTier:         tier,
		labelCluster:      cluster.Name,
	}
	if tier == tierStorage {
		labels[labelAPIServing] = annotationTrue
	}
	return labels
}

// selectorLabelsForTier returns the minimal label set used in StatefulSet
// selectors and pod templates for a given tier.
func (r *GarageClusterReconciler) selectorLabelsForTier(cluster *garagev1beta2.GarageCluster, tier string) map[string]string {
	return map[string]string{
		labelAppName:     defaultAppName,
		labelAppInstance: cluster.Name,
		labelTier:        tier,
	}
}

// nodeBelongsToCluster checks if a node belongs to a cluster by examining its tags.
// It looks for the cluster ownership tag in the format "cluster:<name>/<namespace>".
// For backwards compatibility, it also matches on the first tag being an exact match
// of the cluster name (legacy format).
func nodeBelongsToCluster(tags []string, clusterName, namespace string) bool {
	// Primary format: "cluster:<name>/<namespace>" for unique identification
	ownershipTag := fmt.Sprintf("cluster:%s/%s", clusterName, namespace)
	for _, tag := range tags {
		if tag == ownershipTag {
			return true
		}
	}

	// Legacy format: first tag is exact cluster name (for backwards compatibility)
	// This allows existing clusters to continue working without requiring layout rebuild
	if len(tags) > 0 && tags[0] == clusterName {
		return true
	}

	return false
}

func nodeBelongsToClusterUID(tags []string, clusterUID string) bool {
	if clusterUID == "" {
		return false
	}
	want := nodeClusterUIDTagPrefix + clusterUID
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

// buildNodeTags creates the tags list for a node including the cluster ownership tag.
// Format: ["cluster:<name>/<namespace>", "tier:<tier>" (if tier non-empty), <cluster.Spec.DefaultNodeTags...>, <podName>]
// The "tier:<tier>" tag distinguishes storage from gateway entries in the
// layout for diagnostics and per-tier reconciliation logic.
func buildNodeTags(clusterName, namespace, tier string, defaultTags []string, podName string, clusterUID ...string) []string {
	tags := make([]string, 0, 4+len(defaultTags))
	// Ownership tag for unique cluster identification
	tags = append(tags, fmt.Sprintf("cluster:%s/%s", clusterName, namespace))
	if len(clusterUID) > 0 && clusterUID[0] != "" {
		tags = append(tags, nodeClusterUIDTagPrefix+clusterUID[0])
	}
	// Tier tag so the operator can identify storage vs gateway entries in a layout
	// that mixes both (unified clusters in particular).
	if tier != "" {
		tags = append(tags, "tier:"+tier)
	}
	// User-defined tags
	tags = append(tags, userNodeLayoutTags(defaultTags)...)
	// Pod name for debugging
	tags = append(tags, podName)
	return tags
}

// detectNodeConfigDrift checks if a node's current configuration differs from desired.
// Returns true if zone, tags, or capacity have drifted from the desired state.
func detectNodeConfigDrift(existing *garage.LayoutNodeRole, desiredZone string, desiredTags []string, desiredCapacity *uint64) bool {
	// Check zone drift
	if existing.Zone != desiredZone {
		return true
	}

	// Check capacity drift
	if (existing.Capacity == nil) != (desiredCapacity == nil) {
		return true
	}
	if desiredCapacity != nil && existing.Capacity != nil && *existing.Capacity != *desiredCapacity {
		return true
	}

	// Check tag drift
	if !tagSetEqual(existing.Tags, desiredTags) {
		return true
	}

	return false
}

func sameRoleCapacity(left, right *uint64) bool {
	if (left == nil) != (right == nil) {
		return false
	}
	return left == nil || *left == *right
}

// buildZoneRedundancy converts ReplicationConfig zone fields to a *garage.ZoneRedundancy.
func buildZoneRedundancy(r *garagev1beta2.ReplicationConfig) *garage.ZoneRedundancy {
	if r == nil {
		return nil
	}
	switch r.ZoneRedundancyMode {
	case "AtLeast":
		if r.ZoneRedundancyMinZones != nil {
			n := *r.ZoneRedundancyMinZones
			return &garage.ZoneRedundancy{AtLeast: &n}
		}
	case "Maximum":
		return &garage.ZoneRedundancy{Maximum: true}
	}
	return nil
}

// computePodSpecHash returns a stable 16-char hex hash of the pod spec plus the user-provided
// podAnnotations/podLabels. Adding the maps to the hash makes podAnnotation/podLabel changes
// trigger a workload update — without this, the update gate (which only compares
// the three hash annotations) would early-return and never propagate the new metadata to the
// pod template.
//
// Pass the USER-PROVIDED maps (from spec.{storage,gateway}.PodAnnotations / .PodLabels), NOT
// the merged maps that the caller writes onto the workload — the merged annotations already
// contain config-hash and this hash itself, which would be circular.
//
// encoding/json marshals Go maps in sorted key order, so the result is deterministic.
func computePodSpecHash(spec corev1.PodSpec, podAnnotations, podLabels map[string]string) string {
	hashInput := struct {
		Spec        corev1.PodSpec
		Annotations map[string]string
		Labels      map[string]string
	}{
		Spec:        spec,
		Annotations: podAnnotations,
		Labels:      podLabels,
	}
	b, _ := json.Marshal(hashInput)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}
