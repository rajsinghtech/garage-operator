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

package v1beta1

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/factormigration"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
	"github.com/rajsinghtech/garage-operator/internal/garageversion"
	"github.com/rajsinghtech/garage-operator/internal/workloadidentity"
)

var garageclusterlog = logf.Log.WithName("garagecluster-resource")

const (
	zoneRedundancyMaximum                = "Maximum"
	zoneRedundancyAtLeast                = "AtLeast"
	layoutPolicyAuto                     = "Auto"
	layoutPolicyManual                   = "Manual"
	drainPreparationAnnotation           = "garage.rajsingh.info/drain"
	forceDeleteUnrevokedTokensAnnotation = "garage.rajsingh.info/force-delete-unrevoked-operator-tokens"
	consistencyModeConsistent            = "consistent"
	defaultRPCSecretKey                  = "rpc-secret"
	defaultWebAPIScheme                  = "http"
	healthStatusHealthy                  = "healthy"
	garageNodeKind                       = "GarageNode"
	stringTrue                           = "true"
	gatewayValue                         = "gateway"
	garageRPCSecretFileEnv               = "GARAGE_RPC_SECRET_FILE"
	garageAdminTokenEnv                  = "GARAGE_ADMIN_TOKEN"
	garageAllowWorldReadableSecretsEnv   = "GARAGE_ALLOW_WORLD_READABLE_SECRETS"
	garageConfigFileEnv                  = "GARAGE_CONFIG_FILE"
	storageClassNameJSONField            = "storageClassName"
	selectorJSONField                    = "selector"
	publicEndpointTypeExternalIP         = "ExternalIP"
)

var operatorReservedLayoutTagPrefixes = garageconfig.OperatorReservedLayoutTagPrefixes

// SetupWebhookWithManager sets up the webhook with the Manager.
func (r *GarageCluster) SetupWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, r).
		WithDefaulter(&GarageClusterDefaulter{}).
		WithValidator(&GarageClusterValidator{}).
		Complete()
}

// +kubebuilder:webhook:path=/mutate-garage-rajsingh-info-v1beta1-garagecluster,mutating=true,failurePolicy=fail,sideEffects=None,groups=garage.rajsingh.info,resources=garageclusters,verbs=create;update,versions=v1beta1,name=mgarageclusterv1beta1.kb.io,admissionReviewVersions=v1

var _ admission.Defaulter[*GarageCluster] = &GarageClusterDefaulter{}

// GarageClusterDefaulter handles defaulting for GarageCluster.
type GarageClusterDefaulter struct{}

// Default implements admission.Defaulter so a webhook will be registered for the type.
func (d *GarageClusterDefaulter) Default(ctx context.Context, obj *GarageCluster) error {
	garageclusterlog.Info("default", "name", obj.Name)

	// Set default layout policy if not specified
	if obj.Spec.LayoutPolicy == "" {
		obj.Spec.LayoutPolicy = layoutPolicyAuto
	}
	// Default replication settings
	if obj.Spec.Replication == nil {
		obj.Spec.Replication = &ReplicationConfig{}
	}
	if obj.Spec.Replication.Factor == 0 {
		obj.Spec.Replication.Factor = 3
	}
	if obj.Spec.Replication.ConsistencyMode == "" {
		obj.Spec.Replication.ConsistencyMode = consistencyModeConsistent
	}
	if obj.Spec.LayoutManagement != nil && obj.Spec.LayoutManagement.Drain != nil &&
		obj.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy == "" {
		obj.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy = StorageDrainUnverifiedPeersBlock
	}

	// Enable website hosting by default with a sensible rootDomain
	if obj.Spec.WebAPI == nil {
		enabled := true
		obj.Spec.WebAPI = &WebAPIConfig{
			Enabled:    &enabled,
			Scheme:     defaultWebAPIScheme,
			RootDomain: fmt.Sprintf(".%s.%s.svc", obj.Name, obj.Namespace),
		}
	} else {
		if obj.Spec.WebAPI.Enabled == nil {
			enabled := true
			obj.Spec.WebAPI.Enabled = &enabled
		}
		if *obj.Spec.WebAPI.Enabled && obj.Spec.WebAPI.RootDomain == "" {
			obj.Spec.WebAPI.RootDomain = fmt.Sprintf(".%s.%s.svc", obj.Name, obj.Namespace)
		}
		if obj.Spec.WebAPI.Scheme == "" {
			obj.Spec.WebAPI.Scheme = defaultWebAPIScheme
		}
	}

	return nil
}

// +kubebuilder:webhook:path=/validate-garage-rajsingh-info-v1beta1-garagecluster,mutating=false,failurePolicy=fail,sideEffects=None,groups=garage.rajsingh.info,resources=garageclusters,verbs=create;update;delete,versions=v1beta1,name=vgarageclusterv1beta1.kb.io,admissionReviewVersions=v1

var _ admission.Validator[*GarageCluster] = &GarageClusterValidator{}

// GarageClusterValidator handles validation for GarageCluster.
type GarageClusterValidator struct{}

// ValidateCreate implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateCreate(ctx context.Context, obj *GarageCluster) (admission.Warnings, error) {
	garageclusterlog.Info("validate create", "name", obj.Name)
	warnings, err := obj.validateGarageCluster()
	if err != nil {
		return warnings, err
	}
	_, poolPayloadAnnotationPresent := obj.Annotations[v1beta2AnnotationNodeLocalPoolsData]
	_, gatewayPayloadAnnotationPresent := obj.Annotations[v1beta2AnnotationGatewayTierData]
	if originalGarageClusterRequestVersion(ctx) == GroupVersion.Version &&
		(poolPayloadAnnotationPresent ||
			gatewayPayloadAnnotationPresent ||
			annotationContainsNodeLocalPools(
				obj.Annotations[v1beta2AnnotationGatewayTierPresent],
			) || annotationContainsGatewayTier(obj.Annotations[v1beta2AnnotationGatewayTierPresent])) {
		return warnings, fmt.Errorf(
			"v1beta2-only conversion annotations are reserved and cannot be supplied through a v1beta1 create; use the v1beta2 API",
		)
	}
	if err := validateV1Beta1ViewAsHub(ctx, nil, obj); err != nil {
		return warnings, err
	}
	return warnings, nil
}

// validateV1Beta1ViewAsHub runs the v1beta2 (hub and storage version)
// validator against the hub form of a v1beta1 view.
//
// Both GarageCluster validating webhooks use matchPolicy: Equivalent, so the
// API server already sends every request to the v1beta2 validator as well; a
// request is admitted only when both allow it. Re-running the hub rules here
// therefore cannot reject anything the API server would admit, but it keeps the
// v1beta1 validator from silently missing a protection the hub enforces (zoneFrom
// keys, node-local pool immutability, unified gateway-tier limits, management
// handle Admin paths, the per-tier storage.layoutPolicy one-way rule, ...) when
// it is exercised on its own. Hub warnings are dropped because the v1beta2
// webhook already returns them for the same request.
func validateV1Beta1ViewAsHub(ctx context.Context, oldObj, newObj *GarageCluster) error {
	newHub, err := v1beta1ViewToHub(newObj)
	if err != nil {
		return err
	}
	validator := &v1beta2.GarageClusterValidator{}
	if oldObj == nil {
		_, err = validator.ValidateCreate(ctx, newHub)
		return err
	}
	oldHub, err := v1beta1ViewToHub(oldObj)
	if err != nil {
		return err
	}
	_, err = validator.ValidateUpdate(ctx, oldHub, newHub)
	return err
}

// v1beta1ViewToHub converts a copy of a v1beta1 view to the hub. ConvertTo
// shares ObjectMeta maps with its source and strips the conversion transport
// annotations, so the caller's object must not be passed directly.
func v1beta1ViewToHub(view *GarageCluster) (*v1beta2.GarageCluster, error) {
	hub := &v1beta2.GarageCluster{}
	if err := view.DeepCopy().ConvertTo(hub); err != nil {
		return nil, fmt.Errorf("convert v1beta1 GarageCluster to v1beta2 for validation: %w", err)
	}
	return hub, nil
}

// ValidateUpdate implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *GarageCluster) (admission.Warnings, error) {
	garageclusterlog.Info("validate update", "name", newObj.Name)

	// Check the lossless conversion envelope before ordinary shape validation.
	// A pool-only v1beta2 object legitimately projects to replicas=0 with no
	// default-group volumes in v1beta1. If a legacy client removes the envelope,
	// generic v1beta1 validation would otherwise fail first on that incomplete
	// projection and obscure the actual reserved-transport violation.
	if err := validateV1Beta1ConversionTransportUpdate(ctx, oldObj, newObj); err != nil {
		return nil, err
	}
	grandfatherManagedName, err := validateManagedGarageClusterNameUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}

	claimTemplateWarnings, err := validateV1Beta1UnsupportedClaimTemplateUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}
	gatewayStorageWarnings, err := validateV1Beta1IgnoredGatewayStorageUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}
	podLabelWarnings, err := workloadidentity.ValidatePodLabelUpdate(oldObj.Spec.PodLabels, newObj.Spec.PodLabels, "spec.podLabels")
	if err != nil {
		return nil, err
	}
	validationObj := newObj.DeepCopy()
	if grandfatherManagedName {
		validationObj.Name = "grandfathered"
	}
	clearV1Beta1UnsupportedClaimTemplates(validationObj)
	clearV1Beta1IgnoredGatewayStorage(validationObj)
	legacyVolumeWarnings, err := neutralizeLegacyV1Beta1GarageClusterVolumesForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	legacyEnvironmentWarnings, err := neutralizeLegacyV1Beta1GarageClusterEnvironmentsForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	legacyReplicaWarnings, err := neutralizeLegacyV1Beta1GarageClusterReplicaBoundForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	validationObj.Spec.PodLabels = workloadidentity.UserPodLabels(validationObj.Spec.PodLabels)
	oldDefaulted := oldObj.DeepCopy()
	_ = (&GarageClusterDefaulter{}).Default(ctx, oldDefaulted)
	allowUnchangedLegacy := equality.Semantic.DeepEqual(oldDefaulted.Spec, newObj.Spec)
	warnings, err := validationObj.validateGarageClusterWithOptions(allowUnchangedLegacy)
	warnings = append(warnings, dataPathCapacityWarnings(newObj)...)
	if grandfatherManagedName {
		warnings = append(warnings, "metadata.name is grandfathered for this non-expanding update; adding or rolling a managed workload remains blocked until the derived Kubernetes names are valid")
	}
	warnings = append(warnings, claimTemplateWarnings...)
	warnings = append(warnings, gatewayStorageWarnings...)
	warnings = append(warnings, legacyVolumeWarnings...)
	warnings = append(warnings, legacyEnvironmentWarnings...)
	warnings = append(warnings, legacyReplicaWarnings...)
	warnings = append(warnings, podLabelWarnings...)
	if err != nil {
		return warnings, err
	}
	if err := validateAdminPortUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	oldSource, newSource := v1beta1EffectiveRPCIdentitySource(oldObj), v1beta1EffectiveRPCIdentitySource(newObj)
	attachesFirstHandleSource := oldObj.isManagementHandle() && newObj.isManagementHandle() && oldSource == "" && newSource != ""
	if oldSource != newSource && !attachesFirstHandleSource && !v1beta1LegacyRPCSecretMigrationSourceChangeAllowed(oldObj, newObj) {
		return warnings, fmt.Errorf("RPC identity source is immutable after create (%s -> %s): Garage has no dual-secret bridge, so live rotation would partition a sequentially restarted mesh", oldSource, newSource)
	}
	siteRoleWarnings, err := validateLayoutSiteRoleUpdate(oldObj, newObj)
	if err != nil {
		return warnings, err
	}
	warnings = append(warnings, siteRoleWarnings...)
	if oldObj.Status.StorageDrain != nil && !equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) {
		return warnings, fmt.Errorf("spec cannot change while status.storageDrain transaction %q is active; wait for its exact actor to complete", oldObj.Status.StorageDrain.TransactionID)
	}
	if oldObj.Status.StorageDrain != nil &&
		oldObj.Annotations[drainPreparationAnnotation] != newObj.Annotations[drainPreparationAnnotation] {
		return warnings, fmt.Errorf("annotation %s cannot change while status.storageDrain transaction %q is active", drainPreparationAnnotation, oldObj.Status.StorageDrain.TransactionID)
	}
	if garageClusterNodeLocalPoolRolloutActive(oldObj) {
		if oldObj.Annotations[AnnotationRecoverStorageRollout] != "" &&
			newObj.Annotations[AnnotationRecoverStorageRollout] == "" {
			return warnings, fmt.Errorf("annotation %s cannot be removed until the exact status.storageRollout actor converges", AnnotationRecoverStorageRollout)
		}
		if !equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) {
			if !v1beta1StorageRolloutRecoverySafeSpecChange(oldObj, newObj) {
				// See the v1beta2 counterpart: this branch is gated on an in-flight
				// storage rollout, not on the recovery annotation, so naming the
				// annotation points at state that is usually absent.
				return warnings, fmt.Errorf(
					"only workload and non-topology Garage configuration may change while the managed Pod replacement of %s is in flight; "+
						"replication, layout, membership, volume/capacity, RPC identity/public routing, federation, and service topology "+
						"stay frozen until that status.storageRollout actor converges, then retry",
					v1beta1StorageRolloutActorName(oldObj.Status.StorageRollout))
			}
		}
	}
	if err := validateV1Beta1GarageLayoutOwnershipUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	if err := validateV1Beta1DefaultVolumeUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	// Manual → Auto is not supported: once a user has taken over node management,
	// the operator can't safely re-adopt their GarageNodes (they may have
	// custom per-node settings the cluster spec can't express). See issue #190.
	// Mirrored from the v1beta2 webhook — admission fires on the version the
	// caller uses, before conversion to the storage version.
	oldPolicy := oldObj.Spec.LayoutPolicy
	newPolicy := newObj.Spec.LayoutPolicy
	if oldPolicy == layoutPolicyManual && newPolicy != "" && newPolicy != layoutPolicyManual {
		return warnings, fmt.Errorf("layoutPolicy transition from Manual to Auto is not supported (one-way only) — see issue #190")
	}
	if dbWarn, err := validateV1Beta1DatabaseEngineUpdate(oldObj, newObj); err != nil {
		return warnings, err
	} else if dbWarn != "" {
		warnings = append(warnings, dbWarn)
	}
	// Same one-way rule for the per-tier storage override (mirrors v1beta2).
	// Only the default storage group carries spec.storage.layoutPolicy; an edge
	// gateway view has no storage tier in the hub.
	if !oldObj.Spec.Gateway && !newObj.Spec.Gateway && !oldObj.isManagementHandle() && !newObj.isManagementHandle() {
		oldStorage := oldObj.effectiveStorageLayoutPolicy()
		newStorage := newObj.effectiveStorageLayoutPolicy()
		if oldStorage == layoutPolicyManual && newStorage != "" && newStorage != layoutPolicyManual {
			return warnings, fmt.Errorf("spec.storage.layoutPolicy transition from Manual to Auto is not supported (one-way only) — see issue #190")
		}
	}

	// Replication factor cannot be changed after cluster creation
	oldFactor := 0
	if oldObj.Spec.Replication != nil {
		oldFactor = oldObj.Spec.Replication.Factor
	}
	newFactor := 0
	if newObj.Spec.Replication != nil {
		newFactor = newObj.Spec.Replication.Factor
	}
	if oldFactor != 0 && newFactor != oldFactor {
		if err := factormigration.ValidateUpdate(oldFactor, newFactor, newObj.Annotations); err != nil {
			return warnings, err
		}
		warnings = append(warnings, "Changing replication factor on an existing cluster requires careful data migration")
	}
	if v1beta1PositiveStorageRemoval(oldObj, newObj) {
		if !v1beta1StorageRemovalIsTopologyOnly(oldObj, newObj) {
			return warnings, fmt.Errorf("positive-capacity membership removal must be a topology-only update: apply workload and Garage configuration changes first, wait for StorageRolloutReady=True at that generation, then change only storage membership")
		}
		if v1beta1StorageDrainConsistency(oldObj) != consistencyModeConsistent {
			return warnings, fmt.Errorf("positive-capacity removal is a two-step operation: first set spec.replication.consistencyMode: consistent and wait for StorageRolloutReady=True at that generation; remove capacity in a later update")
		}
		if v1beta1StorageDrainConsistency(newObj) != consistencyModeConsistent {
			return warnings, fmt.Errorf("positive-capacity removal requires spec.replication.consistencyMode: consistent before the reversible topology edit is accepted")
		}
		if (len(oldObj.Spec.RemoteClusters) > 0 || len(newObj.Spec.RemoteClusters) > 0) &&
			(v1beta1StorageDrainPeerPolicy(oldObj) != StorageDrainUnverifiedPeersAssumeConsistent ||
				v1beta1StorageDrainPeerPolicy(newObj) != StorageDrainUnverifiedPeersAssumeConsistent) {
			return warnings, fmt.Errorf("federated positive-capacity removal is a two-step operation: set spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent and wait for the prepared generation to converge before removing capacity")
		}
		if err := v1beta1DrainReadiness(oldObj); err != nil {
			return warnings, fmt.Errorf("positive-capacity removal requires the old generation to be fully prepared before changing topology: %w", err)
		}
	}
	if err := validateV1Beta1ViewAsHub(ctx, oldObj, newObj); err != nil {
		return warnings, err
	}

	return warnings, nil
}

// ValidateDelete implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateDelete(ctx context.Context, obj *GarageCluster) (admission.Warnings, error) {
	if obj == nil {
		return nil, nil
	}
	garageclusterlog.Info("validate delete", "name", obj.Name)
	warnings, err := validateV1Beta1GarageClusterDelete(ctx, obj)
	if err != nil {
		return warnings, err
	}
	// Same hub cross-check as create/update: the v1beta2 delete gate validates
	// the full terminal storage-drain token (actor apiVersion, timestamps, and
	// canonical node-ID sets), which the v1beta1 view only partially checks.
	hub, err := v1beta1ViewToHub(obj)
	if err != nil {
		return warnings, err
	}
	if _, err := (&v1beta2.GarageClusterValidator{}).ValidateDelete(ctx, hub); err != nil {
		return warnings, err
	}
	return warnings, nil
}

func validateV1Beta1GarageClusterDelete(ctx context.Context, obj *GarageCluster) (admission.Warnings, error) {
	if v1beta1HasStorage(obj) && len(obj.Spec.RemoteClusters) > 0 && obj.Spec.DeletionPolicy == "" {
		return nil, fmt.Errorf("deleting a federated GarageCluster requires an explicit spec.deletionPolicy: use Drain to retire this site safely, or Destroy only when the entire Garage store is being torn down")
	}
	if v1beta1EffectiveDeletionPolicy(obj) != DeletionPolicyDrain || !v1beta1HasStorage(obj) {
		return nil, nil
	}
	if obj.Status.StorageDrain != nil && obj.Status.StorageDrain.Actor.Kind == garageNodeKind {
		return nil, fmt.Errorf("garageCluster cannot be deleted while GarageNode %s/%s owns storage-drain transaction %q", obj.Status.StorageDrain.Actor.Namespace, obj.Status.StorageDrain.Actor.Name, obj.Status.StorageDrain.TransactionID)
	}
	drain := obj.Status.StorageDrain
	if obj.Annotations[drainPreparationAnnotation] != stringTrue || drain == nil ||
		drain.Actor.Kind != "GarageCluster" || drain.Actor.Namespace != obj.Namespace ||
		drain.Actor.Name != obj.Name || drain.Actor.UID != string(obj.UID) ||
		drain.CompletedAt == nil {
		return nil, fmt.Errorf(
			"deletionPolicy: Drain is a prepared deletion: set annotation %s=\"true\" and wait for StorageDrainReady=True reason Completed before deleting the GarageCluster",
			drainPreparationAnnotation,
		)
	}
	if foreground, err := v1beta1DeleteUsesForeground(ctx); err != nil {
		return nil, err
	} else if foreground {
		return nil, fmt.Errorf("foreground propagation is unsafe for deletionPolicy: Drain because Kubernetes may remove identity-bearing dependents before the GarageCluster finalizer proves block migration; use background/default propagation")
	}
	if v1beta1StorageDrainConsistency(obj) != consistencyModeConsistent {
		return nil, fmt.Errorf("deletionPolicy: Drain requires spec.replication.consistencyMode: consistent before deletion starts")
	}
	if len(obj.Spec.RemoteClusters) > 0 && v1beta1StorageDrainPeerPolicy(obj) != StorageDrainUnverifiedPeersAssumeConsistent {
		return nil, fmt.Errorf("deleting a federated storage site with deletionPolicy: Drain requires spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent")
	}
	// A completed transaction with no positive-capacity source is the durable
	// proof for an empty or gateway-only local site. Its exact roles have already
	// disappeared from settled layout history, so positive-capacity health and
	// rollout gates do not apply at the later DELETE boundary.
	if len(drain.RemovedStorageNodeIDs) > 0 {
		if err := v1beta1DrainReadiness(obj); err != nil {
			return nil, err
		}
	}
	return v1beta1StorageDrainWarnings(obj), nil
}

// validateGarageCluster validates the GarageCluster spec.
func (r *GarageCluster) validateGarageCluster() (admission.Warnings, error) {
	warnings, err := r.validateGarageClusterWithOptions(false)
	if err != nil {
		return warnings, err
	}
	if err := dataPathCapacityError(r); err != nil {
		return warnings, err
	}
	return warnings, nil
}

func (r *GarageCluster) validateGarageClusterWithOptions(allowUnchangedLegacy bool) (admission.Warnings, error) {
	var warnings admission.Warnings
	if !allowUnchangedLegacy {
		if err := validateSupportedPublicEndpoint(r.Spec.PublicEndpoint, "spec.publicEndpoint"); err != nil {
			return warnings, err
		}
		if err := validateServiceConfig(r.Spec.Network.Service); err != nil {
			return warnings, err
		}
	}
	if err := validateManagedGarageClusterName(r); err != nil {
		return warnings, err
	}
	if err := validateManagedTierReplicas(r.Spec.Replicas, "spec.replicas"); err != nil {
		return warnings, err
	}
	consulWarnings, err := validateConsulDiscoveryConfig(r.Spec.Discovery)
	warnings = append(warnings, consulWarnings...)
	if err != nil {
		return warnings, err
	}
	warnings = append(warnings, discoveryAdmissionWarnings(r)...)
	if err := validatePublicEndpointURLs(r); err != nil {
		return warnings, err
	}
	warnings = append(warnings, publicEndpointAdmissionWarnings(r)...)
	if w := garageversion.UnsupportedMajorImageWarning("spec.image", r.Spec.Image); w != "" {
		warnings = append(warnings, w)
	}
	if r.Spec.Admin != nil && r.Spec.Admin.WebUI != nil {
		if w := garageversion.WebUIImageWarning(r.Spec.Image); w != "" {
			warnings = append(warnings, w)
		}
	}
	if r.Spec.Security != nil && r.Spec.Security.TLS != nil &&
		(r.Spec.Security.TLS.Enabled || r.Spec.Security.TLS.CertSecretRef != nil ||
			r.Spec.Security.TLS.KeySecretRef != nil || r.Spec.Security.TLS.CASecretRef != nil) {
		return warnings, fmt.Errorf("spec.security.tls is unsupported: Garage removed the rpc_tls configuration; use the shared authenticated RPC protocol over a private network or a transparent service-mesh tunnel")
	}
	if value, requested := r.Annotations[drainPreparationAnnotation]; requested {
		if value != stringTrue {
			return warnings, fmt.Errorf("annotation %s must be \"true\" when present", drainPreparationAnnotation)
		}
		if !v1beta1HasStorage(r) || r.Spec.DeletionPolicy != DeletionPolicyDrain {
			return warnings, fmt.Errorf("annotation %s requires a storage GarageCluster with explicit spec.deletionPolicy: Drain", drainPreparationAnnotation)
		}
	}
	if value, requested := r.Annotations[forceDeleteUnrevokedTokensAnnotation]; requested && value != stringTrue {
		return warnings, fmt.Errorf("annotation %s must be \"true\" when present", forceDeleteUnrevokedTokensAnnotation)
	}
	if err := r.validateNodeLocalServiceHoldAnnotations(); err != nil {
		return warnings, err
	}
	if fields := v1Beta1IgnoredGatewayStorageFields(r); len(fields) > 0 {
		return warnings, v1Beta1IgnoredGatewayStorageError(fields[0])
	}
	if err := workloadidentity.ValidatePodLabels(r.Spec.PodLabels, "spec.podLabels"); err != nil {
		return warnings, err
	}
	if err := validateGarageEnvironment(r.Spec.Storage.Env, r.Spec.Storage.EnvFrom, "spec.storage"); err != nil {
		return warnings, err
	}
	if err := r.validatePreservedV1Beta2GarageEnvironments(); err != nil {
		return warnings, err
	}
	if err := r.validatePodExtras(); err != nil {
		return warnings, err
	}

	if err := validateNoOperatorReservedLayoutTags(r.Spec.DefaultNodeTags, "spec.defaultNodeTags"); err != nil {
		return warnings, err
	}
	if fields := v1Beta1UnsupportedClaimTemplateFields(r); len(fields) > 0 {
		return warnings, v1Beta1UnsupportedClaimTemplateError(fields[0])
	}
	sourceWarnings, err := validateV1Beta1VolumeDataSources(r)
	warnings = append(warnings, sourceWarnings...)
	if err != nil {
		return warnings, err
	}
	warnings = append(warnings, v1beta1VolumeAttributesClassWarnings(r)...)

	if err := r.validateZoneRedundancy(); err != nil {
		return warnings, err
	}
	if err := r.validateRemoteClusters(allowUnchangedLegacy); err != nil {
		return warnings, err
	}
	if len(r.Spec.RemoteClusters) > 0 && r.Spec.DeletionPolicy == "" {
		warnings = append(warnings,
			"spec.deletionPolicy is omitted on a federated GarageCluster: normal reconciliation remains compatible, but deletion is refused until Drain or Destroy is chosen explicitly")
	} else if len(r.Spec.RemoteClusters) > 0 && r.Spec.DeletionPolicy == DeletionPolicyDestroy {
		warnings = append(warnings,
			"spec.deletionPolicy is Destroy on a federated GarageCluster: deleting this object tears down the local store without draining its roles; set Drain before retiring one physical site")
	}
	if v1beta1HasStorage(r) && r.Spec.DeletionPolicy == DeletionPolicyDrain {
		if len(r.Spec.RemoteClusters) == 0 {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain retires one site from a surviving federated Garage layout and requires spec.remoteClusters; use Destroy for a standalone/all-local store")
		}
		if v1beta1StorageDrainConsistency(r) != consistencyModeConsistent {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain requires spec.replication.consistencyMode: consistent")
		}
		if len(r.Spec.RemoteClusters) > 0 && v1beta1StorageDrainPeerPolicy(r) != StorageDrainUnverifiedPeersAssumeConsistent {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain with spec.remoteClusters requires spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent")
		}
	}
	warnings = append(warnings, v1beta1StorageDrainWarnings(r)...)

	if err := r.validateGateway(allowUnchangedLegacy); err != nil {
		return warnings, err
	}

	// Storage validation applies to a real default StatefulSet/PVC group only. A
	// management handle (#269) has gateway=false but no storage tier, so skip
	// it there. v1beta2 node-local pools are additive and transported separately
	// in an annotation; the default group remains a normal v1beta1 shape.
	hasPreservedNodeLocalPools := r.Spec.Replicas == 0 && r.hasPreservedNodeLocalPools()
	if !r.Spec.Gateway && !r.isManagementHandle() &&
		r.effectiveStorageLayoutPolicy() != layoutPolicyManual &&
		!hasPreservedNodeLocalPools {
		if err := r.validateStorage(); err != nil {
			return warnings, err
		}
	}

	if !allowUnchangedLegacy {
		if err := r.validateAPIs(); err != nil {
			return warnings, err
		}
		if err := r.validateGarageConfigValues(); err != nil {
			return warnings, err
		}
	}

	if err := r.validateLayoutManagement(); err != nil {
		return warnings, err
	}
	if r.Spec.LayoutManagement != nil && r.Spec.LayoutManagement.MinNodesHealthy > 0 { //nolint:staticcheck
		warnings = append(warnings, "spec.layoutManagement.minNodesHealthy is deprecated and currently has no effect; it will be removed in the next API version")
	}

	if r.isMetadataEphemeral() {
		warnings = append(warnings, "storage.metadata.type=EmptyDir: Node identity will be lost on pod restart")
	}
	if r.isDataEphemeral() {
		warnings = append(warnings, "storage.data.type=EmptyDir: All stored data will be lost on pod restart")
	}

	if r.Spec.Replication != nil && r.Spec.Replication.ConsistencyMode == "dangerous" {
		warnings = append(warnings, "ConsistencyMode 'dangerous' may lead to data loss. Use only for testing.")
	}

	if r.Spec.PodDisruptionBudget != nil && r.Spec.PodDisruptionBudget.Enabled &&
		r.Spec.PodDisruptionBudget.MinAvailable == nil && r.Spec.PodDisruptionBudget.MaxUnavailable == nil {
		if r.Spec.LayoutPolicy == layoutPolicyManual {
			warnings = append(warnings, "podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to maxUnavailable=1 across dynamic Manual membership")
		} else {
			warnings = append(warnings, "podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to minAvailable=(replicas-1)")
		}
	}

	return warnings, nil
}
