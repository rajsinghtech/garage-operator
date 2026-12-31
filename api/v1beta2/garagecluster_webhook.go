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

package v1beta2

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/factormigration"
	"github.com/rajsinghtech/garage-operator/internal/garageversion"
	"github.com/rajsinghtech/garage-operator/internal/storagecontract"
	"github.com/rajsinghtech/garage-operator/internal/workloadidentity"
)

var garageclusterlog = logf.Log.WithName("garagecluster-resource")

const (
	zoneRedundancyMaximum                = "Maximum"
	zoneRedundancyAtLeast                = "AtLeast"
	layoutPolicyAuto                     = "Auto"
	layoutPolicyManual                   = "Manual"
	storageRolloutReadyCondition         = "StorageRolloutReady"
	storageRollingOutReason              = "RollingOut"
	storageInitializingReason            = "Initializing"
	drainPreparationAnnotation           = "garage.rajsingh.info/drain"
	forceDeleteUnrevokedTokensAnnotation = "garage.rajsingh.info/force-delete-unrevoked-operator-tokens"
	defaultWebAPIScheme                  = "http"
	storageRolloutRecoveryAnnotation     = "garage.rajsingh.info/recover-storage-rollout"
	legacyRPCSecretMigrationAnnotation   = "garage.rajsingh.info/migrate-legacy-rpc-secret"

	v1beta2OnlyAnnotation                     = "garage.rajsingh.info/v1beta2-only"
	v1beta1PoolConversionPayloadAnnotation    = "garage.rajsingh.info/v1beta2-node-local-pools"
	v1beta1PoolConversionMarker               = "node-local-pools-present"
	v1beta1GatewayConversionPayloadAnnotation = "garage.rajsingh.info/v1beta2-gateway-tier"
	v1beta1GatewayConversionMarker            = "gateway-tier-present"
	kubernetesTotalAnnotationSizeLimit        = 256 * (1 << 10)
	nodeLocalPoolDataDir                      = "/data/data"
	nodeLocalPoolLabel                        = "garage.rajsingh.info/node-local-pool"
	nodeLocalPoolKubernetesNodeLabel          = "garage.rajsingh.info/kubernetes-node"
	nodeLocalOutOfServiceAnnotation           = "garage.rajsingh.info/node-local-out-of-service"
	nodeLocalReplaceIdentityAnnotation        = "garage.rajsingh.info/node-local-replace-identity"
	nodeLocalOutOfServiceAckAnnotation        = "garage.rajsingh.info/node-local-out-of-service-acknowledge-unverified"
	consistencyModeConsistent                 = "consistent"
	ownershipModeSelfOwned                    = "self-owned"
	healthStatusHealthy                       = "healthy"
	stringTrue                                = "true"
	garageRPCSecretFileEnv                    = "GARAGE_RPC_SECRET_FILE"
	garageRPCSecretEnv                        = "GARAGE_RPC_SECRET"
	garageAdminTokenEnv                       = "GARAGE_ADMIN_TOKEN"
	garageAllowWorldReadableSecretsEnv        = "GARAGE_ALLOW_WORLD_READABLE_SECRETS"
	garageConfigFileEnv                       = "GARAGE_CONFIG_FILE"
	selectorJSONField                         = "selector"
)

// SetupWebhookWithManager sets up the webhook with the Manager.
func (r *GarageCluster) SetupWebhookWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewWebhookManagedBy(mgr, r).
		WithDefaulter(&GarageClusterDefaulter{}).
		WithValidator(&GarageClusterValidator{}).
		Complete(); err != nil {
		return err
	}
	mgr.GetWebhookServer().Register(
		garageClusterScaleValidationPath,
		&admission.Webhook{Handler: &garageClusterScaleValidator{Reader: mgr.GetAPIReader()}},
	)
	return nil
}

// +kubebuilder:webhook:path=/mutate-garage-rajsingh-info-v1beta2-garagecluster,mutating=true,failurePolicy=fail,sideEffects=None,groups=garage.rajsingh.info,resources=garageclusters,verbs=create;update,versions=v1beta2,name=mgaragecluster.kb.io,admissionReviewVersions=v1

var _ admission.Defaulter[*GarageCluster] = &GarageClusterDefaulter{}

// GarageClusterDefaulter handles defaulting for GarageCluster.
type GarageClusterDefaulter struct{}

// Default implements admission.Defaulter so a webhook will be registered for the type.
func (d *GarageClusterDefaulter) Default(ctx context.Context, obj *GarageCluster) error {
	garageclusterlog.Info("default", "name", obj.Name)

	if obj.Spec.Role == "" {
		if inferred := obj.InferredRole(); inferred != "" {
			obj.Spec.Role = inferred
		}
	}
	if obj.Spec.LayoutPolicy == "" {
		obj.Spec.LayoutPolicy = layoutPolicyAuto
	}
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
	if obj.Spec.Storage != nil {
		for i := range obj.Spec.Storage.NodeLocalPools {
			pool := &obj.Spec.Storage.NodeLocalPools[i]
			if pool.Metadata != nil && pool.Metadata.HostPathType == "" {
				pool.Metadata.HostPathType = corev1.HostPathDirectory
			}
			if pool.Data != nil && pool.Data.HostPathType == "" {
				pool.Data.HostPathType = corev1.HostPathDirectory
			}
			for j := range pool.DataPaths {
				if pool.DataPaths[j].HostPathType == "" {
					pool.DataPaths[j].HostPathType = corev1.HostPathDirectory
				}
			}
		}
	}

	// Default web hosting on (with a sensible per-namespace rootDomain).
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

// +kubebuilder:webhook:path=/validate-garage-rajsingh-info-v1beta2-garagecluster,mutating=false,failurePolicy=fail,sideEffects=None,groups=garage.rajsingh.info,resources=garageclusters,verbs=create;update;delete,versions=v1beta2,name=vgaragecluster.kb.io,admissionReviewVersions=v1

var _ admission.Validator[*GarageCluster] = &GarageClusterValidator{}

// GarageClusterValidator handles validation for GarageCluster.
type GarageClusterValidator struct{}

// ValidateCreate implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateCreate(ctx context.Context, obj *GarageCluster) (admission.Warnings, error) {
	garageclusterlog.Info("validate create", "name", obj.Name)
	warnings, err := obj.validateGarageCluster()
	return append(warnings, obj.remoteClusterAdminTokenWarnings()...), err
}

// ValidateUpdate implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *GarageCluster) (admission.Warnings, error) {
	garageclusterlog.Info("validate update", "name", newObj.Name)
	oldDefaulted := oldObj.DeepCopy()
	if err := (&GarageClusterDefaulter{}).Default(ctx, oldDefaulted); err != nil {
		return nil, err
	}
	allowUnchangedLegacy := equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) || equality.Semantic.DeepEqual(oldDefaulted.Spec, newObj.Spec)

	grandfatherManagedName, err := validateManagedGarageClusterNameUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}
	claimTemplateWarnings, err := validateUnsupportedClaimTemplateUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}
	manualGatewayWarnings, tolerateLegacyManualGatewayMetadata := validateLegacyManualGatewayMetadataUpdate(oldObj, newObj)
	podLabelWarnings, err := validateGarageClusterPodLabelUpdate(oldObj, newObj)
	if err != nil {
		return nil, err
	}
	validationObj := newObj.DeepCopy()
	if grandfatherManagedName {
		// metadata.name is immutable. The transition validator above proved that
		// this update adds no impossible managed child and does not roll a retained
		// impossible actor. Use a harmless name only to avoid re-running the strict
		// create-time name check inside the shared spec validator.
		validationObj.Name = "grandfathered"
	}
	clearUnsupportedClaimTemplates(validationObj)
	legacyVolumeWarnings, err := neutralizeLegacyGarageClusterVolumesForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	legacyEnvironmentWarnings, err := neutralizeLegacyGarageClusterEnvironmentsForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	legacyReplicaWarnings, err := neutralizeLegacyGarageClusterReplicaBoundsForValidation(oldObj, validationObj)
	if err != nil {
		return nil, err
	}
	// A stored object written before a defaulted field existed must still count
	// as unchanged when the mutating webhook fills that default into an otherwise
	// identical update (allowUnchangedLegacy compares the defaulted old spec).
	specUnchanged := allowUnchangedLegacy || equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec)
	legacyShapeWarnings, err := neutralizeLegacyGarageClusterTierShapeForValidation(oldObj, newObj, validationObj, specUnchanged)
	if err != nil {
		return nil, err
	}
	legacyConversionWarnings, allowLegacyConversionBudget, err := neutralizeLegacyConversionTransportForValidation(oldObj, newObj, validationObj)
	if err != nil {
		return nil, err
	}
	neutralizeGarageClusterReservedPodLabels(validationObj)
	if tolerateLegacyManualGatewayMetadata && validationObj.Spec.Gateway != nil {
		validationObj.Spec.Gateway.Metadata = nil
	}
	warnings, err := validationObj.validateGarageClusterWithOptions(allowLegacyConversionBudget, allowUnchangedLegacy)
	warnings = append(warnings, dataPathCapacityWarnings(newObj)...)
	if grandfatherManagedName {
		warnings = append(warnings, "metadata.name is grandfathered for this non-expanding update; adding or rolling a managed workload remains blocked until the derived Kubernetes names are valid")
	}
	warnings = append(warnings, claimTemplateWarnings...)
	warnings = append(warnings, manualGatewayWarnings...)
	warnings = append(warnings, legacyVolumeWarnings...)
	warnings = append(warnings, legacyEnvironmentWarnings...)
	warnings = append(warnings, legacyReplicaWarnings...)
	warnings = append(warnings, legacyShapeWarnings...)
	warnings = append(warnings, legacyConversionWarnings...)
	warnings = append(warnings, podLabelWarnings...)
	warnings = append(warnings, newObj.remoteClusterAdminTokenWarnings()...)
	if err != nil {
		return warnings, err
	}
	if err := validateAdminPortUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	oldSource, newSource := effectiveRPCIdentitySource(oldObj), effectiveRPCIdentitySource(newObj)
	attachesFirstHandleSource := oldObj.IsManagementHandle() && newObj.IsManagementHandle() && oldSource == "" && newSource != ""
	legacyRPCMigrationSourceChange := legacyRPCSecretMigrationSourceChangeAllowed(oldObj, newObj)
	if oldSource != newSource && !attachesFirstHandleSource && !legacyRPCMigrationSourceChange {
		return warnings, fmt.Errorf("RPC identity source is immutable after create (%s -> %s): Garage has no dual-secret bridge, so live rotation would partition a sequentially restarted mesh", oldSource, newSource)
	}
	if legacyRPCMigrationSourceChange {
		warnings = append(warnings, "spec.network.rpcSecretRef is changing only as part of the explicit released GARAGE_RPC_SECRET migration; the controller will keep every managed workload frozen until it proves the referenced Secret has the exact active credential bytes")
	}
	siteRoleWarnings, err := validateLayoutSiteRoleUpdate(oldObj, newObj)
	if err != nil {
		return warnings, err
	}
	warnings = append(warnings, siteRoleWarnings...)
	if oldObj.Status.StorageDrain != nil && !specUnchanged {
		return warnings, fmt.Errorf("spec cannot change while status.storageDrain transaction %q is active; wait for its exact actor to complete", oldObj.Status.StorageDrain.TransactionID)
	}
	if oldObj.Status.StorageDrain != nil &&
		oldObj.Annotations[drainPreparationAnnotation] != newObj.Annotations[drainPreparationAnnotation] {
		return warnings, fmt.Errorf("annotation %s cannot change while status.storageDrain transaction %q is active", drainPreparationAnnotation, oldObj.Status.StorageDrain.TransactionID)
	}
	if garageClusterNodeLocalPoolRolloutActive(oldObj) {
		if oldObj.Annotations[storageRolloutRecoveryAnnotation] != "" &&
			newObj.Annotations[storageRolloutRecoveryAnnotation] == "" {
			return warnings, fmt.Errorf("annotation %s cannot be removed until the exact status.storageRollout actor converges", storageRolloutRecoveryAnnotation)
		}
		if !specUnchanged {
			if !storageRolloutRecoverySafeSpecChange(oldObj, newObj) {
				// Name the transaction that actually froze the spec, and the exact
				// actor it owns. The recovery annotation this branch used to name is
				// usually absent, which sent the reader looking for state nobody set.
				return warnings, fmt.Errorf(
					"only workload and non-topology Garage configuration may change while the managed Pod replacement of %s is in flight; "+
						"replication, layout, membership, volume/capacity, RPC identity/public routing, federation, and service topology "+
						"stay frozen until that status.storageRollout actor converges, then retry",
					storageRolloutActorName(oldObj.Status.StorageRollout))
			}
		}
	}
	if err := validateGarageLayoutOwnershipUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	if err := validateDefaultPoolVolumeUpdate(oldObj, newObj); err != nil {
		return warnings, err
	}
	// Manual → Auto is not supported: once a user has taken over node management,
	// the operator can't safely re-adopt their GarageNodes (they may have
	// custom per-node settings the cluster spec can't express). See issue #190.
	oldPolicy := oldObj.Spec.LayoutPolicy
	newPolicy := newObj.Spec.LayoutPolicy
	if oldPolicy == layoutPolicyManual && newPolicy != "" && newPolicy != layoutPolicyManual {
		return warnings, fmt.Errorf("layoutPolicy transition from Manual to Auto is not supported (one-way only) — see issue #190")
	}
	if dbWarn, err := validateDatabaseEngineUpdate(oldObj, newObj); err != nil {
		return warnings, err
	} else if dbWarn != "" {
		warnings = append(warnings, dbWarn)
	}
	// Same one-way rule for the per-tier storage override: once storage is
	// Manual (user owns the storage GarageNodes), the operator can't safely
	// re-adopt them.
	oldStorage := oldObj.EffectiveStorageLayoutPolicy()
	newStorage := newObj.EffectiveStorageLayoutPolicy()
	if oldStorage == layoutPolicyManual && newStorage != "" && newStorage != layoutPolicyManual {
		return warnings, fmt.Errorf("spec.storage.defaultGroupLayoutPolicy transition from Manual to Auto is not supported (one-way only) — see issue #190")
	}
	oldPools := nodeLocalPoolMap(oldObj)
	newPools := nodeLocalPoolMap(newObj)
	for name, oldPool := range oldPools {
		newPool, retained := newPools[name]
		if !retained {
			warnings = append(warnings,
				fmt.Sprintf("Removing storage.nodeLocalPools[%q] starts a one-node-at-a-time Garage layout drain; keep its hostPath data intact until the pool DaemonSet and GarageNodes are gone", name))
			continue
		}
		if oldPool.Metadata == nil || newPool.Metadata == nil ||
			oldPool.Metadata.HostPath != newPool.Metadata.HostPath {
			return warnings, fmt.Errorf(
				"spec.storage.nodeLocalPools[%q].metadata is immutable: it contains each Kubernetes Node's Garage identity; remove and fully drain the pool before recreating it with another metadata hostPath",
				name,
			)
		}
		if oldPool.Metadata.HostPathType != newPool.Metadata.HostPathType {
			if daemonSetHostPathTypeLoosens(oldPool.Metadata.HostPathType, newPool.Metadata.HostPathType) {
				return warnings, fmt.Errorf(
					"spec.storage.nodeLocalPools[%q].metadata.hostPathType cannot be loosened from Directory to DirectoryOrCreate: a missing metadata disk must fail closed instead of creating an empty node identity",
					name,
				)
			}
			warnings = append(warnings,
				fmt.Sprintf("Changing storage.nodeLocalPools[%q].metadata.hostPathType rolls the pool; verify every selected Node already has the expected metadata directory", name))
		}
		if !equality.Semantic.DeepEqual(oldPool.Selector, newPool.Selector) {
			warnings = append(warnings,
				fmt.Sprintf("Changing storage.nodeLocalPools[%q].selector uses an add-before-remove handoff: replacements must be Connected, InLayout, and fully synchronized in Garage's layout history before old nodes drain; do not remove or reuse their hostPath data until cleanup completes", name))
		}
		if err := validateNodeLocalPoolDataTransition(name, oldPool, newPool); err != nil {
			return warnings, err
		}
		if !maps.Equal(nodeLocalPoolDataHostPathMappings(oldPool), nodeLocalPoolDataHostPathMappings(newPool)) {
			warnings = append(warnings,
				fmt.Sprintf("Changing storage.nodeLocalPools[%q] data HostPath mappings may only add disks without detaching existing paths; retire and fully drain the whole pool before removing an old disk", name))
		} else if !equality.Semantic.DeepEqual(oldPool.Data, newPool.Data) ||
			!equality.Semantic.DeepEqual(oldPool.DataPaths, newPool.DataPaths) {
			warnings = append(warnings,
				fmt.Sprintf("Changing storage.nodeLocalPools[%q] data capacity, readOnly state, or hostPathType rolls the pool and updates Garage's persisted drive layout", name))
		}
		if oldPool.Capacity != nil && newPool.Capacity != nil && oldPool.Capacity.Cmp(*newPool.Capacity) != 0 {
			warnings = append(warnings,
				fmt.Sprintf("Changing storage.nodeLocalPools[%q].capacity updates every node's layout role and may trigger a large rebalance", name))
		}
	}
	if garageClusterPositiveStorageRemoval(oldObj, newObj) {
		if !garageClusterStorageRemovalIsTopologyOnly(oldObj, newObj) {
			return warnings, fmt.Errorf("positive-capacity membership removal must be a topology-only update: apply workload, Garage configuration, and retained-pool changes first, wait for StorageRolloutReady=True at that generation, then change only storage membership")
		}
		if effectiveStorageDrainConsistency(oldObj) != consistencyModeConsistent {
			return warnings, fmt.Errorf("positive-capacity removal is a two-step operation: first set spec.replication.consistencyMode: consistent and wait for StorageRolloutReady=True at that generation; remove capacity in a later update")
		}
		if effectiveStorageDrainConsistency(newObj) != consistencyModeConsistent {
			return warnings, fmt.Errorf("positive-capacity removal requires spec.replication.consistencyMode: consistent before the reversible topology edit is accepted")
		}
		if (len(oldObj.Spec.RemoteClusters) > 0 || len(newObj.Spec.RemoteClusters) > 0) &&
			(effectiveStorageDrainPeerPolicy(oldObj) != StorageDrainUnverifiedPeersAssumeConsistent ||
				effectiveStorageDrainPeerPolicy(newObj) != StorageDrainUnverifiedPeersAssumeConsistent) {
			return warnings, fmt.Errorf("federated positive-capacity removal is a two-step operation: set spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent and wait for the prepared generation to converge before removing capacity")
		}
		if err := garageClusterDrainReadiness(oldObj); err != nil {
			return warnings, fmt.Errorf("positive-capacity removal requires the old generation to be fully prepared before changing topology: %w", err)
		}
	}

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

	return warnings, nil
}

// ValidateDelete implements admission.Validator so a webhook will be registered for the type.
func (v *GarageClusterValidator) ValidateDelete(ctx context.Context, obj *GarageCluster) (admission.Warnings, error) {
	if obj == nil {
		return nil, nil
	}
	garageclusterlog.Info("validate delete", "name", obj.Name)
	if obj.HasStorageTier() && len(obj.Spec.RemoteClusters) > 0 && obj.Spec.DeletionPolicy == "" {
		return nil, fmt.Errorf("deleting a federated GarageCluster requires an explicit spec.deletionPolicy: use Drain to retire this site safely, or Destroy only when the entire Garage store is being torn down")
	}
	if obj.EffectiveDeletionPolicy() != DeletionPolicyDrain || !obj.HasStorageTier() {
		return nil, nil
	}
	if obj.Status.StorageDrain != nil && obj.Status.StorageDrain.Actor.Kind == "GarageNode" {
		return nil, fmt.Errorf("garageCluster cannot be deleted while GarageNode %s/%s owns storage-drain transaction %q", obj.Status.StorageDrain.Actor.Namespace, obj.Status.StorageDrain.Actor.Name, obj.Status.StorageDrain.TransactionID)
	}
	drain := obj.Status.StorageDrain
	if obj.Annotations[drainPreparationAnnotation] != stringTrue || drain == nil {
		return nil, fmt.Errorf(
			"deletionPolicy: Drain is a prepared deletion: set annotation %s=\"true\" and wait for StorageDrainReady=True reason Completed before deleting the GarageCluster",
			drainPreparationAnnotation,
		)
	}
	if err := storagecontract.ValidateTerminal(
		storageDrainTerminalToken(drain),
		storagecontract.Actor{
			APIVersion: GroupVersion.String(), Kind: "GarageCluster",
			Namespace: obj.Namespace, Name: obj.Name, UID: string(obj.UID),
		},
		nil,
		nil,
	); err != nil {
		return nil, fmt.Errorf("deletionPolicy: Drain terminal preparation is invalid: %w", err)
	}
	if foreground, err := garageClusterDeleteUsesForeground(ctx); err != nil {
		return nil, err
	} else if foreground {
		return nil, fmt.Errorf("foreground propagation is unsafe for deletionPolicy: Drain because Kubernetes may remove identity-bearing dependents before the GarageCluster finalizer proves block migration; use background/default propagation")
	}
	if effectiveStorageDrainConsistency(obj) != consistencyModeConsistent {
		return nil, fmt.Errorf("deletionPolicy: Drain requires spec.replication.consistencyMode: consistent before deletion starts")
	}
	if len(obj.Spec.RemoteClusters) > 0 && effectiveStorageDrainPeerPolicy(obj) != StorageDrainUnverifiedPeersAssumeConsistent {
		return nil, fmt.Errorf("deleting a federated storage site with deletionPolicy: Drain requires spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent")
	}
	// A completed transaction with no positive-capacity source is the durable
	// proof for an empty or gateway-only local site. Its exact roles have already
	// disappeared from settled layout history, so positive-capacity health and
	// rollout gates do not apply at the later DELETE boundary.
	if len(drain.RemovedStorageNodeIDs) > 0 {
		if err := garageClusterDrainReadiness(obj); err != nil {
			return nil, err
		}
	}
	return storageDrainPolicyWarnings(obj), nil
}

func storageDrainTerminalToken(drain *StorageDrainStatus) *storagecontract.TerminalToken {
	if drain == nil {
		return nil
	}
	var completedAt *time.Time
	if drain.CompletedAt != nil {
		completed := drain.CompletedAt.Time
		completedAt = &completed
	}
	return &storagecontract.TerminalToken{
		Actor: storagecontract.Actor{
			APIVersion: drain.Actor.APIVersion,
			Kind:       drain.Actor.Kind,
			Namespace:  drain.Actor.Namespace,
			Name:       drain.Actor.Name,
			UID:        drain.Actor.UID,
		},
		TransactionID:            drain.TransactionID,
		TargetHash:               drain.TargetHash,
		StartedAt:                drain.StartedAt.Time,
		CompletedAt:              completedAt,
		RoleRemovalNodeIDs:       drain.RoleRemovalNodeIDs,
		RemovedStorageNodeIDs:    drain.RemovedStorageNodeIDs,
		UnavailableSourceNodeIDs: drain.UnavailableSourceNodeIDs,
	}
}

// validateGarageCluster validates the GarageCluster spec.
func (r *GarageCluster) validateGarageCluster() (admission.Warnings, error) {
	warnings, err := r.validateGarageClusterWithOptions(false, false)
	if err != nil {
		return warnings, err
	}
	if err := dataPathCapacityError(r); err != nil {
		return warnings, err
	}
	return warnings, nil
}

func (r *GarageCluster) validateGarageClusterWithOptions(allowLegacyConversionBudget, allowUnchangedLegacy bool) (admission.Warnings, error) {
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
	if value, requested := r.Annotations[drainPreparationAnnotation]; requested {
		if value != stringTrue {
			return warnings, fmt.Errorf("annotation %s must be \"true\" when present", drainPreparationAnnotation)
		}
		if !r.HasStorageTier() || r.Spec.DeletionPolicy != DeletionPolicyDrain {
			return warnings, fmt.Errorf("annotation %s requires a storage GarageCluster with explicit spec.deletionPolicy: Drain", drainPreparationAnnotation)
		}
	}
	if value, requested := r.Annotations[forceDeleteUnrevokedTokensAnnotation]; requested && value != stringTrue {
		return warnings, fmt.Errorf("annotation %s must be \"true\" when present", forceDeleteUnrevokedTokensAnnotation)
	}
	if err := r.validateNodeLocalServiceHoldAnnotations(); err != nil {
		return warnings, err
	}
	if r.Spec.Storage != nil {
		if err := workloadidentity.ValidatePodLabels(r.Spec.Storage.PodLabels, "spec.storage.podLabels"); err != nil {
			return warnings, err
		}
		if err := validateGarageEnvironment(r.Spec.Storage.Env, r.Spec.Storage.EnvFrom, "spec.storage"); err != nil {
			return warnings, err
		}
		for i := range r.Spec.Storage.NodeLocalPools {
			pool := &r.Spec.Storage.NodeLocalPools[i]
			if pool.PodTemplate != nil {
				if err := validateGarageEnvironment(pool.PodTemplate.Env, pool.PodTemplate.EnvFrom,
					fmt.Sprintf("spec.storage.nodeLocalPools[%q].podTemplate", pool.Name)); err != nil {
					return warnings, err
				}
			}
		}
	}
	if r.Spec.Gateway != nil {
		if err := workloadidentity.ValidatePodLabels(r.Spec.Gateway.PodLabels, "spec.gateway.podLabels"); err != nil {
			return warnings, err
		}
		if err := validateGarageEnvironment(r.Spec.Gateway.Env, r.Spec.Gateway.EnvFrom, "spec.gateway"); err != nil {
			return warnings, err
		}
	}

	if err := r.validatePodExtras(); err != nil {
		return warnings, err
	}

	if err := validateNoOperatorReservedLayoutTags(r.Spec.DefaultNodeTags, "spec.defaultNodeTags"); err != nil {
		return warnings, err
	}
	if fields := unsupportedClaimTemplateFields(r); len(fields) > 0 {
		return warnings, unsupportedClaimTemplateError(fields[0])
	}
	sourceWarnings, err := validateClusterVolumeDataSources(r)
	warnings = append(warnings, sourceWarnings...)
	if err != nil {
		return warnings, err
	}
	warnings = append(warnings, volumeAttributesClassWarnings(r)...)

	if err := r.validateNodeLocalPoolConversionTransportWithOptions(allowLegacyConversionBudget); err != nil {
		return warnings, err
	}

	if err := r.validateTiers(); err != nil {
		return warnings, err
	}
	if err := r.validateRemoteClustersWithOptions(allowUnchangedLegacy); err != nil {
		return warnings, err
	}
	if len(r.Spec.RemoteClusters) > 0 && r.Spec.DeletionPolicy == "" {
		warnings = append(warnings,
			"spec.deletionPolicy is omitted on a federated GarageCluster: normal reconciliation remains compatible, but deletion is refused until Drain or Destroy is chosen explicitly")
	} else if len(r.Spec.RemoteClusters) > 0 && r.Spec.DeletionPolicy == DeletionPolicyDestroy {
		warnings = append(warnings,
			"spec.deletionPolicy is Destroy on a federated GarageCluster: deleting this object tears down the local store without draining its roles; set Drain before retiring one physical site")
	}
	if r.HasStorageTier() && r.Spec.DeletionPolicy == DeletionPolicyDrain {
		if len(r.Spec.RemoteClusters) == 0 {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain retires one site from a surviving federated Garage layout and requires spec.remoteClusters; use Destroy for a standalone/all-local store")
		}
		if effectiveStorageDrainConsistency(r) != consistencyModeConsistent {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain requires spec.replication.consistencyMode: consistent")
		}
		if len(r.Spec.RemoteClusters) > 0 && effectiveStorageDrainPeerPolicy(r) != StorageDrainUnverifiedPeersAssumeConsistent {
			return warnings, fmt.Errorf("spec.deletionPolicy: Drain with spec.remoteClusters requires spec.layoutManagement.drain.unverifiedPeersPolicy: AssumeConsistent")
		}
	}
	warnings = append(warnings, storageDrainPolicyWarnings(r)...)

	if err := r.validateZoneRedundancy(); err != nil {
		return warnings, err
	}

	zoneFromWarnings, err := r.validateZoneFrom()
	warnings = append(warnings, zoneFromWarnings...)
	if err != nil {
		return warnings, err
	}

	if r.HasNodeLocalPools() {
		// Pool pods have non-deterministic names/IPs and their Garage layout
		// roles are created and drained through the Admin API.
		if r.Spec.Admin == nil || r.Spec.Admin.AdminTokenSecretRef == nil ||
			strings.TrimSpace(r.Spec.Admin.AdminTokenSecretRef.Name) == "" {
			return warnings, fmt.Errorf("spec.admin.adminTokenSecretRef: required with storage.nodeLocalPools so the operator can discover node IDs and manage layout membership")
		}
		if r.Spec.ZoneFrom != nil && len(r.Spec.RemoteClusters) > 0 {
			return warnings, fmt.Errorf(
				"spec.zoneFrom: not supported with node-local pools in a federated GarageCluster because remoteClusters[].zone identifies one physical site; use one static spec.zone per site",
			)
		}
		if err := r.validateNodeLocalPools(); err != nil {
			return warnings, err
		}
		if r.Spec.PublicEndpoint != nil && r.Spec.Storage.Replicas == 0 {
			if r.EffectiveStorageLayoutPolicy() != layoutPolicyManual {
				return warnings, fmt.Errorf(
					"spec.publicEndpoint cannot target a node-local-pool-only storage tier: the shared Service selects the default storage group; configure each nodeLocalPools[].network.rpcPublicAddrTemplate or network.rpcPublicAddrSubnet for RPC reachability",
				)
			}
			warnings = append(warnings,
				"spec.publicEndpoint selects only Manual/default-storage GarageNodes and never node-local-pool pods; ensure at least one Manual GarageNode exists or remove the endpoint")
		}
	}

	// Use the tier-aware effective policy, not the raw cluster-level field:
	// spec.storage.layoutPolicy can override the cluster default (e.g. Manual
	// SMB/PVC GarageNodes plus operator-managed node-local pools).
	if r.HasStorageTier() && r.EffectiveStorageLayoutPolicy() != layoutPolicyManual {
		if err := r.validateStorageTier(); err != nil {
			return warnings, err
		}
	}

	// Validate the gateway tier's metadata volume. Unlike storage, the gateway
	// metadata PVC is optional (defaults to 1Gi), so only validate when set.
	// This catches EmptyDir misconfig (storageClassName/accessModes/etc.) the
	// same way the storage tier does — the gateway-only path previously skipped
	// it entirely (issue #219).
	if r.HasGatewayTier() && r.Spec.Gateway.Metadata != nil {
		metadata := r.Spec.Gateway.Metadata
		if len(metadata.Paths) > 0 {
			return warnings, fmt.Errorf("spec.gateway.metadata.paths: paths is only valid for storage data volumes")
		}
		if metadata.VolumeClaimTemplateSpec != nil {
			return warnings, fmt.Errorf("spec.gateway.metadata.volumeClaimTemplateSpec: not supported for gateway workloads; use size, storageClassName, accessModes, selector, labels, and annotations")
		}
		if r.Spec.LayoutPolicy == layoutPolicyManual {
			return warnings, fmt.Errorf("spec.gateway.metadata is not applied when spec.layoutPolicy is Manual; configure metadata storage on each user-owned gateway GarageNode")
		}
		if err := r.validateVolumeConfig(metadata, "spec.gateway.metadata"); err != nil {
			return warnings, err
		}
	}

	if err := r.validateConnectToWithOptions(allowUnchangedLegacy); err != nil {
		return warnings, err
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
	if r.isMetadataEphemeral() {
		warnings = append(warnings, "storage.metadata.type=EmptyDir: Node identity will be lost on pod restart")
	}
	if r.isDataEphemeral() {
		warnings = append(warnings, "storage.data.type=EmptyDir: All stored data will be lost on pod restart")
	}
	if r.HasGatewayTier() && r.Spec.Gateway.Metadata != nil && r.Spec.Gateway.Metadata.Type == VolumeTypeEmptyDir {
		warnings = append(warnings, "gateway.metadata.type=EmptyDir: gateway node identity will be lost on pod restart, churning the cluster layout")
	}

	if r.Spec.Replication != nil && r.Spec.Replication.ConsistencyMode == "dangerous" {
		warnings = append(warnings, "ConsistencyMode 'dangerous' may lead to data loss. Use only for testing.")
	}

	// Federation without an externally-routable RPC address: Garage's HelloMessage
	// carries no server_addr, so remote peers infer the (unroutable) pod IP and
	// cross-cluster RPC degrades after any pod restart. Warn, don't reject — an
	// in-flight federated cluster shouldn't be blocked on update.
	hasDefaultStorageIdentities := r.Spec.Storage != nil && r.Spec.Storage.Replicas > 0 &&
		r.EffectiveStorageLayoutPolicy() != layoutPolicyManual
	if len(r.Spec.RemoteClusters) > 0 && hasDefaultStorageIdentities && r.Spec.Network.RPCPublicAddr == "" &&
		(r.Spec.Storage == nil || r.Spec.Storage.RPCPublicAddr == "") &&
		r.Spec.PublicEndpoint == nil && strings.TrimSpace(r.Spec.Network.RPCPublicAddrSubnet) == "" {
		warnings = append(warnings,
			"spec.remoteClusters is set but the default StatefulSet/PVC group has no identity-specific RPC address "+
				"(spec.network.rpcPublicAddr, spec.storage.rpcPublicAddr, spec.publicEndpoint, or network.rpcPublicAddrSubnet); "+
				"an address configured for a node-local pool cannot route default StatefulSet/PVC identities")
	}
	if len(r.Spec.RemoteClusters) > 0 && r.HasNodeLocalPools() &&
		strings.TrimSpace(r.Spec.Network.RPCPublicAddrSubnet) == "" {
		var missing []string
		for i := range r.Spec.Storage.NodeLocalPools {
			pool := &r.Spec.Storage.NodeLocalPools[i]
			if strings.TrimSpace(nodeLocalPoolRPCPublicAddrTemplate(pool)) == "" {
				missing = append(missing, pool.Name)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			warnings = append(warnings,
				fmt.Sprintf("federated node-local pools %s have no identity-specific RPC address; set network.rpcPublicAddrTemplate on each pool or network.rpcPublicAddrSubnet (an address for another storage group cannot route these identities)",
					strings.Join(missing, ", ")))
		}
	}
	if len(r.Spec.RemoteClusters) > 0 && r.HasStorageTier() && r.HasGatewayTier() &&
		r.Spec.Gateway.Replicas > 0 && strings.TrimSpace(r.Spec.Network.RPCPublicAddrSubnet) == "" &&
		strings.TrimSpace(r.Spec.Network.RPCPublicAddr) == "" &&
		strings.TrimSpace(r.Spec.Gateway.RPCPublicAddr) == "" {
		warnings = append(warnings,
			"the unified gateway tier has no identity-specific RPC address; spec.storage.rpcPublicAddr, spec.publicEndpoint, and node-local-pool addresses route other identity groups")
	}

	// Edge gateway (gateway tier + connectTo, no local storage) with no routable
	// RPC address: the storage cluster's reverse ConnectNode will learn the
	// gateway's unroutable pod IP and can never dial back (the v0.5.3 outage
	// class). Warn so the operator sets one of the three accepted fields.
	if r.HasGatewayTier() && !r.HasStorageTier() && r.Spec.ConnectTo != nil &&
		(r.Spec.Gateway == nil || r.Spec.Gateway.RPCPublicAddr == "") &&
		r.Spec.Network.RPCPublicAddr == "" && r.Spec.PublicEndpoint == nil {
		warnings = append(warnings,
			"edge gateway has connectTo set but no externally-routable RPC address "+
				"(spec.gateway.rpcPublicAddr, spec.network.rpcPublicAddr, or spec.publicEndpoint): "+
				"the storage cluster will learn the unroutable pod IP and reverse connection will fail")
	}

	// A multi-pod gateway tier with one shared rpc_public_addr is only reachable at
	// a single pod by remote regions — every pod advertises the same hostname via
	// HelloMessage, so the rest show "never seen" cross-region. An {ordinal}
	// placeholder makes each pod advertise its own address (the operator substitutes
	// the pod ordinal, symmetric with remoteClusters[].gatewayRpcEndpointTemplate).
	// Scoped to unified clusters, where per-node gateway GarageNodes do that
	// substitution; an edge gateway runs a cluster-level STS and renders the address
	// verbatim, so {ordinal} would not help there.
	if r.HasStorageTier() && r.HasGatewayTier() && r.Spec.Gateway.Replicas > 1 &&
		r.Spec.Gateway.RPCPublicAddr != "" && !strings.Contains(r.Spec.Gateway.RPCPublicAddr, "{ordinal}") {
		warnings = append(warnings,
			"spec.gateway.rpcPublicAddr is a single address shared by all gateway pods; with gateway.replicas > 1 "+
				"remote regions can reach only one pod. Use an {ordinal} placeholder (e.g. gw-{ordinal}.example.ts.net:3901) "+
				"for per-pod cross-region reachability")
	}

	// Same per-pod reachability trap on the storage tier: a multi-replica storage
	// tier sharing one rpc_public_addr is reachable cross-region at only one pod.
	if r.HasStorageTier() && r.Spec.Storage.Replicas > 1 &&
		r.Spec.Storage.RPCPublicAddr != "" && !strings.Contains(r.Spec.Storage.RPCPublicAddr, "{ordinal}") {
		warnings = append(warnings,
			"spec.storage.rpcPublicAddr is a single address shared by all storage pods; with storage.replicas > 1 "+
				"remote regions can reach only one pod. Use an {ordinal} placeholder (e.g. storage-{ordinal}.example.ts.net:3901) "+
				"and set remoteClusters[].storageRpcEndpointTemplate on consuming clusters for per-pod cross-region reachability")
	}

	if r.HasStorageTier() && r.Spec.Storage.PodDisruptionBudget != nil && r.Spec.Storage.PodDisruptionBudget.Enabled &&
		r.Spec.Storage.PodDisruptionBudget.MinAvailable == nil && r.Spec.Storage.PodDisruptionBudget.MaxUnavailable == nil {
		if r.HasNodeLocalPools() || r.EffectiveStorageLayoutPolicy() == layoutPolicyManual {
			warnings = append(warnings, "storage.podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to maxUnavailable=1 across dynamic Manual/node-local membership")
		} else {
			warnings = append(warnings, "storage.podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to minAvailable=(replicas-1)")
		}
	}
	if r.HasGatewayTier() && r.Spec.Gateway.PodDisruptionBudget != nil && r.Spec.Gateway.PodDisruptionBudget.Enabled &&
		r.Spec.Gateway.PodDisruptionBudget.MinAvailable == nil && r.Spec.Gateway.PodDisruptionBudget.MaxUnavailable == nil {
		if r.Spec.LayoutPolicy == layoutPolicyManual {
			warnings = append(warnings, "gateway.podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to maxUnavailable=1 across dynamic Manual membership")
		} else {
			warnings = append(warnings, "gateway.podDisruptionBudget is enabled without minAvailable or maxUnavailable; defaulting to minAvailable=(replicas-1)")
		}
	}
	if r.HasGatewayTier() && r.Spec.Gateway.PodDisruptionBudget != nil && r.Spec.Gateway.PodDisruptionBudget.Enabled &&
		r.Spec.Gateway.Replicas == 0 && r.Spec.LayoutPolicy != layoutPolicyManual {
		warnings = append(warnings, "gateway.podDisruptionBudget is enabled but gateway.replicas is 0; no PDB will be created")
	}

	return warnings, nil
}

// remoteClusterAdminTokenWarnings warns, without rejecting, when a
// spec.remoteClusters entry has no connection.adminTokenSecretRef. The operator
// does not contact such a remote, because the local cluster's admin token is
// never sent to a remote adminApiEndpoint implicitly. This is a warning rather
// than an error so existing objects that omit the reference stay updatable.
func (r *GarageCluster) remoteClusterAdminTokenWarnings() admission.Warnings {
	var warnings admission.Warnings
	localZone := r.Spec.Zone
	if localZone == "" {
		localZone = "default"
	}
	for i := range r.Spec.RemoteClusters {
		remote := &r.Spec.RemoteClusters[i]
		if remote.Zone == localZone || remote.Connection.AdminAPIEndpoint == "" {
			continue
		}
		ref := remote.Connection.AdminTokenSecretRef
		if ref == nil || strings.TrimSpace(ref.Name) == "" {
			warnings = append(warnings, fmt.Sprintf(
				"spec.remoteClusters[%d].connection.adminTokenSecretRef is not set; the operator will not contact this remote until it references an admin token Secret in this namespace",
				i,
			))
		}
	}
	return warnings
}
