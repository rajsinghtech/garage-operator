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
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

func effectiveRPCIdentitySource(cluster *GarageCluster) string {
	if cluster == nil {
		return ""
	}
	selector := func(ref *corev1.SecretKeySelector) string {
		key := ref.Key
		if key == "" {
			key = "rpc-secret"
		}
		return "secret:" + cluster.Namespace + "/" + ref.Name + ":" + key
	}
	if cluster.Spec.Network.RPCSecretRef != nil {
		return selector(cluster.Spec.Network.RPCSecretRef)
	}
	if cluster.Spec.ConnectTo != nil {
		if cluster.Spec.ConnectTo.RPCSecretRef != nil {
			return selector(cluster.Spec.ConnectTo.RPCSecretRef)
		}
		if cluster.Spec.ConnectTo.ClusterRef != nil {
			namespace := cluster.Spec.ConnectTo.ClusterRef.Namespace
			if namespace == "" {
				namespace = cluster.Namespace
			}
			return "cluster:" + namespace + "/" + cluster.Spec.ConnectTo.ClusterRef.Name
		}
	}
	if cluster.IsManagementHandle() {
		// A handle with no explicit or inherited RPC source owns no Garage
		// workload identity. It may attach its first source later to enable
		// deterministic GarageKey creation; once attached, the source is immutable.
		return ""
	}
	return "secret:" + cluster.Namespace + "/" + cluster.Name + "-rpc-secret:rpc-secret"
}

// clustersEqualIgnoringRoleAndDefaults compares two GarageCluster specs the way
// update-time equality checks need. The mutating webhook defaults newObj before
// validation, while oldObj is the stored object: a pre-v0.10.0 object has no
// spec.role, and an object stored before another webhook default existed lacks
// that default too (for example spec.layoutPolicy or spec.webApi). Both sides
// are defaulted on copies and spec.role is ignored, so only real spec changes
// make them differ. Role transitions are validated separately by
// validateGarageClusterRoleUpdate, which must keep seeing the stored (possibly
// empty) old role.
func clustersEqualIgnoringRoleAndDefaults(oldCluster, newCluster *GarageCluster) bool {
	oldCopy := oldCluster.DeepCopy()
	newCopy := newCluster.DeepCopy()
	_ = (&GarageClusterDefaulter{}).Default(context.Background(), oldCopy)
	_ = (&GarageClusterDefaulter{}).Default(context.Background(), newCopy)
	oldCopy.Spec.Role = ""
	newCopy.Spec.Role = ""
	return equality.Semantic.DeepEqual(oldCopy.Spec, newCopy.Spec)
}

// legacyRPCSecretMigrationSourceChangeAllowed permits only the staging half of
// a released GARAGE_RPC_SECRET migration. The old override remains
// byte-for-byte present, so changing the typed source cannot affect a running
// Pod; the controller independently reads and compares the credential before it
// allows the override to be removed or any workload to roll.
func legacyRPCSecretMigrationSourceChangeAllowed(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil ||
		newCluster.Annotations[legacyRPCSecretMigrationAnnotation] != stringTrue ||
		newCluster.Spec.Network.RPCSecretRef == nil ||
		!garageClusterHasOnlyRetainedLegacyRPCSecretEnvironment(oldCluster) ||
		!garageClusterHasOnlyRetainedLegacyRPCSecretEnvironment(newCluster) {
		return false
	}
	oldCopy := oldCluster.DeepCopy()
	oldCopy.Spec.Network.RPCSecretRef = newCluster.Spec.Network.RPCSecretRef.DeepCopy()
	return clustersEqualIgnoringRoleAndDefaults(oldCopy, newCluster)
}

// LegacyRPCSecretMigrationSourceChangeAllowed reports whether oldCluster ->
// newCluster is exactly the staging half of the released GARAGE_RPC_SECRET
// migration (see legacyRPCSecretMigrationSourceChangeAllowed). The v1beta1
// webhook evaluates the same exemption on the hub form of its view so both
// admission versions agree under matchPolicy: Equivalent.
func LegacyRPCSecretMigrationSourceChangeAllowed(oldCluster, newCluster *GarageCluster) bool {
	return legacyRPCSecretMigrationSourceChangeAllowed(oldCluster, newCluster)
}

func garageClusterHasOnlyRetainedLegacyRPCSecretEnvironment(cluster *GarageCluster) bool {
	if cluster == nil {
		return false
	}
	seenRPCSecret := false
	validate := func(template *PodTemplate) bool {
		if template == nil {
			return true
		}
		for i := range template.Env {
			if !garageconfig.GarageEnvironmentNameReserved(template.Env[i].Name) {
				continue
			}
			if template.Env[i].Name != garageRPCSecretEnv {
				return false
			}
			seenRPCSecret = true
		}
		for i := range template.EnvFrom {
			if _, unsafe := garageconfig.GarageEnvFromReservedExample(template.EnvFrom[i]); unsafe {
				return false
			}
		}
		return true
	}
	if cluster.Spec.Storage != nil && !validate(&cluster.Spec.Storage.PodTemplate) {
		return false
	}
	if cluster.Spec.Gateway != nil && !validate(&cluster.Spec.Gateway.PodTemplate) {
		return false
	}
	return seenRPCSecret
}

// validateGarageClusterRoleUpdate mirrors the spec.role CEL transition rule: a
// legacy object without a role may get one, an unchanged role is fine, and
// Storage <-> Unified may switch (adding or removing spec.gateway). EdgeGateway
// and ManagementHandle cannot change, and a set role cannot be cleared.
func validateGarageClusterRoleUpdate(oldRole, newRole ClusterRole) error {
	if oldRole == "" || newRole == oldRole {
		return nil
	}
	if (oldRole == ClusterRoleStorage && newRole == ClusterRoleUnified) ||
		(oldRole == ClusterRoleUnified && newRole == ClusterRoleStorage) {
		return nil
	}
	if newRole == "" {
		return fmt.Errorf("spec.role cannot be cleared once set (%s)", oldRole)
	}
	return fmt.Errorf("spec.role may only change between Storage and Unified (%s -> %s is not supported; EdgeGateway and ManagementHandle are immutable)", oldRole, newRole)
}

func validateGarageLayoutOwnershipUpdate(oldCluster, newCluster *GarageCluster) error {
	if err := validateGarageClusterRoleUpdate(oldCluster.Spec.Role, newCluster.Spec.Role); err != nil {
		return err
	}
	oldMode, oldTarget := garageLayoutOwnershipIdentity(oldCluster)
	newMode, newTarget := garageLayoutOwnershipIdentity(newCluster)
	if oldMode != newMode {
		return fmt.Errorf(
			"garage layout ownership mode is immutable: cannot change an existing GarageCluster from %s to %s; drain/delete it and create a distinct %s object",
			oldMode, newMode, newMode,
		)
	}
	if oldTarget != newTarget {
		return fmt.Errorf(
			"garage layout ownership target is immutable: cannot retarget an existing %s GarageCluster from %q to %q; drain/delete it against its current layout and create a distinct object for the new target",
			oldMode, oldTarget, newTarget,
		)
	}
	return nil
}

// garageLayoutOwnershipIdentity models the Admin/layout state and finalizer
// target, not merely workload shape. Credential rotation and bootstrap-peer
// updates remain possible when they do not change that target.
func garageLayoutOwnershipIdentity(cluster *GarageCluster) (mode, target string) {
	if cluster == nil {
		return ownershipModeSelfOwned, ""
	}
	if cluster.HasStorageTier() {
		return ownershipModeSelfOwned, cluster.Namespace + "/" + cluster.Name
	}
	if cluster.IsManagementHandle() {
		return "management-handle", connectedGarageLayoutTarget(cluster, true)
	}
	if cluster.IsEdgeGateway() {
		return "edge-gateway", connectedGarageLayoutTarget(cluster, false)
	}
	return ownershipModeSelfOwned, cluster.Namespace + "/" + cluster.Name
}

func connectedGarageLayoutTarget(cluster *GarageCluster, endpointFirst bool) string {
	if cluster == nil || cluster.Spec.ConnectTo == nil {
		return ""
	}
	connectTo := cluster.Spec.ConnectTo
	endpoint := strings.ToLower(strings.TrimRight(strings.TrimSpace(connectTo.AdminAPIEndpoint), "/"))
	clusterRef := func() string {
		if connectTo.ClusterRef == nil {
			return ""
		}
		namespace := connectTo.ClusterRef.Namespace
		if namespace == "" {
			namespace = cluster.Namespace
		}
		return "clusterRef:" + namespace + "/" + connectTo.ClusterRef.Name
	}
	if endpointFirst && endpoint != "" {
		return "adminApiEndpoint:" + endpoint
	}
	if ref := clusterRef(); ref != "" {
		return ref
	}
	if endpoint != "" {
		return "adminApiEndpoint:" + endpoint
	}
	if connectTo.RPCSecretRef != nil {
		key := connectTo.RPCSecretRef.Key
		if key == "" {
			key = "rpc-secret"
		}
		return "rpcSecretRef:" + cluster.Namespace + "/" + connectTo.RPCSecretRef.Name + ":" + key
	}
	// With only bootstrap peers, the operator-owned RPC secret remains attached
	// to this object; peers are discovery addresses rather than layout identity.
	return "generatedRpcSecret:" + cluster.Namespace + "/" + cluster.Name
}

// validateDefaultPoolVolumeUpdate rejects edits that the operator-managed
// default-group StatefulSets cannot reconcile and that could detach node_key or
// live block data. Manual mode owns no default-group workload: replicas and the
// cluster-level volume templates are ignored there, so they may be cleaned up
// without pretending user-owned GarageNodes are being drained. A volume
// topology may be chosen only in a separate update while both old and new
// generations have zero managed replicas. A 0->N or N->0 request cannot combine
// a template edit: retained PVCs would otherwise be silently reused with their
// old selector/class. With either side live, only non-decreasing size on the
// exact same PVC/EmptyDir source is supported. Removing a tier remains governed
// by the prepared positive-capacity drain path.
func validateDefaultPoolVolumeUpdate(oldCluster, newCluster *GarageCluster) error {
	if oldCluster == nil || newCluster == nil {
		return nil
	}
	if err := validateVolumeDataSourceRefsImmutable(oldCluster, newCluster); err != nil {
		return err
	}
	if oldCluster.Spec.Storage != nil && newCluster.Spec.Storage != nil &&
		(garageClusterHasManagedDefaultPool(oldCluster) || garageClusterHasManagedDefaultPool(newCluster)) {
		if err := validateClusterVolumeUpdate("spec.storage.metadata", oldCluster.Spec.Storage.Metadata, newCluster.Spec.Storage.Metadata); err != nil {
			return err
		}
		if err := validateClusterVolumeUpdate("spec.storage.data", oldCluster.Spec.Storage.Data, newCluster.Spec.Storage.Data); err != nil {
			return err
		}
	}
	if oldCluster.Spec.Gateway != nil && newCluster.Spec.Gateway != nil &&
		(garageClusterHasManagedGateway(oldCluster) || garageClusterHasManagedGateway(newCluster)) {
		oldGatewayMetadata := gatewayMetadataWithoutUnsupportedClaimTemplate(oldCluster.Spec.Gateway.Metadata)
		newGatewayMetadata := gatewayMetadataWithoutUnsupportedClaimTemplate(newCluster.Spec.Gateway.Metadata)
		// volumeAttributesClassName is mutable on a live volume (the operator
		// patches bound claims in place), so it must not trip the edge-gateway
		// "metadata cannot change" rule below; validateClusterVolumeUpdate
		// applies the unset-once-set rule separately.
		if oldGatewayMetadata != nil {
			oldGatewayMetadata.VolumeAttributesClassName = nil
		}
		if newGatewayMetadata != nil {
			newGatewayMetadata.VolumeAttributesClassName = nil
		}
		if oldGatewayMetadata != nil && newGatewayMetadata != nil {
			if err := validateLegacyClusterVolumeIgnoredFieldTransition("spec.gateway.metadata", oldGatewayMetadata, newGatewayMetadata); err != nil {
				return err
			}
			normalizeLegacyClusterVolumeShapes(oldGatewayMetadata, oldGatewayMetadata, newGatewayMetadata)
		}
		if !oldCluster.HasStorageTier() && !newCluster.HasStorageTier() &&
			!equality.Semantic.DeepEqual(oldGatewayMetadata, newGatewayMetadata) {
			return fmt.Errorf("spec.gateway.metadata cannot change while an edge gateway has live replicas: scale spec.gateway.replicas to 0, wait for its capacity-less roles to retire, then change the metadata PVC/EmptyDir configuration")
		}
		if err := validateClusterVolumeUpdate("spec.gateway.metadata", oldCluster.Spec.Gateway.Metadata, newCluster.Spec.Gateway.Metadata); err != nil {
			return err
		}
	}
	return nil
}

func validateClusterVolumeUpdate(field string, oldVolume, newVolume *VolumeConfig) error {
	if (oldVolume == nil) != (newVolume == nil) {
		return fmt.Errorf("%s volume topology is immutable while its default StatefulSet/PVC group has live replicas; drain the group to zero before changing volume sources", field)
	}
	if oldVolume == nil {
		return nil
	}
	if err := validateLegacyClusterVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return err
	}
	oldShape, newShape := *oldVolume, *newVolume
	oldShape.Size, newShape.Size = nil, nil
	oldShape.Paths, newShape.Paths = nil, nil
	// This legacy field was never rendered by any managed workload. Ignore it
	// when deciding whether a safe removal changes the actual PVC topology.
	oldShape.VolumeClaimTemplateSpec, newShape.VolumeClaimTemplateSpec = nil, nil
	// volumeAttributesClassName is the one PVC attribute that may change on a
	// live volume: the operator patches bound claims in place. Compare it
	// separately so a change is allowed but removal is not.
	oldShape.VolumeAttributesClassName, newShape.VolumeAttributesClassName = nil, nil
	if err := rejectVolumeAttributesClassUnset(field, oldVolume.VolumeAttributesClassName, newVolume.VolumeAttributesClassName); err != nil {
		return err
	}
	normalizeLegacyClusterVolumeShapes(oldVolume, &oldShape, &newShape)
	if !equality.Semantic.DeepEqual(oldShape, newShape) {
		return fmt.Errorf("%s PVC/EmptyDir type, storage class, access modes, selector, labels, annotations, and claim template are immutable while replicas are live; only size growth and volumeAttributesClassName changes are supported", field)
	}
	if err := validateClusterQuantityGrowth(field+".size", oldVolume.Size, newVolume.Size); err != nil {
		return err
	}
	if len(oldVolume.Paths) != len(newVolume.Paths) {
		return fmt.Errorf("%s.paths topology is immutable while replicas are live; migrate by draining/recreating the default StatefulSet/PVC group rather than changing StatefulSet claim templates", field)
	}
	for i := range oldVolume.Paths {
		oldPath, newPath := &oldVolume.Paths[i], &newVolume.Paths[i]
		if oldPath.Path != newPath.Path || oldPath.ReadOnly != newPath.ReadOnly ||
			(oldPath.Volume == nil) != (newPath.Volume == nil) {
			return fmt.Errorf("%s.paths[%d] path, readOnly state, and volume source are immutable while replicas are live", field, i)
		}
		if err := validateClusterQuantityGrowth(fmt.Sprintf("%s.paths[%d].capacity", field, i), oldPath.Capacity, newPath.Capacity); err != nil {
			return err
		}
		if oldPath.Volume == nil {
			continue
		}
		oldPathShape, newPathShape := *oldPath.Volume, *newPath.Volume
		pathField := fmt.Sprintf("%s.paths[%d].volume", field, i)
		if err := validateLegacyDataPathVolumeIgnoredFieldTransition(pathField, oldPath.Volume, newPath.Volume); err != nil {
			return err
		}
		oldPathShape.Size, newPathShape.Size = nil, nil
		oldPathShape.VolumeClaimTemplateSpec, newPathShape.VolumeClaimTemplateSpec = nil, nil
		oldPathShape.VolumeAttributesClassName, newPathShape.VolumeAttributesClassName = nil, nil
		if err := rejectVolumeAttributesClassUnset(pathField, oldPath.Volume.VolumeAttributesClassName, newPath.Volume.VolumeAttributesClassName); err != nil {
			return err
		}
		normalizeLegacyDataPathVolumeShapes(oldPath.Volume, &oldPathShape, &newPathShape)
		if !equality.Semantic.DeepEqual(oldPathShape, newPathShape) {
			return fmt.Errorf("%s.paths[%d].volume topology is immutable while replicas are live; only size growth and volumeAttributesClassName changes are supported", field, i)
		}
		if err := validateClusterQuantityGrowth(fmt.Sprintf("%s.paths[%d].volume.size", field, i), oldPath.Volume.Size, newPath.Volume.Size); err != nil {
			return err
		}
	}
	return nil
}

func validateClusterQuantityGrowth(field string, oldQuantity, newQuantity *resource.Quantity) error {
	return garageconfig.ValidateClusterQuantityGrowth(field, oldQuantity, newQuantity)
}

func storageRolloutRecoverySafeSpecChange(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldSpec := oldCluster.DeepCopy().Spec
	newSpec := newCluster.DeepCopy().Spec
	normalizeStorageRolloutRecoveryFields(&oldSpec)
	normalizeStorageRolloutRecoveryFields(&newSpec)
	oldCompare := oldCluster.DeepCopy()
	newCompare := newCluster.DeepCopy()
	oldCompare.Spec = oldSpec
	newCompare.Spec = newSpec
	return clustersEqualIgnoringRoleAndDefaults(oldCompare, newCompare)
}

func normalizeStorageRolloutRecoveryFields(spec *GarageClusterSpec) {
	if spec == nil {
		return
	}
	spec.Image = ""
	spec.ImageRepository = ""
	spec.ImagePullPolicy = ""
	spec.ImagePullSecrets = nil
	spec.ServiceAccountName = ""
	spec.S3API = nil
	spec.K2VAPI = nil
	spec.WebAPI = nil
	spec.Admin = nil
	spec.Database = nil
	spec.Blocks = nil
	spec.Discovery = nil
	spec.Security = nil
	spec.Logging = nil
	// Bind and timeout corrections can make a failed Garage process start and
	// rejoin. Keep RPC identity, bootstrap/public routing, Secrets, and Service
	// topology frozen; those require a coordinated cluster-wide migration.
	spec.Network.RPCBindPort = 0
	spec.Network.RPCBindAddress = ""
	spec.Network.RPCBindOutgoing = false
	spec.Network.RPCPingTimeout = nil
	spec.Network.RPCTimeout = nil
	if spec.Storage != nil {
		spec.Storage.MetadataSnapshotsDir = ""
		spec.Storage.MetadataAutoSnapshotInterval = ""
		spec.Storage.MetadataFsync = false
		spec.Storage.DataFsync = false
		spec.Storage.PodTemplate = PodTemplate{}
		for i := range spec.Storage.NodeLocalPools {
			spec.Storage.NodeLocalPools[i].PodTemplate = nil
		}
	}
	if spec.Gateway != nil {
		spec.Gateway.ReadinessProbe = nil
		spec.Gateway.PodTemplate = PodTemplate{}
	}
}

// storageRolloutActorName renders the actor a replacement transaction owns, so a
// denied edit says which node is mid-replacement instead of only that something
// is.
func storageRolloutActorName(rollout *StorageRolloutStatus) string {
	switch {
	case rollout == nil:
		return "an unnamed actor"
	case rollout.GarageNodeName != "":
		return "GarageNode " + rollout.GarageNodeName
	case rollout.NodeLocalPoolName != "":
		return "node-local pool " + rollout.NodeLocalPoolName + " on Kubernetes Node " + rollout.KubernetesNodeName
	default:
		return "Garage identity " + rollout.GarageNodeID
	}
}

// garageClusterNodeLocalPoolRolloutActive reports whether a concrete managed-Pod
// replacement transaction owns an actor right now.
//
// Admission keys on the transaction alone, deliberately not on
// StorageRolloutReady. That condition is a convergence signal, not a lock: it
// reads False/Waiting while a brand-new node completes its first identity
// discovery, and it reads stale whenever its observedGeneration merely trails a
// spec edit. Neither state owns an actor or has data to protect, so freezing the
// spec on them denies edits that are perfectly safe — observed as a scale-up
// making the matching scale-down unappliable, with status.storageRollout nil the
// whole time.
//
// It also breaks GitOps outright: Argo and Flux re-apply continuously, so a spec
// change during any settling period turns into a persistent sync error on a
// healthy cluster, with no action the user can take but wait and retry. When a
// transaction really is in flight, status.storageRollout is set and the freeze
// applies — which is what the annotation-removal guard below already says it
// means ("until the exact status.storageRollout actor converges").
func garageClusterNodeLocalPoolRolloutActive(cluster *GarageCluster) bool {
	return cluster != nil && cluster.Status.StorageRollout != nil
}

func effectiveStorageDrainConsistency(cluster *GarageCluster) string {
	if cluster == nil || cluster.Spec.Replication == nil || cluster.Spec.Replication.ConsistencyMode == "" {
		return consistencyModeConsistent
	}
	return strings.ToLower(cluster.Spec.Replication.ConsistencyMode)
}

func effectiveStorageDrainPeerPolicy(cluster *GarageCluster) StorageDrainUnverifiedPeersPolicy {
	if cluster == nil || cluster.Spec.LayoutManagement == nil || cluster.Spec.LayoutManagement.Drain == nil ||
		cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy == "" {
		return StorageDrainUnverifiedPeersBlock
	}
	return cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy
}

func storageDrainPolicyWarnings(cluster *GarageCluster) admission.Warnings {
	if effectiveStorageDrainPeerPolicy(cluster) != StorageDrainUnverifiedPeersAssumeConsistent {
		return nil
	}
	return admission.Warnings{
		"spec.layoutManagement.drain.unverifiedPeersPolicy=AssumeConsistent is an operator assertion the API cannot verify: every external/federated Garage process must run literal consistencyMode=consistent, S3 writes should be quiesced, and topology/Admin operations must be serialized across sites",
	}
}

func garageClusterPositiveStorageRemoval(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || oldCluster.Spec.Storage == nil {
		return false
	}
	if newCluster == nil || newCluster.Spec.Storage == nil {
		return garageClusterHasManagedDefaultPool(oldCluster) || len(oldCluster.Spec.Storage.NodeLocalPools) > 0
	}
	// Do not require the new side to have replicas > 0: N -> 0 removes the
	// entire managed PVC group and needs every positive-capacity drain gate.
	// Auto -> Manual is an ownership handoff and intentionally stays excluded.
	if garageClusterHasManagedDefaultPool(oldCluster) &&
		newCluster.EffectiveStorageLayoutPolicy() != layoutPolicyManual &&
		newCluster.Spec.Storage.Replicas < oldCluster.Spec.Storage.Replicas {
		return true
	}
	oldPools := nodeLocalPoolMap(oldCluster)
	newPools := nodeLocalPoolMap(newCluster)
	for name, oldPool := range oldPools {
		newPool, retained := newPools[name]
		if !retained || !equality.Semantic.DeepEqual(oldPool.Selector, newPool.Selector) {
			return true
		}
	}
	return false
}

// garageClusterHasManagedDefaultPool distinguishes the StatefulSet/PVC group
// from user-owned GarageNodes. storage.replicas is retained in Manual-mode API
// objects for compatibility but has no workload or membership semantics there.
func garageClusterHasManagedDefaultPool(cluster *GarageCluster) bool {
	return cluster != nil && cluster.Spec.Storage != nil &&
		cluster.Spec.Storage.Replicas > 0 &&
		cluster.EffectiveStorageLayoutPolicy() != layoutPolicyManual
}

func garageClusterHasManagedGateway(cluster *GarageCluster) bool {
	return cluster != nil && cluster.Spec.Gateway != nil &&
		cluster.Spec.Gateway.Replicas > 0 && cluster.Spec.LayoutPolicy != layoutPolicyManual
}

func gatewayMetadataWithoutUnsupportedClaimTemplate(volume *VolumeConfig) *VolumeConfig {
	if volume == nil {
		return nil
	}
	copy := volume.DeepCopy()
	copy.VolumeClaimTemplateSpec = nil
	return copy
}

// garageClusterStorageRemovalIsTopologyOnly prevents a departing process from
// being excluded from the desired rollout set in the same generation that
// changes its executable configuration. The old generation is the prepared
// drain boundary; runtime changes must converge there before membership moves.
//
// Replica count, pool additions/removals, and selectors are topology. A newly
// added pool may carry its initial definition, while every retained pool must
// keep all non-selector fields stable for the duration of the handoff.
func garageClusterStorageRemovalIsTopologyOnly(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil ||
		oldCluster.Spec.Storage == nil || newCluster.Spec.Storage == nil {
		return false
	}

	oldPools := nodeLocalPoolMap(oldCluster)
	newPools := nodeLocalPoolMap(newCluster)
	for name, oldPool := range oldPools {
		newPool, retained := newPools[name]
		if !retained {
			continue
		}
		oldDefinition := oldPool.DeepCopy()
		newDefinition := newPool.DeepCopy()
		oldDefinition.Selector = metav1.LabelSelector{}
		newDefinition.Selector = metav1.LabelSelector{}
		if !equality.Semantic.DeepEqual(oldDefinition, newDefinition) {
			return false
		}
	}

	oldSpec := oldCluster.DeepCopy().Spec
	newSpec := newCluster.DeepCopy().Spec
	oldSpec.Storage.Replicas = 0
	newSpec.Storage.Replicas = 0
	oldSpec.Storage.NodeLocalPools = nil
	newSpec.Storage.NodeLocalPools = nil
	oldCompare := oldCluster.DeepCopy()
	newCompare := newCluster.DeepCopy()
	oldCompare.Spec = oldSpec
	newCompare.Spec = newSpec
	return clustersEqualIgnoringRoleAndDefaults(oldCompare, newCompare)
}

func garageClusterDrainReadiness(cluster *GarageCluster) error {
	if cluster.Status.FactorMigration != nil {
		return fmt.Errorf("positive-capacity drain cannot start while status.factorMigration is active")
	}
	if cluster.Status.StorageRollout != nil {
		return fmt.Errorf("positive-capacity drain cannot start while status.storageRollout is active")
	}
	condition := findGarageClusterCondition(cluster.Status.Conditions, storageRolloutReadyCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != cluster.Generation {
		return fmt.Errorf("positive-capacity drain requires StorageRolloutReady=True at generation %d before it starts", cluster.Generation)
	}
	health := cluster.Status.Health
	if health == nil || health.Status != healthStatusHealthy || !health.Healthy || !health.Available ||
		health.StorageNodes == 0 || health.StorageNodesOK != health.StorageNodes || health.Partitions == 0 ||
		health.PartitionsQuorum != health.Partitions || health.PartitionsAllOK != health.Partitions {
		return fmt.Errorf("positive-capacity drain requires cached Garage health to show every storage node up and every partition fully replicated; the controller rechecks live health immediately before Apply")
	}
	return nil
}

func findGarageClusterCondition(conditions []metav1.Condition, conditionType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

func garageClusterDeleteUsesForeground(ctx context.Context) (bool, error) {
	request, err := admission.RequestFromContext(ctx)
	if err != nil || len(request.Options.Raw) == 0 {
		return false, nil
	}
	options := &metav1.DeleteOptions{}
	if err := json.Unmarshal(request.Options.Raw, options); err != nil {
		return false, fmt.Errorf("decoding delete propagation options: %w", err)
	}
	return options.PropagationPolicy != nil && *options.PropagationPolicy == metav1.DeletePropagationForeground, nil
}

// validateManagedGarageClusterName applies only the bounds required by the
// workloads the current spec actually owns. A management handle owns no
// Kubernetes workload or Service, and node-local-only/Manual clusters do not
// synthesize default-pool GarageNode StatefulSets. Keeping the checks
// shape-aware avoids bricking safe pre-existing handles and external-member
// configurations merely because an unrelated Auto shape has a tighter name.
type managedNameViolation struct {
	actor   string
	message string
}

func validateManagedGarageClusterName(cluster *GarageCluster) error {
	violations := managedGarageClusterNameViolations(cluster)
	if len(violations) == 0 {
		return nil
	}
	return fmt.Errorf("%s", violations[0].message)
}

func managedGarageClusterNameViolations(cluster *GarageCluster) []managedNameViolation {
	if cluster == nil || cluster.Name == "" {
		return nil
	}
	name := cluster.Name
	violations := make([]managedNameViolation, 0)
	if errs := utilvalidation.IsDNS1035Label(name); len(errs) > 0 {
		violations = append(violations, managedNameViolation{
			actor:   "metadata.name",
			message: fmt.Sprintf("metadata.name: must be a DNS-1035 label because it is used in managed labels and resource names: %s", strings.Join(errs, "; ")),
		})
	}
	if cluster.IsManagementHandle() {
		return violations
	}
	if errs := utilvalidation.IsDNS1035Label(name + "-headless"); len(errs) > 0 {
		violations = append(violations, managedNameViolation{
			actor:   "Service/headless",
			message: fmt.Sprintf("metadata.name: %q makes the managed headless Service %q invalid: %s", name, name+"-headless", strings.Join(errs, "; ")),
		})
	}

	if garageClusterHasManagedDefaultPool(cluster) {
		violations = append(violations, autoGarageNodeNameViolations(name, "storage", cluster.Spec.Storage.Replicas)...)
	}
	if cluster.HasStorageTier() && garageClusterHasManagedGateway(cluster) {
		violations = append(violations, autoGarageNodeNameViolations(name, "gateway", cluster.Spec.Gateway.Replicas)...)
	}
	if !cluster.HasStorageTier() && garageClusterHasManagedGateway(cluster) {
		ordinal := cluster.Spec.Gateway.Replicas - 1
		podName := fmt.Sprintf("%s-gateway-%d", name, ordinal)
		if errs := utilvalidation.IsValidLabelValue(podName); len(errs) > 0 {
			violations = append(violations, managedNameViolation{
				actor:   "StatefulSet/gateway/Pod/name-bound",
				message: fmt.Sprintf("metadata.name: %q makes edge gateway StatefulSet Pod label %q invalid at spec.gateway.replicas=%d: %s", name, podName, cluster.Spec.Gateway.Replicas, strings.Join(errs, "; ")),
			})
		}
	}
	return violations
}

func autoGarageNodeNameViolations(clusterName, tier string, replicas int32) []managedNameViolation {
	if replicas <= 0 {
		return nil
	}
	ordinal := replicas - 1
	podName := fmt.Sprintf("%s-%s-%d-0", clusterName, tier, ordinal)
	if errs := utilvalidation.IsValidLabelValue(podName); len(errs) > 0 {
		return []managedNameViolation{{
			actor:   fmt.Sprintf("GarageNode/%s/name-bound", tier),
			message: fmt.Sprintf("metadata.name: %q makes Auto %s GarageNode Pod label %q invalid at replicas=%d: %s", clusterName, tier, podName, replicas, strings.Join(errs, "; ")),
		}}
	}
	return nil
}

// validateManagedGarageClusterNameUpdate grandfatheres only actors that were
// already impossible before this update. Metadata/finalizer updates and a
// monotonic retirement may proceed, but a new actor or a workload-rendering
// change against a retained impossible actor fails before any child mutation.
func validateManagedGarageClusterNameUpdate(oldCluster, newCluster *GarageCluster) (bool, error) {
	newViolations := managedGarageClusterNameViolations(newCluster)
	if len(newViolations) == 0 {
		return false, nil
	}
	oldViolations := managedGarageClusterNameViolations(oldCluster)
	oldActors := make(map[string]struct{}, len(oldViolations))
	for _, violation := range oldViolations {
		oldActors[violation.actor] = struct{}{}
	}
	for _, violation := range newViolations {
		if _, existed := oldActors[violation.actor]; !existed {
			return false, fmt.Errorf("update introduces an invalid managed child: %s", violation.message)
		}
	}
	if newCluster != nil && !newCluster.DeletionTimestamp.IsZero() {
		return true, nil
	}
	if oldCluster != nil && newCluster != nil && clustersEqualIgnoringRoleAndDefaults(oldCluster, newCluster) {
		return true, nil
	}
	if garageClusterNameUpdateOnlyRetiresManagedActors(oldCluster, newCluster) {
		return true, nil
	}
	return false, fmt.Errorf("metadata.name has an already-invalid managed child; only metadata/finalizer updates or a monotonic scale-down, tier removal, or Auto-to-Manual retirement may proceed until every derived workload name is valid")
}

func garageClusterNameUpdateOnlyRetiresManagedActors(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldCopy := oldCluster.DeepCopy()
	newCopy := newCluster.DeepCopy()

	if oldCopy.Spec.Storage != nil {
		switch {
		case newCopy.Spec.Storage == nil:
			oldCopy.Spec.Storage = nil
		case newCopy.Spec.Storage.Replicas <= oldCopy.Spec.Storage.Replicas:
			oldCopy.Spec.Storage.Replicas = newCopy.Spec.Storage.Replicas
			if oldCluster.EffectiveStorageLayoutPolicy() != layoutPolicyManual &&
				newCluster.EffectiveStorageLayoutPolicy() == layoutPolicyManual {
				oldCopy.Spec.Storage.DefaultGroupLayoutPolicy = newCopy.Spec.Storage.DefaultGroupLayoutPolicy
				// The deprecated storage.layoutPolicy alias selects the same policy.
				oldCopy.Spec.Storage.LayoutPolicy = newCopy.Spec.Storage.LayoutPolicy
			}
		}
	}
	if oldCopy.Spec.Gateway != nil {
		switch {
		case newCopy.Spec.Gateway == nil:
			oldCopy.Spec.Gateway = nil
		case newCopy.Spec.Gateway.Replicas <= oldCopy.Spec.Gateway.Replicas:
			oldCopy.Spec.Gateway.Replicas = newCopy.Spec.Gateway.Replicas
		}
	}
	if oldCopy.Spec.LayoutPolicy != layoutPolicyManual && newCopy.Spec.LayoutPolicy == layoutPolicyManual {
		oldCopy.Spec.LayoutPolicy = newCopy.Spec.LayoutPolicy
	}
	return clustersEqualIgnoringRoleAndDefaults(oldCopy, newCopy)
}

func neutralizeLegacyGarageClusterReplicaBoundsForValidation(
	oldCluster, validationCluster *GarageCluster,
) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	neutralize := func(field string, oldReplicas int32, newReplicas *int32) error {
		if newReplicas == nil || oldReplicas <= maxManagedTierReplicas || *newReplicas <= maxManagedTierReplicas {
			return nil
		}
		if *newReplicas > oldReplicas {
			return fmt.Errorf(
				"%s exceeds the supported maximum %d and may only remain unchanged or decrease until it is within the bound",
				field, maxManagedTierReplicas,
			)
		}
		*newReplicas = maxManagedTierReplicas
		warnings = append(warnings, fmt.Sprintf(
			"%s exceeds the supported maximum %d; this non-expanding update is temporarily tolerated so replicas can be retired",
			field, maxManagedTierReplicas,
		))
		return nil
	}
	if oldCluster.Spec.Storage != nil && validationCluster.Spec.Storage != nil {
		if err := neutralize(
			"spec.storage.replicas", oldCluster.Spec.Storage.Replicas, &validationCluster.Spec.Storage.Replicas,
		); err != nil {
			return warnings, err
		}
	}
	if oldCluster.Spec.Gateway != nil && validationCluster.Spec.Gateway != nil {
		if err := neutralize(
			"spec.gateway.replicas", oldCluster.Spec.Gateway.Replicas, &validationCluster.Spec.Gateway.Replicas,
		); err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func neutralizeLegacyGarageClusterTierShapeForValidation(
	oldCluster, newCluster, validationCluster *GarageCluster, specUnchanged bool,
) (admission.Warnings, error) {
	if oldCluster == nil || newCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings

	newHasConflictingOwnership := newCluster.Spec.Storage != nil && newCluster.Spec.ConnectTo != nil
	if newHasConflictingOwnership {
		oldHasConflictingOwnership := oldCluster.Spec.Storage != nil && oldCluster.Spec.ConnectTo != nil
		if !oldHasConflictingOwnership || !specUnchanged {
			return warnings, fmt.Errorf("legacy spec.storage together with spec.connectTo may remain only on a byte-for-byte unchanged spec while metadata/finalizers are repaired; remove one ownership model before changing the spec")
		}
		validationCluster.Spec.ConnectTo = nil
		warnings = append(warnings, "legacy spec.storage together with spec.connectTo is temporarily tolerated only for an unchanged-spec metadata/finalizer update; remove one ownership model")
	}

	// Only an operator-managed (non-Manual) default group renders PVCs from
	// spec.storage.metadata/data. Under an effective Manual storage policy the
	// replicas field has no workload semantics and validateStorageTier does not
	// require volumes on create, so ordinary updates must not be refused here.
	if garageClusterHasManagedDefaultPool(newCluster) &&
		(newCluster.Spec.Storage.Metadata == nil || newCluster.Spec.Storage.Data == nil) {
		oldMissingDefaultVolumes := oldCluster.Spec.Storage != nil && oldCluster.Spec.Storage.Replicas > 0 &&
			(oldCluster.Spec.Storage.Metadata == nil || oldCluster.Spec.Storage.Data == nil)
		if !oldMissingDefaultVolumes || !specUnchanged {
			return warnings, fmt.Errorf("legacy default storage replicas without both metadata and data may remain only on a byte-for-byte unchanged spec while metadata/finalizers are repaired; add both volumes or scale the default group to zero")
		}
		validationCluster.Spec.Storage.Replicas = 0
		warnings = append(warnings, "legacy default storage replicas without both metadata and data are temporarily tolerated only for an unchanged-spec metadata/finalizer update; add both volumes or scale the default group to zero")
	}
	return warnings, nil
}

func neutralizeLegacyConversionTransportForValidation(
	oldCluster, newCluster, validationCluster *GarageCluster,
) (admission.Warnings, bool, error) {
	if oldCluster == nil || newCluster == nil || validationCluster == nil {
		return nil, false, nil
	}
	var warnings admission.Warnings
	for _, key := range []string{
		v1beta1PoolConversionPayloadAnnotation,
		v1beta1GatewayConversionPayloadAnnotation,
	} {
		oldValue, oldPresent := oldCluster.Annotations[key]
		newValue, newPresent := newCluster.Annotations[key]
		if !oldPresent {
			continue
		}
		switch {
		case !newPresent:
			// Monotonic removal of a formerly unreserved annotation is safe.
		case newValue == oldValue:
			delete(validationCluster.Annotations, key)
			warnings = append(warnings, fmt.Sprintf(
				"metadata.annotations[%q] is now reserved for conversion; its unchanged legacy value is ignored during this update and should be removed",
				key,
			))
		default:
			return warnings, false, fmt.Errorf(
				"metadata.annotations[%q] is now reserved for conversion and a released value may only remain byte-for-byte unchanged or be removed",
				key,
			)
		}
	}

	oldMarker := oldCluster.Annotations[v1beta2OnlyAnnotation]
	newMarker, newMarkerPresent := newCluster.Annotations[v1beta2OnlyAnnotation]
	oldReserved, oldOther := splitConversionMarkerComponents(oldMarker)
	newReserved, newOther := splitConversionMarkerComponents(newMarker)
	if len(oldReserved) > 0 {
		if !newMarkerPresent {
			newReserved, newOther = nil, nil
		}
		if !stringMultisetSubset(newReserved, oldReserved) || !equality.Semantic.DeepEqual(oldOther, newOther) {
			return warnings, false, fmt.Errorf(
				"metadata.annotations[%q] contains components now reserved for conversion; reserved components may only remain unchanged or be removed while other components stay unchanged",
				v1beta2OnlyAnnotation,
			)
		}
		if len(newReserved) > 0 {
			if len(newOther) == 0 {
				delete(validationCluster.Annotations, v1beta2OnlyAnnotation)
			} else {
				validationCluster.Annotations[v1beta2OnlyAnnotation] = strings.Join(newOther, ",")
			}
			warnings = append(warnings, fmt.Sprintf(
				"metadata.annotations[%q] retains unchanged components now reserved for conversion; they are ignored during this update and should be removed",
				v1beta2OnlyAnnotation,
			))
		}
	}

	oldSize, err := oldCluster.projectedV1beta1ConversionAnnotationSize()
	if err != nil {
		return warnings, false, fmt.Errorf("projecting old v1beta1 conversion annotation size: %w", err)
	}
	newSize, err := newCluster.projectedV1beta1ConversionAnnotationSize()
	if err != nil {
		return warnings, false, fmt.Errorf("projecting new v1beta1 conversion annotation size: %w", err)
	}
	if newSize <= kubernetesTotalAnnotationSizeLimit {
		return warnings, false, nil
	}
	if oldSize <= kubernetesTotalAnnotationSizeLimit || newSize > oldSize {
		return warnings, false, fmt.Errorf(
			"v1beta2-only storage.nodeLocalPools/gateway conversion projection exceeds Kubernetes' %d-byte annotation limit and may not grow (%d -> %d)",
			kubernetesTotalAnnotationSizeLimit, oldSize, newSize,
		)
	}
	warnings = append(warnings, fmt.Sprintf(
		"v1beta1 conversion projection remains above Kubernetes' %d-byte annotation limit (%d bytes); this non-expanding update is temporarily tolerated so v1beta2-only fields or annotations can be reduced",
		kubernetesTotalAnnotationSizeLimit, newSize,
	))
	return warnings, true, nil
}

func splitConversionMarkerComponents(value string) (reserved, other []string) {
	if value == "" {
		return nil, nil
	}
	for _, component := range strings.Split(value, ",") {
		switch component {
		case v1beta1PoolConversionMarker, v1beta1GatewayConversionMarker:
			reserved = append(reserved, component)
		default:
			other = append(other, component)
		}
	}
	return reserved, other
}

func stringMultisetSubset(subset, superset []string) bool {
	remaining := append([]string(nil), superset...)
	for _, value := range subset {
		match := -1
		for i := range remaining {
			if remaining[i] == value {
				match = i
				break
			}
		}
		if match < 0 {
			return false
		}
		remaining = append(remaining[:match], remaining[match+1:]...)
	}
	return true
}

func validateAdminBindAddress(addr string) error {
	_, err := garageconfig.ManagedBindPort(addr, 0, 3903, "admin.bindAddress")
	return err
}

func adminPortForUpdateValidation(cluster *GarageCluster) (uint16, error) {
	const defaultPort = uint16(3903)
	if cluster == nil || cluster.Spec.Admin == nil {
		return defaultPort, nil
	}
	admin := cluster.Spec.Admin
	if admin.BindAddress != "" {
		_, portText, err := net.SplitHostPort(admin.BindAddress)
		if err != nil {
			return 0, err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return 0, fmt.Errorf("invalid Admin API port %q", portText)
		}
		return uint16(port), nil
	}
	if admin.BindPort != 0 {
		return uint16(admin.BindPort), nil
	}
	return defaultPort, nil
}

func validateAdminPortUpdate(oldCluster, newCluster *GarageCluster) error {
	if oldCluster == nil || newCluster == nil ||
		(oldCluster.IsManagementHandle() && newCluster.IsManagementHandle()) {
		return nil
	}
	oldPort, oldErr := adminPortForUpdateValidation(oldCluster)
	newPort, newErr := adminPortForUpdateValidation(newCluster)
	if newErr != nil {
		return fmt.Errorf("resolving new Admin API port: %w", newErr)
	}
	if oldErr != nil {
		// Permit an object admitted by an older validator to repair an invalid
		// address. Every newly valid state is immutable from that point onward.
		return nil
	}
	if oldPort != newPort {
		return fmt.Errorf("spec.admin effective TCP port is immutable after create (%d -> %d): managed Services, direct Pod probes, and immutable generated endpoints cannot switch ports ahead of an OnDelete workload rollout", oldPort, newPort)
	}
	return nil
}

func validateDatabaseEngineUpdate(oldObj, newObj *GarageCluster) (string, error) {
	oldEngine, newEngine := "", ""
	if oldObj != nil && oldObj.Spec.Database != nil {
		oldEngine = oldObj.Spec.Database.Engine
	}
	if newObj != nil && newObj.Spec.Database != nil {
		newEngine = newObj.Spec.Database.Engine
	}
	var annotations map[string]string
	if newObj != nil {
		annotations = newObj.Annotations
	}
	return garageconfig.ValidateDatabaseEngineUpdate(oldEngine, newEngine, annotations)
}
