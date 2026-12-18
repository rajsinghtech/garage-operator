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

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// v1beta1LegacyRPCSecretMigrationSourceChangeAllowed applies the v1beta2
// staging exemption for the released GARAGE_RPC_SECRET migration. The retained
// override may live in the default group's env or in a preserved gateway-tier
// payload, so evaluate it on the hub form rather than re-deriving it here.
func v1beta1LegacyRPCSecretMigrationSourceChangeAllowed(oldObj, newObj *GarageCluster) bool {
	oldHub, err := v1beta1ViewToHub(oldObj)
	if err != nil {
		return false
	}
	newHub, err := v1beta1ViewToHub(newObj)
	if err != nil {
		return false
	}
	return v1beta2.LegacyRPCSecretMigrationSourceChangeAllowed(oldHub, newHub)
}

func v1beta1EffectiveRPCIdentitySource(cluster *GarageCluster) string {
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
	if cluster.isManagementHandle() {
		// A handle with no explicit or inherited RPC source owns no Garage
		// workload identity. It may attach its first source later to enable
		// deterministic GarageKey creation; once attached, the source is immutable.
		return ""
	}
	return "secret:" + cluster.Namespace + "/" + cluster.Name + "-rpc-secret:rpc-secret"
}

func validateV1Beta1GarageLayoutOwnershipUpdate(oldCluster, newCluster *GarageCluster) error {
	oldMode, oldTarget := v1beta1GarageLayoutOwnershipIdentity(oldCluster)
	newMode, newTarget := v1beta1GarageLayoutOwnershipIdentity(newCluster)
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

func v1beta1GarageLayoutOwnershipIdentity(cluster *GarageCluster) (mode, target string) {
	if cluster == nil {
		return "self-owned", ""
	}
	if cluster.isManagementHandle() {
		return "management-handle", v1beta1ConnectedGarageLayoutTarget(cluster, true)
	}
	if cluster.Spec.Gateway {
		return "edge-gateway", v1beta1ConnectedGarageLayoutTarget(cluster, false)
	}
	return "self-owned", cluster.Namespace + "/" + cluster.Name
}

func v1beta1ConnectedGarageLayoutTarget(cluster *GarageCluster, endpointFirst bool) string {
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
			key = defaultRPCSecretKey
		}
		return "rpcSecretRef:" + cluster.Namespace + "/" + connectTo.RPCSecretRef.Name + ":" + key
	}
	return "generatedRpcSecret:" + cluster.Namespace + "/" + cluster.Name
}

func validateV1Beta1DefaultVolumeUpdate(oldCluster, newCluster *GarageCluster) error {
	if oldCluster == nil || newCluster == nil {
		return nil
	}
	if err := validateV1Beta1VolumeDataSourceRefsImmutable(oldCluster, newCluster); err != nil {
		return err
	}
	// Mirrors v1beta2 garageClusterHasManagedGateway: under layoutPolicy Manual
	// the operator renders no gateway workload, so spec.storage.metadata (the
	// v1beta1 spelling of spec.gateway.metadata) has no live PVC to protect.
	if oldCluster.Spec.Gateway && newCluster.Spec.Gateway &&
		(v1beta1HasManagedEdgeGateway(oldCluster) || v1beta1HasManagedEdgeGateway(newCluster)) {
		oldGatewayMetadata := v1Beta1GatewayMetadataWithoutUnsupportedClaimTemplate(oldCluster.Spec.Storage.Metadata)
		newGatewayMetadata := v1Beta1GatewayMetadataWithoutUnsupportedClaimTemplate(newCluster.Spec.Storage.Metadata)
		// volumeAttributesClassName is mutable on a live volume (the operator
		// patches bound claims in place), so it is excluded from the "metadata
		// cannot change" comparison below; removal of a configured value is
		// still rejected.
		if oldGatewayMetadata != nil && newGatewayMetadata != nil {
			if err := rejectVolumeAttributesClassUnset("spec.storage.metadata",
				oldGatewayMetadata.VolumeAttributesClassName, newGatewayMetadata.VolumeAttributesClassName); err != nil {
				return err
			}
		}
		if oldGatewayMetadata != nil {
			oldGatewayMetadata.VolumeAttributesClassName = nil
		}
		if newGatewayMetadata != nil {
			newGatewayMetadata.VolumeAttributesClassName = nil
		}
		if oldGatewayMetadata != nil && newGatewayMetadata != nil {
			if err := validateLegacyV1Beta1ClusterVolumeIgnoredFieldTransition(
				"spec.storage.metadata", oldGatewayMetadata, newGatewayMetadata,
			); err != nil {
				return err
			}
			normalizeLegacyV1Beta1ClusterVolumeShapes(oldGatewayMetadata, oldGatewayMetadata, newGatewayMetadata)
		}
		if !equality.Semantic.DeepEqual(oldGatewayMetadata, newGatewayMetadata) {
			return fmt.Errorf("spec.storage.metadata cannot change while an edge gateway has live replicas: scale spec.replicas to 0, wait for its capacity-less roles to retire, then change the metadata PVC/EmptyDir configuration")
		}
	}
	if !v1beta1HasManagedDefaultPool(oldCluster) && !v1beta1HasManagedDefaultPool(newCluster) {
		return nil
	}
	if err := validateV1Beta1ClusterVolumeUpdate("spec.storage.metadata", oldCluster.Spec.Storage.Metadata, newCluster.Spec.Storage.Metadata); err != nil {
		return err
	}
	if !oldCluster.Spec.Gateway && !newCluster.Spec.Gateway {
		if err := validateV1Beta1ClusterVolumeUpdate("spec.storage.data", oldCluster.Spec.Storage.Data, newCluster.Spec.Storage.Data); err != nil {
			return err
		}
	}
	return nil
}

func v1beta1HasManagedEdgeGateway(cluster *GarageCluster) bool {
	return cluster != nil && cluster.Spec.Gateway && cluster.Spec.Replicas > 0 &&
		cluster.Spec.LayoutPolicy != layoutPolicyManual
}

func v1Beta1GatewayMetadataWithoutUnsupportedClaimTemplate(volume *VolumeConfig) *VolumeConfig {
	if volume == nil {
		return nil
	}
	copy := volume.DeepCopy()
	copy.VolumeClaimTemplateSpec = nil
	return copy
}

func validateV1Beta1ClusterVolumeUpdate(field string, oldVolume, newVolume *VolumeConfig) error {
	if (oldVolume == nil) != (newVolume == nil) {
		return fmt.Errorf("%s volume topology is immutable while the default StatefulSet/PVC group has live replicas; drain the group to zero before changing volume sources", field)
	}
	if oldVolume == nil {
		return nil
	}
	if err := validateLegacyV1Beta1ClusterVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return err
	}
	oldShape, newShape := *oldVolume, *newVolume
	oldShape.Size, newShape.Size = nil, nil
	oldShape.Paths, newShape.Paths = nil, nil
	oldShape.VolumeClaimTemplateSpec, newShape.VolumeClaimTemplateSpec = nil, nil
	// volumeAttributesClassName may change on a live volume; removal may not.
	oldShape.VolumeAttributesClassName, newShape.VolumeAttributesClassName = nil, nil
	if err := rejectVolumeAttributesClassUnset(field, oldVolume.VolumeAttributesClassName, newVolume.VolumeAttributesClassName); err != nil {
		return err
	}
	normalizeLegacyV1Beta1ClusterVolumeShapes(oldVolume, &oldShape, &newShape)
	if !equality.Semantic.DeepEqual(oldShape, newShape) {
		return fmt.Errorf("%s PVC/EmptyDir type, storage class, access modes, selector, labels, annotations, and claim template are immutable while replicas are live; only size growth and volumeAttributesClassName changes are supported", field)
	}
	if err := validateV1Beta1QuantityGrowth(field+".size", oldVolume.Size, newVolume.Size); err != nil {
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
		if err := validateV1Beta1QuantityGrowth(fmt.Sprintf("%s.paths[%d].capacity", field, i), oldPath.Capacity, newPath.Capacity); err != nil {
			return err
		}
		if oldPath.Volume == nil {
			continue
		}
		oldPathShape, newPathShape := *oldPath.Volume, *newPath.Volume
		pathField := fmt.Sprintf("%s.paths[%d].volume", field, i)
		if err := validateLegacyV1Beta1DataPathVolumeIgnoredFieldTransition(pathField, oldPath.Volume, newPath.Volume); err != nil {
			return err
		}
		oldPathShape.Size, newPathShape.Size = nil, nil
		oldPathShape.VolumeClaimTemplateSpec, newPathShape.VolumeClaimTemplateSpec = nil, nil
		oldPathShape.VolumeAttributesClassName, newPathShape.VolumeAttributesClassName = nil, nil
		if err := rejectVolumeAttributesClassUnset(pathField, oldPath.Volume.VolumeAttributesClassName, newPath.Volume.VolumeAttributesClassName); err != nil {
			return err
		}
		normalizeLegacyV1Beta1DataPathVolumeShapes(oldPath.Volume, &oldPathShape, &newPathShape)
		if !equality.Semantic.DeepEqual(oldPathShape, newPathShape) {
			return fmt.Errorf("%s.paths[%d].volume topology is immutable while replicas are live; only size growth and volumeAttributesClassName changes are supported", field, i)
		}
		if err := validateV1Beta1QuantityGrowth(fmt.Sprintf("%s.paths[%d].volume.size", field, i), oldPath.Volume.Size, newPath.Volume.Size); err != nil {
			return err
		}
	}
	return nil
}

func validateV1Beta1QuantityGrowth(field string, oldQuantity, newQuantity *resource.Quantity) error {
	return garageconfig.ValidateClusterQuantityGrowth(field, oldQuantity, newQuantity)
}

func v1beta1StorageRolloutRecoverySafeSpecChange(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldSpec := oldCluster.DeepCopy().Spec
	newSpec := newCluster.DeepCopy().Spec
	normalizeV1Beta1StorageRolloutRecoveryFields(&oldSpec)
	normalizeV1Beta1StorageRolloutRecoveryFields(&newSpec)
	return equality.Semantic.DeepEqual(oldSpec, newSpec)
}

func normalizeV1Beta1StorageRolloutRecoveryFields(spec *GarageClusterSpec) {
	if spec == nil {
		return
	}
	spec.Image = ""
	spec.ImageRepository = ""
	spec.ImagePullPolicy = ""
	spec.ImagePullSecrets = nil
	spec.Resources = corev1.ResourceRequirements{}
	spec.NodeSelector = nil
	spec.Tolerations = nil
	spec.Affinity = nil
	spec.PodAnnotations = nil
	spec.PodLabels = nil
	spec.InitContainers = nil
	spec.ExtraContainers = nil
	spec.ExtraVolumes = nil
	spec.PriorityClassName = ""
	spec.ServiceAccountName = ""
	spec.SecurityContext = nil
	spec.ContainerSecurityContext = nil
	spec.TopologySpreadConstraints = nil
	spec.S3API = nil
	spec.K2VAPI = nil
	spec.WebAPI = nil
	spec.Admin = nil
	spec.Database = nil
	spec.Blocks = nil
	spec.Discovery = nil
	spec.Security = nil
	spec.Network.RPCBindPort = 0
	spec.Network.RPCBindAddress = ""
	spec.Network.RPCBindOutgoing = false
	spec.Network.RPCPingTimeout = nil
	spec.Network.RPCTimeout = nil
	spec.Storage.MetadataSnapshotsDir = ""
	spec.Storage.MetadataAutoSnapshotInterval = ""
	spec.Storage.MetadataFsync = false
	spec.Storage.DataFsync = false
	spec.Storage.Env = nil
	spec.Storage.EnvFrom = nil
	spec.Logging = nil
}

// v1beta1StorageRolloutActorName renders the actor a replacement transaction owns.
// See the v1beta2 counterpart.
func v1beta1StorageRolloutActorName(rollout *StorageRolloutStatus) string {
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

// garageClusterNodeLocalPoolRolloutActive keys the admission freeze on a concrete
// replacement transaction rather than on the StorageRolloutReady convergence
// signal. See the v1beta2 counterpart for why.
func garageClusterNodeLocalPoolRolloutActive(cluster *GarageCluster) bool {
	return cluster != nil && cluster.Status.StorageRollout != nil
}

func v1beta1HasStorage(cluster *GarageCluster) bool {
	return cluster != nil && !cluster.Spec.Gateway && !cluster.isManagementHandle()
}

func v1beta1EffectiveDeletionPolicy(cluster *GarageCluster) DeletionPolicy {
	if cluster == nil {
		return DeletionPolicyDestroy
	}
	if cluster.Spec.DeletionPolicy != "" {
		return cluster.Spec.DeletionPolicy
	}
	if len(cluster.Spec.RemoteClusters) > 0 {
		return DeletionPolicyDrain
	}
	return DeletionPolicyDestroy
}

func v1beta1StorageDrainConsistency(cluster *GarageCluster) string {
	if cluster == nil || cluster.Spec.Replication == nil || cluster.Spec.Replication.ConsistencyMode == "" {
		return consistencyModeConsistent
	}
	return strings.ToLower(cluster.Spec.Replication.ConsistencyMode)
}

func v1beta1StorageDrainPeerPolicy(cluster *GarageCluster) StorageDrainUnverifiedPeersPolicy {
	if cluster == nil || cluster.Spec.LayoutManagement == nil || cluster.Spec.LayoutManagement.Drain == nil ||
		cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy == "" {
		return StorageDrainUnverifiedPeersBlock
	}
	return cluster.Spec.LayoutManagement.Drain.UnverifiedPeersPolicy
}

func v1beta1StorageDrainWarnings(cluster *GarageCluster) admission.Warnings {
	if v1beta1StorageDrainPeerPolicy(cluster) != StorageDrainUnverifiedPeersAssumeConsistent {
		return nil
	}
	return admission.Warnings{
		"spec.layoutManagement.drain.unverifiedPeersPolicy=AssumeConsistent is an operator assertion the API cannot verify: every external/federated Garage process must run literal consistencyMode=consistent, S3 writes should be quiesced, and topology/Admin operations must be serialized across sites",
	}
}

func v1beta1PositiveStorageRemoval(oldCluster, newCluster *GarageCluster) bool {
	if !v1beta1HasStorage(oldCluster) {
		return false
	}
	if !v1beta1HasStorage(newCluster) {
		return v1beta1HasManagedDefaultPool(oldCluster)
	}
	// The new side deliberately does not require replicas > 0: N -> 0 is the
	// most consequential default-group removal and must pass the same prepared
	// drain boundary as N -> N-1. Auto -> Manual remains an ownership handoff,
	// not an operator-driven removal.
	if v1beta1HasManagedDefaultPool(oldCluster) &&
		newCluster.effectiveStorageLayoutPolicy() != layoutPolicyManual &&
		newCluster.Spec.Replicas < oldCluster.Spec.Replicas {
		return true
	}
	return false
}

func v1beta1HasManagedDefaultPool(cluster *GarageCluster) bool {
	return v1beta1HasStorage(cluster) && cluster.Spec.Replicas > 0 &&
		cluster.effectiveStorageLayoutPolicy() != layoutPolicyManual
}

func v1beta1StorageRemovalIsTopologyOnly(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil || !v1beta1HasStorage(oldCluster) || !v1beta1HasStorage(newCluster) {
		return false
	}
	oldSpec := oldCluster.DeepCopy().Spec
	newSpec := newCluster.DeepCopy().Spec
	oldSpec.Replicas = 0
	newSpec.Replicas = 0
	return equality.Semantic.DeepEqual(oldSpec, newSpec)
}

func v1beta1DrainReadiness(cluster *GarageCluster) error {
	if cluster.Status.FactorMigration != nil {
		return fmt.Errorf("positive-capacity drain cannot start while status.factorMigration is active")
	}
	if cluster.Status.StorageRollout != nil {
		return fmt.Errorf("positive-capacity drain cannot start while status.storageRollout is active")
	}
	var rollout *metav1.Condition
	for i := range cluster.Status.Conditions {
		if cluster.Status.Conditions[i].Type == ConditionStorageRolloutReady {
			rollout = &cluster.Status.Conditions[i]
			break
		}
	}
	if rollout == nil || rollout.Status != metav1.ConditionTrue || rollout.ObservedGeneration != cluster.Generation {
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

func v1beta1DeleteUsesForeground(ctx context.Context) (bool, error) {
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

func annotationContainsNodeLocalPools(value string) bool {
	for _, part := range strings.Split(value, ",") {
		if part == v1beta2AnnotationNodeLocalPoolsPresent {
			return true
		}
	}
	return false
}

func annotationContainsGatewayTier(value string) bool {
	for _, part := range strings.Split(value, ",") {
		if part == v1beta2AnnotationGatewayTierComponent {
			return true
		}
	}
	return false
}

// validateV1Beta1ConversionTransportUpdate protects v1beta2-only fields carried
// through a v1beta1 read/modify/write. It intentionally runs before ordinary
// v1beta1 shape validation so a missing envelope on a pool-only projection is
// reported as the exact data-safety violation rather than as missing default-
// group storage fields.
//
// Admission webhook rules default to matchPolicy=Equivalent. Kubernetes also
// invokes this v1beta1 webhook for a v1beta2 request after converting both
// objects to v1beta1, so the invariant applies only when the client actually
// addressed v1beta1. Legitimate v1beta2 edits remain the v1beta2 webhook's job.
func validateV1Beta1ConversionTransportUpdate(ctx context.Context, oldObj, newObj *GarageCluster) error {
	if originalGarageClusterRequestVersion(ctx) != GroupVersion.Version {
		return nil
	}

	oldPoolPayload, oldPoolPayloadPresent := oldObj.Annotations[v1beta2AnnotationNodeLocalPoolsData]
	newPoolPayload, newPoolPayloadPresent := newObj.Annotations[v1beta2AnnotationNodeLocalPoolsData]
	oldPoolMarker := annotationContainsNodeLocalPools(
		oldObj.Annotations[v1beta2AnnotationGatewayTierPresent],
	)
	newPoolMarker := annotationContainsNodeLocalPools(
		newObj.Annotations[v1beta2AnnotationGatewayTierPresent],
	)
	if oldPoolPayloadPresent && newPoolPayloadPresent && newPoolPayload != oldPoolPayload {
		return fmt.Errorf(
			"%s is a reserved conversion payload for v1beta2 storage.nodeLocalPools and must be preserved; use the v1beta2 API to modify node-local pools",
			v1beta2AnnotationNodeLocalPoolsData,
		)
	}
	if oldPoolPayload != "" && !newPoolPayloadPresent {
		return fmt.Errorf(
			"%s is a reserved conversion payload for v1beta2 storage.nodeLocalPools and must be preserved; use the v1beta2 API to modify node-local pools",
			v1beta2AnnotationNodeLocalPoolsData,
		)
	}
	if oldPoolPayload != "" && !newPoolMarker {
		return fmt.Errorf(
			"%s must retain the %q marker while v1beta2 storage.nodeLocalPools are present; use the v1beta2 API to modify node-local pools",
			v1beta2AnnotationGatewayTierPresent,
			v1beta2AnnotationNodeLocalPoolsPresent,
		)
	}
	if !oldPoolPayloadPresent && newPoolPayloadPresent {
		return fmt.Errorf(
			"%s is reserved for API conversion and cannot be added through v1beta1",
			v1beta2AnnotationNodeLocalPoolsData,
		)
	}
	if !oldPoolMarker && newPoolMarker {
		return fmt.Errorf(
			"%s component %q is reserved for API conversion and cannot be added through v1beta1",
			v1beta2AnnotationGatewayTierPresent,
			v1beta2AnnotationNodeLocalPoolsPresent,
		)
	}

	oldGatewayPayload, oldGatewayPayloadPresent := oldObj.Annotations[v1beta2AnnotationGatewayTierData]
	newGatewayPayload, newGatewayPayloadPresent := newObj.Annotations[v1beta2AnnotationGatewayTierData]
	oldGatewayMarker := annotationContainsGatewayTier(oldObj.Annotations[v1beta2AnnotationGatewayTierPresent])
	newGatewayMarker := annotationContainsGatewayTier(newObj.Annotations[v1beta2AnnotationGatewayTierPresent])
	if oldGatewayPayloadPresent && (!newGatewayPayloadPresent || newGatewayPayload != oldGatewayPayload) {
		return fmt.Errorf(
			"%s is a reserved conversion payload for a v1beta2 gateway tier and must be preserved; use the v1beta2 API to modify v1beta2-only gateway fields",
			v1beta2AnnotationGatewayTierData,
		)
	}
	if oldGatewayPayload != "" && !newGatewayMarker {
		return fmt.Errorf(
			"%s must retain the %q marker while a v1beta2 gateway tier is present; use the v1beta2 API to modify v1beta2-only gateway fields",
			v1beta2AnnotationGatewayTierPresent, v1beta2AnnotationGatewayTierComponent,
		)
	}
	if !oldGatewayPayloadPresent && newGatewayPayloadPresent {
		return fmt.Errorf("%s is reserved for API conversion and cannot be added through v1beta1", v1beta2AnnotationGatewayTierData)
	}
	if !oldGatewayMarker && newGatewayMarker {
		return fmt.Errorf(
			"%s component %q is reserved for API conversion and cannot be added through v1beta1",
			v1beta2AnnotationGatewayTierPresent, v1beta2AnnotationGatewayTierComponent,
		)
	}
	return nil
}

// originalGarageClusterRequestVersion returns the API version the client
// addressed, not the version Kubernetes converted to for this webhook. Direct
// unit calls have no admission request in context and are treated as v1beta1.
func originalGarageClusterRequestVersion(ctx context.Context) string {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return GroupVersion.Version
	}
	if req.RequestKind != nil && req.RequestKind.Group == GroupVersion.Group {
		return req.RequestKind.Version
	}
	if req.Kind.Group == GroupVersion.Group && req.Kind.Version != "" {
		return req.Kind.Version
	}
	return GroupVersion.Version
}

const maxManagedGarageNodeNameLength = 61

func validateManagedGarageClusterName(cluster *GarageCluster) error {
	violations := managedGarageClusterNameViolations(cluster)
	if len(violations) == 0 {
		return nil
	}
	return fmt.Errorf("%s", violations[0].message)
}

type managedNameViolation struct {
	actor   string
	message string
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
	if cluster.isManagementHandle() {
		return violations
	}
	if errs := utilvalidation.IsDNS1035Label(name + "-headless"); len(errs) > 0 {
		violations = append(violations, managedNameViolation{
			actor:   "Service/headless",
			message: fmt.Sprintf("metadata.name: %q makes the managed headless Service %q invalid: %s", name, name+"-headless", strings.Join(errs, "; ")),
		})
	}

	if !cluster.Spec.Gateway && cluster.Spec.Replicas > 0 && cluster.effectiveStorageLayoutPolicy() != layoutPolicyManual {
		violations = append(violations, autoGarageNodeNameViolations(name, "storage", cluster.Spec.Replicas)...)
	}
	if cluster.Spec.Gateway && cluster.Spec.Replicas > 0 && cluster.Spec.LayoutPolicy != layoutPolicyManual {
		ordinal := cluster.Spec.Replicas - 1
		podName := fmt.Sprintf("%s-gateway-%d", name, ordinal)
		if errs := utilvalidation.IsValidLabelValue(podName); len(errs) > 0 {
			violations = append(violations, managedNameViolation{
				actor:   "StatefulSet/gateway/Pod/name-bound",
				message: fmt.Sprintf("metadata.name: %q makes edge gateway StatefulSet Pod label %q invalid at spec.replicas=%d: %s", name, podName, cluster.Spec.Replicas, strings.Join(errs, "; ")),
			})
		}
	}
	if !cluster.Spec.Gateway && cluster.Spec.LayoutPolicy != layoutPolicyManual &&
		annotationContainsGatewayTier(cluster.Annotations[v1beta2AnnotationGatewayTierPresent]) {
		raw := cluster.Annotations[v1beta2AnnotationGatewayTierData]
		var gateway v1beta2.GatewaySpec
		if err := json.Unmarshal([]byte(raw), &gateway); err != nil {
			violations = append(violations, managedNameViolation{
				actor:   "conversion/gateway-tier",
				message: fmt.Sprintf("decode %s for managed-name validation: %v", v1beta2AnnotationGatewayTierData, err),
			})
		} else {
			violations = append(violations, autoGarageNodeNameViolations(name, "gateway", gateway.Replicas)...)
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
	if oldCluster != nil && newCluster != nil && equality.Semantic.DeepEqual(oldCluster.Spec, newCluster.Spec) &&
		v1beta1PreservedGatewayNameProfileEqual(oldCluster, newCluster) {
		return true, nil
	}
	if v1beta1GarageClusterNameUpdateOnlyRetiresManagedActors(oldCluster, newCluster) {
		return true, nil
	}
	return false, fmt.Errorf("metadata.name has an already-invalid managed child; only metadata/finalizer updates or a monotonic scale-down, tier removal, or Auto-to-Manual retirement may proceed until every derived workload name is valid")
}

func v1beta1GarageClusterNameUpdateOnlyRetiresManagedActors(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldCopy := oldCluster.DeepCopy()
	newCopy := newCluster.DeepCopy()
	if newCopy.Spec.Replicas <= oldCopy.Spec.Replicas {
		oldCopy.Spec.Replicas = newCopy.Spec.Replicas
	}
	if oldCopy.effectiveStorageLayoutPolicy() != layoutPolicyManual &&
		newCopy.effectiveStorageLayoutPolicy() == layoutPolicyManual {
		oldCopy.Spec.Storage.LayoutPolicy = newCopy.Spec.Storage.LayoutPolicy
	}
	if oldCopy.Spec.LayoutPolicy != layoutPolicyManual && newCopy.Spec.LayoutPolicy == layoutPolicyManual {
		oldCopy.Spec.LayoutPolicy = newCopy.Spec.LayoutPolicy
	}
	if oldCopy.Spec.Gateway && !newCopy.Spec.Gateway {
		oldCopy.Spec.Gateway = false
	}
	return equality.Semantic.DeepEqual(oldCopy.Spec, newCopy.Spec) &&
		v1beta1PreservedGatewayNameUpdateOnlyRetires(oldCluster, newCluster)
}

func v1beta1PreservedGatewayNameProfileEqual(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldPresent := annotationContainsGatewayTier(oldCluster.Annotations[v1beta2AnnotationGatewayTierPresent])
	newPresent := annotationContainsGatewayTier(newCluster.Annotations[v1beta2AnnotationGatewayTierPresent])
	if oldPresent != newPresent {
		return false
	}
	return !oldPresent ||
		oldCluster.Annotations[v1beta2AnnotationGatewayTierData] == newCluster.Annotations[v1beta2AnnotationGatewayTierData]
}

func v1beta1PreservedGatewayNameUpdateOnlyRetires(oldCluster, newCluster *GarageCluster) bool {
	if oldCluster == nil || newCluster == nil {
		return false
	}
	oldPresent := annotationContainsGatewayTier(oldCluster.Annotations[v1beta2AnnotationGatewayTierPresent])
	newPresent := annotationContainsGatewayTier(newCluster.Annotations[v1beta2AnnotationGatewayTierPresent])
	if !oldPresent {
		return !newPresent
	}
	if !newPresent {
		return true
	}
	oldRaw := oldCluster.Annotations[v1beta2AnnotationGatewayTierData]
	newRaw := newCluster.Annotations[v1beta2AnnotationGatewayTierData]
	if oldRaw == newRaw {
		return true
	}
	var oldGateway, newGateway v1beta2.GatewaySpec
	if err := json.Unmarshal([]byte(oldRaw), &oldGateway); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(newRaw), &newGateway); err != nil {
		return false
	}
	if newGateway.Replicas > oldGateway.Replicas {
		return false
	}
	oldGateway.Replicas = newGateway.Replicas
	return equality.Semantic.DeepEqual(oldGateway, newGateway)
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
		(oldCluster.isManagementHandle() && newCluster.isManagementHandle()) {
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

func validateV1Beta1DatabaseEngineUpdate(oldObj, newObj *GarageCluster) (string, error) {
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
