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
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// dataPathCapacityIssue describes a writable multi-disk data path Garage will
// not start with. Every data_dir entry that is not read_only needs a positive
// capacity (Garage src/block/layout.rs DataLayout::initialize: "data
// directories in data_dir should have a capacity value or be marked
// read_only" / "should have non-zero capacity"). The operator renders
// paths[].capacity, falling back to paths[].volume.size; when both are absent
// or zero the pods crash-loop on start.
func dataPathCapacityIssue(path *DataPath, index int) string {
	if path == nil || path.ReadOnly {
		return ""
	}
	capacity := path.Capacity
	if capacity == nil && path.Volume != nil {
		capacity = path.Volume.Size
	}
	if capacity != nil && capacity.Sign() > 0 {
		return ""
	}
	return fmt.Sprintf(
		"spec.storage.data.paths[%d]: set capacity (or volume.size) to a positive value, or readOnly: true; Garage refuses to start when a writable data directory has no capacity",
		index)
}

func dataPathCapacityIssues(r *GarageCluster) []string {
	st := r.Spec.Storage
	if st == nil || st.Data == nil || !r.HasStorageTier() {
		return nil
	}
	var issues []string
	for i := range st.Data.Paths {
		if msg := dataPathCapacityIssue(&st.Data.Paths[i], i); msg != "" {
			issues = append(issues, msg)
		}
	}
	return issues
}

// dataPathCapacityError rejects a create that would crash-loop every storage
// pod. Updates use dataPathCapacityWarnings instead so existing objects are
// not blocked.
func dataPathCapacityError(r *GarageCluster) error {
	issues := dataPathCapacityIssues(r)
	if len(issues) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(issues, "; "))
}

func dataPathCapacityWarnings(r *GarageCluster) admission.Warnings {
	return admission.Warnings(dataPathCapacityIssues(r))
}

// validateTiers enforces the hard rules about which combination of
// storage/gateway/connectTo is allowed.
func (r *GarageCluster) validateTiers() error {
	hasStorage := r.HasStorageTier()
	hasGateway := r.HasGatewayTier()
	hasConnect := r.Spec.ConnectTo != nil

	if !hasStorage && !hasGateway && !hasConnect {
		return fmt.Errorf("at least one of spec.storage, spec.gateway, or spec.connectTo must be set")
	}

	// Gateway tier alone (no storage) requires connectTo so it knows where the data lives.
	if hasGateway && !hasStorage && !hasConnect {
		return fmt.Errorf("spec.gateway without spec.storage requires spec.connectTo (edge gateway pattern)")
	}

	// A local storage tier and connectTo have incompatible ownership semantics:
	// local storage roles belong to this cluster, while connectTo routes layout
	// and secrets to another cluster. Storage federation uses remoteClusters.
	if hasStorage && hasConnect {
		return fmt.Errorf("spec.storage and spec.connectTo are mutually exclusive; use spec.remoteClusters to federate storage sites")
	}

	if r.Spec.Role != "" {
		inferred := r.InferredRole()
		switch r.Spec.Role {
		case ClusterRoleStorage, ClusterRoleUnified, ClusterRoleEdgeGateway, ClusterRoleManagementHandle:
		default:
			return fmt.Errorf("spec.role %q is invalid; must be one of Storage, Unified, EdgeGateway, ManagementHandle", r.Spec.Role)
		}
		if r.Spec.Role != inferred {
			if inferred == "" {
				return fmt.Errorf("spec.role %q does not match the configured tiers", r.Spec.Role)
			}
			return fmt.Errorf("spec.role %q does not match the configured tiers (inferred %q); set spec.role to %s to match", r.Spec.Role, inferred, inferred)
		}
	}

	// connectTo without a gateway tier is allowed in exactly one case: a pure
	// management handle (no storage, no gateway) that manages an external Garage's
	// Admin-API state only — buckets, keys, layout — while some other system owns
	// the workload (e.g. the upstream Helm chart). See issue #269.

	if hasGateway {
		gw := r.Spec.Gateway
		if err := validateManagedTierReplicas(gw.Replicas, "spec.gateway.replicas"); err != nil {
			return err
		}
	}

	if hasStorage {
		st := r.Spec.Storage
		if err := validateManagedTierReplicas(st.Replicas, "spec.storage.replicas"); err != nil {
			return err
		}
	}

	return nil
}

const maxManagedTierReplicas int32 = 50

func validateManagedTierReplicas(replicas int32, field string) error {
	if replicas < 0 {
		return fmt.Errorf("%s must be non-negative", field)
	}
	if replicas > maxManagedTierReplicas {
		return fmt.Errorf("%s must be at most %d so every managed StatefulSet Pod and GarageNode name remains a valid Kubernetes label; storage.nodeLocalPools cardinality is selector-driven and is not subject to this limit", field, maxManagedTierReplicas)
	}
	return nil
}

func (r *GarageCluster) isMetadataEphemeral() bool {
	return r.HasStorageTier() && r.Spec.Storage.Metadata != nil && r.Spec.Storage.Metadata.Type == VolumeTypeEmptyDir
}

func (r *GarageCluster) isDataEphemeral() bool {
	return r.HasStorageTier() && r.Spec.Storage.Data != nil && r.Spec.Storage.Data.Type == VolumeTypeEmptyDir
}

func (r *GarageCluster) validateZoneRedundancy() error {
	if r.Spec.Replication == nil {
		return nil
	}
	factor := r.Spec.Replication.Factor
	if factor == 0 {
		factor = 3
	}
	mode := r.Spec.Replication.ZoneRedundancyMode

	if mode == "" || mode == zoneRedundancyMaximum {
		if r.Spec.Replication.ZoneRedundancyMinZones != nil {
			return fmt.Errorf("zoneRedundancyMinZones is only valid when zoneRedundancyMode is AtLeast")
		}
		return nil
	}

	if mode == zoneRedundancyAtLeast {
		if r.Spec.Replication.ZoneRedundancyMinZones == nil {
			return fmt.Errorf("zoneRedundancyMinZones is required when zoneRedundancyMode is AtLeast")
		}
		n := *r.Spec.Replication.ZoneRedundancyMinZones
		if n > factor {
			return fmt.Errorf("zoneRedundancyMinZones (%d) cannot exceed replication factor (%d)", n, factor)
		}
		return nil
	}

	return fmt.Errorf("invalid zoneRedundancyMode %q (expected "+zoneRedundancyMaximum+" or "+zoneRedundancyAtLeast+")", mode)
}

// validateZoneFrom checks spec.zoneFrom (#294) and warns about the two ways it
// can quietly not do what the author expects.
func (r *GarageCluster) validateZoneFrom() (admission.Warnings, error) {
	var warnings admission.Warnings
	if r.Spec.ZoneFrom == nil {
		return warnings, nil
	}

	// A typo in the label key is otherwise indistinguishable from "the label
	// isn't set", which silently degrades to the cluster-wide zone.
	if errs := utilvalidation.IsQualifiedName(r.Spec.ZoneFrom.NodeLabel); len(errs) > 0 {
		return warnings, fmt.Errorf("zoneFrom.nodeLabel %q is not a valid label key: %s",
			r.Spec.ZoneFrom.NodeLabel, strings.Join(errs, "; "))
	}

	// zoneFrom only reaches the nodes the operator generates.
	if r.HasStorageTier() && r.EffectiveStorageLayoutPolicy() == layoutPolicyManual && !r.HasNodeLocalPools() {
		warnings = append(warnings,
			"zoneFrom has no effect with layoutPolicy: Manual — set zoneFrom on each GarageNode instead")
	}
	if !r.HasStorageTier() {
		warnings = append(warnings,
			"zoneFrom has no effect without a storage tier — it is not applied to gateway nodes")
	}

	// The whole point of per-node zones is usually to satisfy zone redundancy,
	// and Maximum is the default. Nothing to reject, but AtLeast(n) with fewer
	// distinct label values than n makes every layout apply fail upstream
	// ("The number of zones with non-gateway nodes is smaller than the
	// redundancy parameter"), which is worth saying out loud.
	if r.Spec.Replication != nil && r.Spec.Replication.ZoneRedundancyMode == zoneRedundancyAtLeast &&
		r.Spec.Replication.ZoneRedundancyMinZones != nil {
		warnings = append(warnings, fmt.Sprintf(
			"zoneRedundancyMode: AtLeast(%d) requires the %q label to resolve to at least %d distinct values across scheduled storage pods, or layout apply will fail",
			*r.Spec.Replication.ZoneRedundancyMinZones, r.Spec.ZoneFrom.NodeLabel,
			*r.Spec.Replication.ZoneRedundancyMinZones))
	}

	return warnings, nil
}

func (r *GarageCluster) validateStorageTier() error {
	st := r.Spec.Storage
	if st != nil && st.LayoutPolicy != "" && st.DefaultGroupLayoutPolicy != "" &&
		st.LayoutPolicy != st.DefaultGroupLayoutPolicy {
		return fmt.Errorf("spec.storage.layoutPolicy (%s) is the deprecated alias of spec.storage.defaultGroupLayoutPolicy (%s); they must not disagree", st.LayoutPolicy, st.DefaultGroupLayoutPolicy)
	}
	if st.Replicas > 0 && st.Metadata == nil {
		return fmt.Errorf("spec.storage.metadata: required when spec.storage.replicas is greater than 0")
	}
	if st.Replicas > 0 && st.Data == nil {
		return fmt.Errorf("spec.storage.data: required when spec.storage.replicas is greater than 0")
	}

	if st.Metadata != nil {
		if err := r.validateVolumeConfig(st.Metadata, "spec.storage.metadata"); err != nil {
			return err
		}
		if len(st.Metadata.Paths) > 0 {
			return fmt.Errorf("storage.metadata.paths: paths is only valid for data volumes")
		}
	}
	if st.Data != nil {
		if err := r.validateVolumeConfig(st.Data, "spec.storage.data"); err != nil {
			return err
		}
		for i := range st.Data.Paths {
			if volume := st.Data.Paths[i].Volume; volume != nil {
				if err := validateDataPathVolumeConfig(volume, fmt.Sprintf("spec.storage.data.paths[%d].volume", i)); err != nil {
					return err
				}
			}
		}
		if st.Data.Type == VolumeTypeEmptyDir && len(st.Data.Paths) > 0 {
			return fmt.Errorf("storage.data.paths: not allowed with EmptyDir type")
		}
		if !r.isDataEphemeral() && st.Data.Size == nil && len(st.Data.Paths) == 0 {
			return fmt.Errorf("storage.data.size: must specify size for persistent data storage (or use storage.data.paths for multi-disk)")
		}
	}
	return nil
}

func validateClusterVolumeDataSources(cluster *GarageCluster) (admission.Warnings, error) {
	if cluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	if storage := cluster.Spec.Storage; storage != nil {
		if err := validateVolumeGroupDataSource(storage.Metadata, cluster.Namespace, "spec.storage.metadata"); err != nil {
			return warnings, err
		}
		if err := validateVolumeGroupDataSource(storage.Data, cluster.Namespace, "spec.storage.data"); err != nil {
			return warnings, err
		}
		if storage.Data != nil {
			for i := range storage.Data.Paths {
				field := fmt.Sprintf("spec.storage.data.paths[%d].volume", i)
				if err := validateDataPathGroupDataSource(storage.Data.Paths[i].Volume, cluster.Namespace, field); err != nil {
					return warnings, err
				}
			}
			if storage.Data.DataSourceRef != nil && len(storage.Data.Paths) > 0 {
				return warnings, fmt.Errorf("spec.storage.data.dataSourceRef: set dataSourceRef on each spec.storage.data.paths[].volume; a top-level data source cannot populate multi-disk paths")
			}
		}
		if storage.Metadata != nil && storage.Metadata.DataSourceRef != nil &&
			(storage.Data == nil || (storage.Data.DataSourceRef == nil && !dataPathsHaveDataSource(storage.Data))) {
			warnings = append(warnings, "spec.storage.metadata.dataSourceRef restores Garage identities without object-block data; layout and block-refs will not match unless data volumes are restored separately")
		}
	}
	if gateway := cluster.Spec.Gateway; gateway != nil {
		if err := validateVolumeGroupDataSource(gateway.Metadata, cluster.Namespace, "spec.gateway.metadata"); err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func dataPathsHaveDataSource(data *VolumeConfig) bool {
	if data == nil {
		return false
	}
	for i := range data.Paths {
		if data.Paths[i].Volume != nil && data.Paths[i].Volume.DataSourceRef != nil {
			return true
		}
	}
	return false
}

func validateVolumeGroupDataSource(volume *VolumeConfig, namespace, field string) error {
	if volume == nil || volume.DataSourceRef == nil {
		return nil
	}
	if volume.Type == VolumeTypeEmptyDir {
		return fmt.Errorf("%s.dataSourceRef: EmptyDir cannot be restored from a PVC data source", field)
	}
	if volume.Selector != nil {
		return fmt.Errorf("%s.dataSourceRef: a PV selector cannot be combined with a group data source", field)
	}
	return garageconfig.ValidateGroupVolumeDataSource(volume.DataSourceRef, namespace, field+".dataSourceRef")
}

func validateDataPathGroupDataSource(volume *DataPathVolumeConfig, namespace, field string) error {
	if volume == nil || volume.DataSourceRef == nil {
		return nil
	}
	if volume.Type == VolumeTypeEmptyDir {
		return fmt.Errorf("%s.dataSourceRef: EmptyDir cannot be restored from a PVC data source", field)
	}
	if volume.Selector != nil {
		return fmt.Errorf("%s.dataSourceRef: a PV selector cannot be combined with a group data source", field)
	}
	return garageconfig.ValidateGroupVolumeDataSource(volume.DataSourceRef, namespace, field+".dataSourceRef")
}

func volumeDataSourceRef(volume *VolumeConfig) *corev1.TypedObjectReference {
	if volume == nil {
		return nil
	}
	return volume.DataSourceRef
}

func validateVolumeDataSourceRefsImmutable(oldCluster, newCluster *GarageCluster) error {
	oldStorage, newStorage := (*StorageSpec)(nil), (*StorageSpec)(nil)
	if oldCluster != nil {
		oldStorage = oldCluster.Spec.Storage
	}
	if newCluster != nil {
		newStorage = newCluster.Spec.Storage
	}
	if err := rejectDataSourceRefChange("spec.storage.metadata.dataSourceRef", volumeDataSourceRef(storageVolume(oldStorage, true)), volumeDataSourceRef(storageVolume(newStorage, true))); err != nil {
		return err
	}
	if err := rejectDataSourceRefChange("spec.storage.data.dataSourceRef", volumeDataSourceRef(storageVolume(oldStorage, false)), volumeDataSourceRef(storageVolume(newStorage, false))); err != nil {
		return err
	}
	oldPaths, newPaths := storageDataPaths(oldStorage), storageDataPaths(newStorage)
	n := len(oldPaths)
	if len(newPaths) > n {
		n = len(newPaths)
	}
	for i := 0; i < n; i++ {
		var oldRef, newRef *corev1.TypedObjectReference
		if i < len(oldPaths) && oldPaths[i].Volume != nil {
			oldRef = oldPaths[i].Volume.DataSourceRef
		}
		if i < len(newPaths) && newPaths[i].Volume != nil {
			newRef = newPaths[i].Volume.DataSourceRef
		}
		if err := rejectDataSourceRefChange(fmt.Sprintf("spec.storage.data.paths[%d].volume.dataSourceRef", i), oldRef, newRef); err != nil {
			return err
		}
	}
	var oldGW, newGW *VolumeConfig
	if oldCluster != nil && oldCluster.Spec.Gateway != nil {
		oldGW = oldCluster.Spec.Gateway.Metadata
	}
	if newCluster != nil && newCluster.Spec.Gateway != nil {
		newGW = newCluster.Spec.Gateway.Metadata
	}
	return rejectDataSourceRefChange("spec.gateway.metadata.dataSourceRef", volumeDataSourceRef(oldGW), volumeDataSourceRef(newGW))
}

func storageVolume(storage *StorageSpec, metadata bool) *VolumeConfig {
	if storage == nil {
		return nil
	}
	if metadata {
		return storage.Metadata
	}
	return storage.Data
}

func storageDataPaths(storage *StorageSpec) []DataPath {
	if storage == nil || storage.Data == nil {
		return nil
	}
	return storage.Data.Paths
}

func rejectDataSourceRefChange(field string, oldRef, newRef *corev1.TypedObjectReference) error {
	return garageconfig.RejectDataSourceRefChange(field, oldRef, newRef)
}

func (r *GarageCluster) validateVolumeConfig(vc *VolumeConfig, field string) error {
	if vc.Type == VolumeTypeEmptyDir {
		if vc.StorageClassName != nil {
			return fmt.Errorf("%s.storageClassName: not allowed with EmptyDir type", field)
		}
		if vc.Selector != nil {
			return fmt.Errorf("%s.selector: not allowed with EmptyDir type", field)
		}
		if vc.VolumeClaimTemplateSpec != nil {
			return fmt.Errorf("%s.volumeClaimTemplateSpec: not allowed with EmptyDir type", field)
		}
		if len(vc.AccessModes) > 0 {
			return fmt.Errorf("%s.accessModes: not allowed with EmptyDir type", field)
		}
		if len(vc.Labels) > 0 {
			return fmt.Errorf("%s.labels: not allowed with EmptyDir type", field)
		}
		if len(vc.Annotations) > 0 {
			return fmt.Errorf("%s.annotations: not allowed with EmptyDir type", field)
		}
		if vc.DataSourceRef != nil {
			return fmt.Errorf("%s.dataSourceRef: not allowed with EmptyDir type", field)
		}
		if vc.VolumeAttributesClassName != nil {
			return fmt.Errorf("%s.volumeAttributesClassName: not allowed with EmptyDir type", field)
		}
	}
	if vc.Selector != nil {
		if _, err := metav1.LabelSelectorAsSelector(vc.Selector); err != nil {
			return fmt.Errorf("%s.selector: invalid PersistentVolume label selector: %w", field, err)
		}
	}
	if vc.VolumeClaimTemplateSpec != nil {
		return fmt.Errorf("%s.volumeClaimTemplateSpec: unsupported for operator-managed storage because arbitrary claim templates can violate Garage identity isolation; use size, storageClassName, accessModes, selector, labels, and annotations, or an ordinary GarageNode existingClaim", field)
	}
	return nil
}

func unsupportedClaimTemplateError(field string) error {
	return garageconfig.UnsupportedClaimTemplateError(field)
}

func unsupportedClaimTemplateFields(cluster *GarageCluster) []string {
	if cluster == nil {
		return nil
	}
	var fields []string
	if storage := cluster.Spec.Storage; storage != nil {
		if storage.Metadata != nil && storage.Metadata.VolumeClaimTemplateSpec != nil {
			fields = append(fields, "spec.storage.metadata.volumeClaimTemplateSpec")
		}
		if storage.Data != nil {
			if storage.Data.VolumeClaimTemplateSpec != nil {
				fields = append(fields, "spec.storage.data.volumeClaimTemplateSpec")
			}
			for i := range storage.Data.Paths {
				if storage.Data.Paths[i].Volume != nil && storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec != nil {
					fields = append(fields, fmt.Sprintf("spec.storage.data.paths[%d].volume.volumeClaimTemplateSpec", i))
				}
			}
		}
	}
	if gateway := cluster.Spec.Gateway; gateway != nil && gateway.Metadata != nil && gateway.Metadata.VolumeClaimTemplateSpec != nil {
		fields = append(fields, "spec.gateway.metadata.volumeClaimTemplateSpec")
	}
	sort.Strings(fields)
	return fields
}

func claimTemplateSpecsByField(cluster *GarageCluster) map[string]*corev1.PersistentVolumeClaimSpec {
	out := make(map[string]*corev1.PersistentVolumeClaimSpec)
	if cluster == nil {
		return out
	}
	if storage := cluster.Spec.Storage; storage != nil {
		if storage.Metadata != nil && storage.Metadata.VolumeClaimTemplateSpec != nil {
			out["spec.storage.metadata.volumeClaimTemplateSpec"] = storage.Metadata.VolumeClaimTemplateSpec
		}
		if storage.Data != nil {
			if storage.Data.VolumeClaimTemplateSpec != nil {
				out["spec.storage.data.volumeClaimTemplateSpec"] = storage.Data.VolumeClaimTemplateSpec
			}
			for i := range storage.Data.Paths {
				if storage.Data.Paths[i].Volume != nil && storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec != nil {
					out[fmt.Sprintf("spec.storage.data.paths[%d].volume.volumeClaimTemplateSpec", i)] = storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec
				}
			}
		}
	}
	if gateway := cluster.Spec.Gateway; gateway != nil && gateway.Metadata != nil && gateway.Metadata.VolumeClaimTemplateSpec != nil {
		out["spec.gateway.metadata.volumeClaimTemplateSpec"] = gateway.Metadata.VolumeClaimTemplateSpec
	}
	return out
}

func validateUnsupportedClaimTemplateUpdate(oldCluster, newCluster *GarageCluster) (admission.Warnings, error) {
	oldFields := claimTemplateSpecsByField(oldCluster)
	newFields := claimTemplateSpecsByField(newCluster)
	unchanged := make([]string, 0, len(newFields))
	for field, newSpec := range newFields {
		oldSpec, existed := oldFields[field]
		if !existed || !equality.Semantic.DeepEqual(oldSpec, newSpec) {
			return nil, unsupportedClaimTemplateError(field)
		}
		unchanged = append(unchanged, field)
	}
	if len(unchanged) == 0 {
		return nil, nil
	}
	sort.Strings(unchanged)
	return admission.Warnings{fmt.Sprintf(
		"legacy unsupported claim template fields %s were never applied by managed workloads; unchanged values are temporarily tolerated so they can be removed, but existing claims are not retroactively changed",
		strings.Join(unchanged, ", "),
	)}, nil
}

func validateLegacyManualGatewayMetadataUpdate(oldCluster, newCluster *GarageCluster) (admission.Warnings, bool) {
	if oldCluster == nil || newCluster == nil ||
		oldCluster.Spec.LayoutPolicy != layoutPolicyManual ||
		newCluster.Spec.LayoutPolicy != layoutPolicyManual ||
		oldCluster.Spec.Gateway == nil || newCluster.Spec.Gateway == nil ||
		newCluster.Spec.Gateway.Metadata == nil ||
		!equality.Semantic.DeepEqual(
			gatewayMetadataWithoutUnsupportedClaimTemplate(oldCluster.Spec.Gateway.Metadata),
			gatewayMetadataWithoutUnsupportedClaimTemplate(newCluster.Spec.Gateway.Metadata),
		) {
		return nil, false
	}
	return admission.Warnings{
		"legacy spec.gateway.metadata is ignored in Manual layout mode; its unchanged value is temporarily tolerated so unrelated updates and field removal can proceed; configure each user-owned gateway GarageNode instead",
	}, true
}

func clearUnsupportedClaimTemplates(cluster *GarageCluster) {
	if cluster == nil {
		return
	}
	if storage := cluster.Spec.Storage; storage != nil {
		if storage.Metadata != nil {
			storage.Metadata.VolumeClaimTemplateSpec = nil
		}
		if storage.Data != nil {
			storage.Data.VolumeClaimTemplateSpec = nil
			for i := range storage.Data.Paths {
				if storage.Data.Paths[i].Volume != nil {
					storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec = nil
				}
			}
		}
	}
	if gateway := cluster.Spec.Gateway; gateway != nil && gateway.Metadata != nil {
		gateway.Metadata.VolumeClaimTemplateSpec = nil
	}
}

func neutralizeLegacyGarageClusterVolumesForValidation(oldCluster, validationCluster *GarageCluster) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	volume := func(field string, oldVolume, newVolume *VolumeConfig) error {
		legacy, err := neutralizeLegacyClusterVolumeForValidation(field, oldVolume, newVolume)
		if err != nil {
			return err
		}
		if legacy {
			warnings = append(warnings, fmt.Sprintf(
				"%s contains unchanged released PVC fields that never affected its rendered volume; they are ignored during this update and should be removed",
				field,
			))
		}
		return nil
	}
	dataPath := func(field string, oldVolume, newVolume *DataPathVolumeConfig) error {
		legacy, err := neutralizeLegacyDataPathVolumeForValidation(field, oldVolume, newVolume)
		if err != nil {
			return err
		}
		if legacy {
			warnings = append(warnings, fmt.Sprintf(
				"%s contains unchanged released PVC fields that never affected its rendered volume; they are ignored during this update and should be removed",
				field,
			))
		}
		return nil
	}

	if oldCluster.Spec.Storage != nil && validationCluster.Spec.Storage != nil {
		oldStorage, newStorage := oldCluster.Spec.Storage, validationCluster.Spec.Storage
		if err := volume("spec.storage.metadata", oldStorage.Metadata, newStorage.Metadata); err != nil {
			return warnings, err
		}
		if err := volume("spec.storage.data", oldStorage.Data, newStorage.Data); err != nil {
			return warnings, err
		}
		if oldStorage.Data != nil && newStorage.Data != nil && len(oldStorage.Data.Paths) == len(newStorage.Data.Paths) {
			for i := range oldStorage.Data.Paths {
				if err := dataPath(
					fmt.Sprintf("spec.storage.data.paths[%d].volume", i),
					oldStorage.Data.Paths[i].Volume, newStorage.Data.Paths[i].Volume,
				); err != nil {
					return warnings, err
				}
			}
		}
	}
	if oldCluster.Spec.Gateway != nil && validationCluster.Spec.Gateway != nil {
		if err := volume("spec.gateway.metadata", oldCluster.Spec.Gateway.Metadata, validationCluster.Spec.Gateway.Metadata); err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func neutralizeLegacyClusterVolumeForValidation(field string, oldVolume, newVolume *VolumeConfig) (bool, error) {
	if oldVolume == nil || newVolume == nil {
		return false, nil
	}
	if err := validateLegacyClusterVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return false, err
	}
	legacy := false
	if oldVolume.Type == VolumeTypeEmptyDir && clusterVolumeHasIgnoredPVCFields(oldVolume) {
		clearClusterVolumeIgnoredPVCFields(newVolume)
		legacy = true
	}
	if oldVolume.Type != VolumeTypeEmptyDir && invalidClusterVolumeSelector(oldVolume.Selector) {
		newVolume.Selector = nil
		legacy = true
	}
	return legacy, nil
}

func neutralizeLegacyDataPathVolumeForValidation(field string, oldVolume, newVolume *DataPathVolumeConfig) (bool, error) {
	if oldVolume == nil || newVolume == nil {
		return false, nil
	}
	if err := validateLegacyDataPathVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return false, err
	}
	legacy := false
	if oldVolume.Type == VolumeTypeEmptyDir && dataPathVolumeHasIgnoredPVCFields(oldVolume) {
		clearDataPathVolumeIgnoredPVCFields(newVolume)
		legacy = true
	}
	if oldVolume.Type != VolumeTypeEmptyDir && invalidClusterVolumeSelector(oldVolume.Selector) {
		newVolume.Selector = nil
		legacy = true
	}
	return legacy, nil
}

func validateLegacyClusterVolumeIgnoredFieldTransition(field string, oldVolume, newVolume *VolumeConfig) error {
	if oldVolume == nil || newVolume == nil {
		return nil
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		return validateLegacyClusterPVCOnlyFields(field, oldVolume.StorageClassName, newVolume.StorageClassName,
			oldVolume.Selector, newVolume.Selector, oldVolume.AccessModes, newVolume.AccessModes,
			oldVolume.Labels, newVolume.Labels, oldVolume.Annotations, newVolume.Annotations)
	}
	if invalidClusterVolumeSelector(oldVolume.Selector) {
		return garageconfig.ValidateLegacyClusterIgnoredField(field+".selector", oldVolume.Selector, newVolume.Selector)
	}
	return nil
}

func validateLegacyDataPathVolumeIgnoredFieldTransition(field string, oldVolume, newVolume *DataPathVolumeConfig) error {
	if oldVolume == nil || newVolume == nil {
		return nil
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		return validateLegacyClusterPVCOnlyFields(field, oldVolume.StorageClassName, newVolume.StorageClassName,
			oldVolume.Selector, newVolume.Selector, oldVolume.AccessModes, newVolume.AccessModes,
			oldVolume.Labels, newVolume.Labels, oldVolume.Annotations, newVolume.Annotations)
	}
	if invalidClusterVolumeSelector(oldVolume.Selector) {
		return garageconfig.ValidateLegacyClusterIgnoredField(field+".selector", oldVolume.Selector, newVolume.Selector)
	}
	return nil
}

func validateLegacyClusterPVCOnlyFields(
	field string,
	oldStorageClass, newStorageClass *string,
	oldSelector, newSelector *metav1.LabelSelector,
	oldAccessModes, newAccessModes []corev1.PersistentVolumeAccessMode,
	oldLabels, newLabels, oldAnnotations, newAnnotations map[string]string,
) error {
	return garageconfig.ValidateLegacyClusterPVCOnlyFields(
		field,
		oldStorageClass, newStorageClass,
		oldSelector, newSelector,
		oldAccessModes, newAccessModes,
		oldLabels, newLabels, oldAnnotations, newAnnotations,
	)
}

func clusterVolumeHasIgnoredPVCFields(volume *VolumeConfig) bool {
	return volume != nil && (volume.StorageClassName != nil || volume.Selector != nil ||
		len(volume.AccessModes) > 0 || len(volume.Labels) > 0 || len(volume.Annotations) > 0)
}

func clearClusterVolumeIgnoredPVCFields(volume *VolumeConfig) {
	if volume == nil {
		return
	}
	volume.StorageClassName = nil
	volume.Selector = nil
	volume.AccessModes = nil
	volume.Labels = nil
	volume.Annotations = nil
}

func normalizeLegacyClusterVolumeShapes(oldVolume, oldShape, newShape *VolumeConfig) {
	if oldVolume == nil || oldShape == nil || newShape == nil {
		return
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		clearClusterVolumeIgnoredPVCFields(oldShape)
		clearClusterVolumeIgnoredPVCFields(newShape)
	} else if invalidClusterVolumeSelector(oldVolume.Selector) {
		oldShape.Selector = nil
		newShape.Selector = nil
	}
}

func dataPathVolumeHasIgnoredPVCFields(volume *DataPathVolumeConfig) bool {
	return volume != nil && (volume.StorageClassName != nil || volume.Selector != nil ||
		len(volume.AccessModes) > 0 || len(volume.Labels) > 0 || len(volume.Annotations) > 0)
}

func clearDataPathVolumeIgnoredPVCFields(volume *DataPathVolumeConfig) {
	if volume == nil {
		return
	}
	volume.StorageClassName = nil
	volume.Selector = nil
	volume.AccessModes = nil
	volume.Labels = nil
	volume.Annotations = nil
}

func normalizeLegacyDataPathVolumeShapes(oldVolume, oldShape, newShape *DataPathVolumeConfig) {
	if oldVolume == nil || oldShape == nil || newShape == nil {
		return
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		clearDataPathVolumeIgnoredPVCFields(oldShape)
		clearDataPathVolumeIgnoredPVCFields(newShape)
	} else if invalidClusterVolumeSelector(oldVolume.Selector) {
		oldShape.Selector = nil
		newShape.Selector = nil
	}
}

func invalidClusterVolumeSelector(selector *metav1.LabelSelector) bool {
	return garageconfig.InvalidClusterVolumeSelector(selector)
}

func validateDataPathVolumeConfig(vc *DataPathVolumeConfig, field string) error {
	if vc.Type == VolumeTypeEmptyDir {
		if vc.StorageClassName != nil {
			return fmt.Errorf("%s.storageClassName: not allowed with EmptyDir type", field)
		}
		if vc.Selector != nil {
			return fmt.Errorf("%s.selector: not allowed with EmptyDir type", field)
		}
		if len(vc.AccessModes) > 0 {
			return fmt.Errorf("%s.accessModes: not allowed with EmptyDir type", field)
		}
		if len(vc.Labels) > 0 {
			return fmt.Errorf("%s.labels: not allowed with EmptyDir type", field)
		}
		if len(vc.Annotations) > 0 {
			return fmt.Errorf("%s.annotations: not allowed with EmptyDir type", field)
		}
		if vc.DataSourceRef != nil {
			return fmt.Errorf("%s.dataSourceRef: not allowed with EmptyDir type", field)
		}
		if vc.VolumeAttributesClassName != nil {
			return fmt.Errorf("%s.volumeAttributesClassName: not allowed with EmptyDir type", field)
		}
	}
	if vc.Selector != nil {
		if _, err := metav1.LabelSelectorAsSelector(vc.Selector); err != nil {
			return fmt.Errorf("%s.selector: invalid PersistentVolume label selector: %w", field, err)
		}
	}
	if vc.VolumeClaimTemplateSpec != nil {
		return fmt.Errorf("%s.volumeClaimTemplateSpec: unsupported for operator-managed storage because arbitrary claim templates can violate Garage identity isolation; use the explicit PVC fields or an ordinary GarageNode existingClaim", field)
	}
	return nil
}
