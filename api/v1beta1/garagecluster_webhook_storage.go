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
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

func (r *GarageCluster) validateZoneRedundancy() error {
	if r.Spec.Replication == nil {
		return nil
	}
	factor := r.Spec.Replication.Factor
	if factor == 0 {
		factor = 3 // webhook default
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

// dataPathCapacityIssue describes a writable multi-disk data path Garage will
// not start with. Every data_dir entry that is not read_only needs a positive
// capacity (Garage src/block/layout.rs DataLayout::initialize). The operator
// renders paths[].capacity, falling back to paths[].volume.size; when both are
// absent or zero the pods crash-loop on start.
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
	if st.Data == nil {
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

func (r *GarageCluster) validateStorage() error {
	if r.Spec.Storage.Metadata != nil {
		if err := r.validateVolumeConfig(r.Spec.Storage.Metadata, "metadata"); err != nil {
			return err
		}
	}

	if r.Spec.Storage.Data != nil {
		if err := r.validateVolumeConfig(r.Spec.Storage.Data, "data"); err != nil {
			return err
		}
		for i := range r.Spec.Storage.Data.Paths {
			if volume := r.Spec.Storage.Data.Paths[i].Volume; volume != nil {
				if err := validateV1Beta1DataPathVolumeConfig(volume, fmt.Sprintf("storage.data.paths[%d].volume", i)); err != nil {
					return err
				}
			}
		}
		if r.Spec.Storage.Data.Type == VolumeTypeEmptyDir && len(r.Spec.Storage.Data.Paths) > 0 {
			return fmt.Errorf("storage.data.paths: not allowed with EmptyDir type")
		}
	}
	if r.Spec.Storage.Metadata != nil && len(r.Spec.Storage.Metadata.Paths) > 0 {
		return fmt.Errorf("storage.metadata.paths: paths is only valid for data volumes")
	}

	// Mirrors v1beta2 validateStorageTier: volumes are required only while the
	// default StatefulSet/PVC group has replicas. A storage tier scaled to zero
	// (fully drained, node-local-only, or about to be repopulated) needs none.
	if r.Spec.Replicas > 0 && r.Spec.Storage.Data == nil {
		return fmt.Errorf("storage.data: must specify data storage configuration")
	}
	if !r.isDataEphemeral() && r.Spec.Storage.Data != nil {
		if r.Spec.Storage.Data.Size == nil && len(r.Spec.Storage.Data.Paths) == 0 {
			return fmt.Errorf("storage.data.size: must specify size for persistent data storage (or use storage.data.paths for multi-disk)")
		}
	}
	return nil
}

func validateV1Beta1VolumeDataSources(cluster *GarageCluster) (admission.Warnings, error) {
	if cluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	storage := cluster.Spec.Storage
	if cluster.Spec.Gateway {
		if err := validateV1Beta1VolumeGroupDataSource(storage.Metadata, cluster.Namespace, "storage.metadata"); err != nil {
			return warnings, err
		}
		return warnings, nil
	}
	if err := validateV1Beta1VolumeGroupDataSource(storage.Metadata, cluster.Namespace, "storage.metadata"); err != nil {
		return warnings, err
	}
	if err := validateV1Beta1VolumeGroupDataSource(storage.Data, cluster.Namespace, "storage.data"); err != nil {
		return warnings, err
	}
	if storage.Data != nil {
		for i := range storage.Data.Paths {
			field := fmt.Sprintf("storage.data.paths[%d].volume", i)
			if err := validateV1Beta1DataPathGroupDataSource(storage.Data.Paths[i].Volume, cluster.Namespace, field); err != nil {
				return warnings, err
			}
		}
		if storage.Data.DataSourceRef != nil && len(storage.Data.Paths) > 0 {
			return warnings, fmt.Errorf("storage.data.dataSourceRef: set dataSourceRef on each storage.data.paths[].volume; a top-level data source cannot populate multi-disk paths")
		}
	}
	if storage.Metadata != nil && storage.Metadata.DataSourceRef != nil &&
		(storage.Data == nil || (storage.Data.DataSourceRef == nil && !v1beta1DataPathsHaveDataSource(storage.Data))) {
		warnings = append(warnings, "storage.metadata.dataSourceRef restores Garage identities without object-block data; layout and block-refs will not match unless data volumes are restored separately")
	}
	return warnings, nil
}

func v1beta1DataPathsHaveDataSource(data *VolumeConfig) bool {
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

func validateV1Beta1VolumeGroupDataSource(volume *VolumeConfig, namespace, field string) error {
	if volume == nil || volume.DataSourceRef == nil {
		return nil
	}
	if volume.Type == VolumeTypeEmptyDir {
		return fmt.Errorf("%s.dataSourceRef: EmptyDir cannot be restored from a PVC data source", field)
	}
	if volume.Selector != nil {
		return fmt.Errorf("%s.dataSourceRef: a data selector cannot be combined with a group data source", field)
	}
	return garageconfig.ValidateGroupVolumeDataSource(volume.DataSourceRef, namespace, field+".dataSourceRef")
}

func validateV1Beta1DataPathGroupDataSource(volume *DataPathVolumeConfig, namespace, field string) error {
	if volume == nil || volume.DataSourceRef == nil {
		return nil
	}
	if volume.Type == VolumeTypeEmptyDir {
		return fmt.Errorf("%s.dataSourceRef: EmptyDir cannot be restored from a PVC data source", field)
	}
	if volume.Selector != nil {
		return fmt.Errorf("%s.dataSourceRef: a data selector cannot be combined with a group data source", field)
	}
	return garageconfig.ValidateGroupVolumeDataSource(volume.DataSourceRef, namespace, field+".dataSourceRef")
}

func validateV1Beta1VolumeDataSourceRefsImmutable(oldCluster, newCluster *GarageCluster) error {
	if err := rejectV1Beta1DataSourceRefChange("storage.metadata.dataSourceRef", v1beta1VolumeDataSource(oldCluster.Spec.Storage.Metadata), v1beta1VolumeDataSource(newCluster.Spec.Storage.Metadata)); err != nil {
		return err
	}
	if err := rejectV1Beta1DataSourceRefChange("storage.data.dataSourceRef", v1beta1VolumeDataSource(oldCluster.Spec.Storage.Data), v1beta1VolumeDataSource(newCluster.Spec.Storage.Data)); err != nil {
		return err
	}
	oldPaths, newPaths := v1beta1DataPaths(oldCluster.Spec.Storage.Data), v1beta1DataPaths(newCluster.Spec.Storage.Data)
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
		if err := rejectV1Beta1DataSourceRefChange(fmt.Sprintf("storage.data.paths[%d].volume.dataSourceRef", i), oldRef, newRef); err != nil {
			return err
		}
	}
	return nil
}

func v1beta1VolumeDataSource(volume *VolumeConfig) *corev1.TypedObjectReference {
	if volume == nil {
		return nil
	}
	return volume.DataSourceRef
}

func v1beta1DataPaths(data *VolumeConfig) []DataPath {
	if data == nil {
		return nil
	}
	return data.Paths
}

func rejectV1Beta1DataSourceRefChange(field string, oldRef, newRef *corev1.TypedObjectReference) error {
	return garageconfig.RejectDataSourceRefChange(field, oldRef, newRef)
}

func (r *GarageCluster) validateVolumeConfig(vc *VolumeConfig, name string) error {
	if vc.Type == VolumeTypeEmptyDir {
		if vc.StorageClassName != nil {
			return fmt.Errorf("storage.%s.storageClassName: not allowed with EmptyDir type", name)
		}
		if vc.Selector != nil {
			return fmt.Errorf("storage.%s.selector: not allowed with EmptyDir type", name)
		}
		if vc.VolumeClaimTemplateSpec != nil {
			return fmt.Errorf("storage.%s.volumeClaimTemplateSpec: not allowed with EmptyDir type", name)
		}
		if len(vc.AccessModes) > 0 {
			return fmt.Errorf("storage.%s.accessModes: not allowed with EmptyDir type", name)
		}
		if len(vc.Labels) > 0 {
			return fmt.Errorf("storage.%s.labels: not allowed with EmptyDir type", name)
		}
		if len(vc.Annotations) > 0 {
			return fmt.Errorf("storage.%s.annotations: not allowed with EmptyDir type", name)
		}
		if vc.DataSourceRef != nil {
			return fmt.Errorf("storage.%s.dataSourceRef: not allowed with EmptyDir type", name)
		}
		if vc.VolumeAttributesClassName != nil {
			return fmt.Errorf("storage.%s.volumeAttributesClassName: not allowed with EmptyDir type", name)
		}
	}
	if vc.Selector != nil {
		if _, err := metav1.LabelSelectorAsSelector(vc.Selector); err != nil {
			return fmt.Errorf("storage.%s.selector: invalid PersistentVolume label selector: %w", name, err)
		}
	}
	if vc.VolumeClaimTemplateSpec != nil {
		return fmt.Errorf("storage.%s.volumeClaimTemplateSpec: unsupported for operator-managed storage because arbitrary claim templates can violate Garage identity isolation; use size, storageClassName, accessModes, selector, labels, and annotations, or an ordinary GarageNode existingClaim", name)
	}
	return nil
}

func v1Beta1UnsupportedClaimTemplateError(field string) error {
	return garageconfig.UnsupportedClaimTemplateError(field)
}

func v1Beta1IgnoredGatewayStorageError(field string) error {
	return fmt.Errorf(
		"%s is not represented on a v1beta1 gateway and would be discarded during conversion; use the v1beta2 API and configure gateway-specific fields under spec.gateway",
		field,
	)
}

// v1Beta1IgnoredGatewayStorageFields returns every storage-only v1beta1 field
// that ConvertTo cannot project into a gateway-only v1beta2 shape. Gateway
// metadata is deliberately excluded: it was part of the released v1beta1
// gateway contract and maps to v1beta2 spec.gateway.metadata. New ignored
// values must be rejected rather than silently discarded; rich v1beta2-only
// gateway data remains solely in the reserved conversion payload.
func v1Beta1IgnoredGatewayStorageFields(cluster *GarageCluster) []string {
	if cluster == nil || !cluster.Spec.Gateway {
		return nil
	}
	fields := make([]string, 0, 14)
	storage := cluster.Spec.Storage
	if storage.Data != nil {
		fields = append(fields, "spec.storage.data")
	}
	if storage.RPCPublicAddr != "" {
		fields = append(fields, "spec.storage.rpcPublicAddr")
	}
	if storage.LayoutPolicy != "" {
		fields = append(fields, "spec.storage.layoutPolicy")
	}
	if storage.MetadataSnapshotsDir != "" {
		fields = append(fields, "spec.storage.metadataSnapshotsDir")
	}
	if storage.MetadataAutoSnapshotInterval != "" {
		fields = append(fields, "spec.storage.metadataAutoSnapshotInterval")
	}
	if storage.MetadataFsync {
		fields = append(fields, "spec.storage.metadataFsync")
	}
	if storage.DataFsync {
		fields = append(fields, "spec.storage.dataFsync")
	}
	if len(storage.Env) > 0 {
		fields = append(fields, "spec.storage.env")
	}
	if len(storage.EnvFrom) > 0 {
		fields = append(fields, "spec.storage.envFrom")
	}
	if cluster.Spec.CapacityReservePercent != 0 {
		fields = append(fields, "spec.capacityReservePercent")
	}
	sort.Strings(fields)
	return fields
}

func v1Beta1IgnoredGatewayStorageValues(cluster *GarageCluster) map[string]any {
	out := make(map[string]any)
	if cluster == nil || !cluster.Spec.Gateway {
		return out
	}
	storage := cluster.Spec.Storage
	if storage.Data != nil {
		out["spec.storage.data"] = storage.Data
	}
	if storage.RPCPublicAddr != "" {
		out["spec.storage.rpcPublicAddr"] = storage.RPCPublicAddr
	}
	if storage.LayoutPolicy != "" {
		out["spec.storage.layoutPolicy"] = storage.LayoutPolicy
	}
	if storage.MetadataSnapshotsDir != "" {
		out["spec.storage.metadataSnapshotsDir"] = storage.MetadataSnapshotsDir
	}
	if storage.MetadataAutoSnapshotInterval != "" {
		out["spec.storage.metadataAutoSnapshotInterval"] = storage.MetadataAutoSnapshotInterval
	}
	if storage.MetadataFsync {
		out["spec.storage.metadataFsync"] = storage.MetadataFsync
	}
	if storage.DataFsync {
		out["spec.storage.dataFsync"] = storage.DataFsync
	}
	if len(storage.Env) > 0 {
		out["spec.storage.env"] = storage.Env
	}
	if len(storage.EnvFrom) > 0 {
		out["spec.storage.envFrom"] = storage.EnvFrom
	}
	if cluster.Spec.CapacityReservePercent != 0 {
		out["spec.capacityReservePercent"] = cluster.Spec.CapacityReservePercent
	}
	return out
}

func validateV1Beta1IgnoredGatewayStorageUpdate(oldCluster, newCluster *GarageCluster) (admission.Warnings, error) {
	oldFields := v1Beta1IgnoredGatewayStorageValues(oldCluster)
	newFields := v1Beta1IgnoredGatewayStorageValues(newCluster)
	unchanged := make([]string, 0, len(newFields))
	for field, newValue := range newFields {
		oldValue, existed := oldFields[field]
		if !existed || !v1Beta1ValueIsUnchangedOrRemoval(oldValue, newValue) {
			return nil, v1Beta1IgnoredGatewayStorageError(field)
		}
		unchanged = append(unchanged, field)
	}
	if len(unchanged) == 0 {
		return nil, nil
	}
	sort.Strings(unchanged)
	return admission.Warnings{fmt.Sprintf(
		"legacy ignored v1beta1 gateway fields %s were never applied to the gateway workload; unchanged values are temporarily tolerated only so they can be removed, and v1beta2 gateway fields remain in the reserved conversion payload",
		strings.Join(unchanged, ", "),
	)}, nil
}

func v1Beta1ValueIsUnchangedOrRemoval(oldValue, newValue any) bool {
	oldJSON, err := json.Marshal(oldValue)
	if err != nil {
		return false
	}
	newJSON, err := json.Marshal(newValue)
	if err != nil {
		return false
	}
	var oldNormalized, newNormalized any
	if json.Unmarshal(oldJSON, &oldNormalized) != nil || json.Unmarshal(newJSON, &newNormalized) != nil {
		return false
	}
	return jsonValueIsUnchangedOrRemoval(oldNormalized, newNormalized)
}

func jsonValueIsUnchangedOrRemoval(oldValue, newValue any) bool {
	switch newTyped := newValue.(type) {
	case map[string]any:
		oldTyped, ok := oldValue.(map[string]any)
		if !ok {
			return false
		}
		for key, newChild := range newTyped {
			oldChild, exists := oldTyped[key]
			if !exists || !jsonValueIsUnchangedOrRemoval(oldChild, newChild) {
				return false
			}
		}
		return true
	case []any:
		// Lists have positional semantics. Clearing the complete list is a
		// removal; any retained non-empty list must remain exactly unchanged.
		oldTyped, ok := oldValue.([]any)
		return ok && (len(newTyped) == 0 || equality.Semantic.DeepEqual(oldTyped, newTyped))
	default:
		return equality.Semantic.DeepEqual(oldValue, newValue)
	}
}

func clearV1Beta1IgnoredGatewayStorage(cluster *GarageCluster) {
	if cluster == nil || !cluster.Spec.Gateway {
		return
	}
	cluster.Spec.Storage.Data = nil
	cluster.Spec.Storage.RPCPublicAddr = ""
	cluster.Spec.Storage.LayoutPolicy = ""
	cluster.Spec.Storage.MetadataSnapshotsDir = ""
	cluster.Spec.Storage.MetadataAutoSnapshotInterval = ""
	cluster.Spec.Storage.MetadataFsync = false
	cluster.Spec.Storage.DataFsync = false
	cluster.Spec.Storage.Env = nil
	cluster.Spec.Storage.EnvFrom = nil
	cluster.Spec.CapacityReservePercent = 0
}

func v1Beta1ClaimTemplateSpecsByField(cluster *GarageCluster) map[string]*corev1.PersistentVolumeClaimSpec {
	out := make(map[string]*corev1.PersistentVolumeClaimSpec)
	if cluster == nil {
		return out
	}
	if cluster.Spec.Storage.Metadata != nil && cluster.Spec.Storage.Metadata.VolumeClaimTemplateSpec != nil {
		out["storage.metadata.volumeClaimTemplateSpec"] = cluster.Spec.Storage.Metadata.VolumeClaimTemplateSpec
	}
	if cluster.Spec.Storage.Data != nil {
		if cluster.Spec.Storage.Data.VolumeClaimTemplateSpec != nil {
			out["storage.data.volumeClaimTemplateSpec"] = cluster.Spec.Storage.Data.VolumeClaimTemplateSpec
		}
		for i := range cluster.Spec.Storage.Data.Paths {
			if cluster.Spec.Storage.Data.Paths[i].Volume != nil && cluster.Spec.Storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec != nil {
				out[fmt.Sprintf("storage.data.paths[%d].volume.volumeClaimTemplateSpec", i)] = cluster.Spec.Storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec
			}
		}
	}
	return out
}

func v1Beta1UnsupportedClaimTemplateFields(cluster *GarageCluster) []string {
	fieldsByName := v1Beta1ClaimTemplateSpecsByField(cluster)
	fields := make([]string, 0, len(fieldsByName))
	for field := range fieldsByName {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	return fields
}

func validateV1Beta1UnsupportedClaimTemplateUpdate(oldCluster, newCluster *GarageCluster) (admission.Warnings, error) {
	oldFields := v1Beta1ClaimTemplateSpecsByField(oldCluster)
	newFields := v1Beta1ClaimTemplateSpecsByField(newCluster)
	unchanged := make([]string, 0, len(newFields))
	for field, newSpec := range newFields {
		oldSpec, existed := oldFields[field]
		if !existed || !equality.Semantic.DeepEqual(oldSpec, newSpec) {
			return nil, v1Beta1UnsupportedClaimTemplateError(field)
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

func clearV1Beta1UnsupportedClaimTemplates(cluster *GarageCluster) {
	if cluster == nil {
		return
	}
	if cluster.Spec.Storage.Metadata != nil {
		cluster.Spec.Storage.Metadata.VolumeClaimTemplateSpec = nil
	}
	if cluster.Spec.Storage.Data != nil {
		cluster.Spec.Storage.Data.VolumeClaimTemplateSpec = nil
		for i := range cluster.Spec.Storage.Data.Paths {
			if cluster.Spec.Storage.Data.Paths[i].Volume != nil {
				cluster.Spec.Storage.Data.Paths[i].Volume.VolumeClaimTemplateSpec = nil
			}
		}
	}
}

// neutralizeLegacyV1Beta1GarageClusterVolumesForValidation preserves the
// update/delete path for released PVC fields that the managed renderer ignored.
// The persisted object is not changed: ignored values may remain byte-for-byte
// unchanged or be removed, but cannot be replaced with a different ignored
// value. Strict create validation continues rejecting every legacy shape.
func neutralizeLegacyV1Beta1GarageClusterVolumesForValidation(
	oldCluster, validationCluster *GarageCluster,
) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	volume := func(field string, oldVolume, newVolume *VolumeConfig) error {
		legacy, err := neutralizeLegacyV1Beta1ClusterVolumeForValidation(field, oldVolume, newVolume)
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
		legacy, err := neutralizeLegacyV1Beta1DataPathVolumeForValidation(field, oldVolume, newVolume)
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

	oldStorage, newStorage := &oldCluster.Spec.Storage, &validationCluster.Spec.Storage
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
	return warnings, nil
}

func neutralizeLegacyV1Beta1ClusterVolumeForValidation(
	field string,
	oldVolume, newVolume *VolumeConfig,
) (bool, error) {
	if oldVolume == nil || newVolume == nil {
		return false, nil
	}
	if err := validateLegacyV1Beta1ClusterVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return false, err
	}
	legacy := false
	if oldVolume.Type == VolumeTypeEmptyDir && v1Beta1ClusterVolumeHasIgnoredPVCFields(oldVolume) {
		clearV1Beta1ClusterVolumeIgnoredPVCFields(newVolume)
		legacy = true
	}
	if oldVolume.Type != VolumeTypeEmptyDir && invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		newVolume.Selector = nil
		legacy = true
	}
	return legacy, nil
}

func neutralizeLegacyV1Beta1DataPathVolumeForValidation(
	field string,
	oldVolume, newVolume *DataPathVolumeConfig,
) (bool, error) {
	if oldVolume == nil || newVolume == nil {
		return false, nil
	}
	if err := validateLegacyV1Beta1DataPathVolumeIgnoredFieldTransition(field, oldVolume, newVolume); err != nil {
		return false, err
	}
	legacy := false
	if oldVolume.Type == VolumeTypeEmptyDir && v1Beta1DataPathVolumeHasIgnoredPVCFields(oldVolume) {
		clearV1Beta1DataPathVolumeIgnoredPVCFields(newVolume)
		legacy = true
	}
	if oldVolume.Type != VolumeTypeEmptyDir && invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		newVolume.Selector = nil
		legacy = true
	}
	return legacy, nil
}

func validateLegacyV1Beta1ClusterVolumeIgnoredFieldTransition(
	field string,
	oldVolume, newVolume *VolumeConfig,
) error {
	if oldVolume == nil || newVolume == nil {
		return nil
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		return validateLegacyV1Beta1ClusterPVCOnlyFields(
			field,
			oldVolume.StorageClassName, newVolume.StorageClassName,
			oldVolume.Selector, newVolume.Selector,
			oldVolume.AccessModes, newVolume.AccessModes,
			oldVolume.Labels, newVolume.Labels,
			oldVolume.Annotations, newVolume.Annotations,
		)
	}
	if invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		return garageconfig.ValidateLegacyClusterIgnoredField(field+".selector", oldVolume.Selector, newVolume.Selector)
	}
	return nil
}

func validateLegacyV1Beta1DataPathVolumeIgnoredFieldTransition(
	field string,
	oldVolume, newVolume *DataPathVolumeConfig,
) error {
	if oldVolume == nil || newVolume == nil {
		return nil
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		return validateLegacyV1Beta1ClusterPVCOnlyFields(
			field,
			oldVolume.StorageClassName, newVolume.StorageClassName,
			oldVolume.Selector, newVolume.Selector,
			oldVolume.AccessModes, newVolume.AccessModes,
			oldVolume.Labels, newVolume.Labels,
			oldVolume.Annotations, newVolume.Annotations,
		)
	}
	if invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		return garageconfig.ValidateLegacyClusterIgnoredField(field+".selector", oldVolume.Selector, newVolume.Selector)
	}
	return nil
}

func validateLegacyV1Beta1ClusterPVCOnlyFields(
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

func v1Beta1ClusterVolumeHasIgnoredPVCFields(volume *VolumeConfig) bool {
	return volume != nil && (volume.StorageClassName != nil || volume.Selector != nil ||
		len(volume.AccessModes) > 0 || len(volume.Labels) > 0 || len(volume.Annotations) > 0)
}

func clearV1Beta1ClusterVolumeIgnoredPVCFields(volume *VolumeConfig) {
	if volume == nil {
		return
	}
	volume.StorageClassName = nil
	volume.Selector = nil
	volume.AccessModes = nil
	volume.Labels = nil
	volume.Annotations = nil
}

func normalizeLegacyV1Beta1ClusterVolumeShapes(oldVolume, oldShape, newShape *VolumeConfig) {
	if oldVolume == nil || oldShape == nil || newShape == nil {
		return
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		clearV1Beta1ClusterVolumeIgnoredPVCFields(oldShape)
		clearV1Beta1ClusterVolumeIgnoredPVCFields(newShape)
	} else if invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		oldShape.Selector = nil
		newShape.Selector = nil
	}
}

func v1Beta1DataPathVolumeHasIgnoredPVCFields(volume *DataPathVolumeConfig) bool {
	return volume != nil && (volume.StorageClassName != nil || volume.Selector != nil ||
		len(volume.AccessModes) > 0 || len(volume.Labels) > 0 || len(volume.Annotations) > 0)
}

func clearV1Beta1DataPathVolumeIgnoredPVCFields(volume *DataPathVolumeConfig) {
	if volume == nil {
		return
	}
	volume.StorageClassName = nil
	volume.Selector = nil
	volume.AccessModes = nil
	volume.Labels = nil
	volume.Annotations = nil
}

func normalizeLegacyV1Beta1DataPathVolumeShapes(
	oldVolume, oldShape, newShape *DataPathVolumeConfig,
) {
	if oldVolume == nil || oldShape == nil || newShape == nil {
		return
	}
	if oldVolume.Type == VolumeTypeEmptyDir {
		clearV1Beta1DataPathVolumeIgnoredPVCFields(oldShape)
		clearV1Beta1DataPathVolumeIgnoredPVCFields(newShape)
	} else if invalidV1Beta1ClusterVolumeSelector(oldVolume.Selector) {
		oldShape.Selector = nil
		newShape.Selector = nil
	}
}

func invalidV1Beta1ClusterVolumeSelector(selector *metav1.LabelSelector) bool {
	return garageconfig.InvalidClusterVolumeSelector(selector)
}

func validateV1Beta1DataPathVolumeConfig(vc *DataPathVolumeConfig, field string) error {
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
