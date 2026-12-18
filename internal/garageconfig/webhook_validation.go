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

package garageconfig

import (
	"fmt"
	"net/url"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MaximumGarageEnvironmentEntries bounds custom Pod environment entries on
// managed Garage workloads.
const MaximumGarageEnvironmentEntries = 256

var operatorReservedGarageEnvironmentNames = []string{
	"GARAGE_CONFIG_FILE",
	"GARAGE_RPC_SECRET", "GARAGE_RPC_SECRET_FILE",
	"GARAGE_ADMIN_TOKEN", "GARAGE_ADMIN_TOKEN_FILE",
	"GARAGE_METRICS_TOKEN", "GARAGE_METRICS_TOKEN_FILE",
}

// OperatorReservedLayoutTagPrefixes lists Garage layout tag prefixes owned by
// the operator.
var OperatorReservedLayoutTagPrefixes = []string{
	"cluster:",
	"cluster-uid:",
	"tier:",
	"rpc-address:",
	"node-local-pool:",
	"kubernetes-node:",
}

// ValidateGaragePublicEndpointURL validates that an optional Garage public
// endpoint URL (s3_api/k2v_api.public_endpoint) has both a scheme and host.
func ValidateGaragePublicEndpointURL(value, field string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s must be a complete URL with a scheme and host (Garage s3_api/k2v_api.public_endpoint)", field)
	}
	return nil
}

// ValidateGarageEnvironment rejects custom container environment entries that
// exceed the supported bound or could override operator-managed Garage config
// and credential variables.
func ValidateGarageEnvironment(env []corev1.EnvVar, envFrom []corev1.EnvFromSource, field string) error {
	if len(env) > MaximumGarageEnvironmentEntries {
		return fmt.Errorf("%s.env: may contain at most %d entries", field, MaximumGarageEnvironmentEntries)
	}
	for i := range env {
		if GarageEnvironmentNameReserved(env[i].Name) {
			return fmt.Errorf("%s.env[%d].name: %s is operator-reserved; managed Garage processes must use the credential files and rendered TOML audited by the operator", field, i, env[i].Name)
		}
	}
	for i := range envFrom {
		if name, unsafe := GarageEnvFromReservedExample(envFrom[i]); unsafe {
			return fmt.Errorf("%s.envFrom[%d].prefix: %q could inject operator-reserved Garage environment variables such as %s; use a non-empty application prefix that is not a prefix of any GARAGE credential/config variable", field, i, envFrom[i].Prefix, name)
		}
	}
	return nil
}

// GarageEnvironmentNameReserved reports whether name is an operator-reserved
// Garage environment variable.
func GarageEnvironmentNameReserved(name string) bool {
	for _, reserved := range operatorReservedGarageEnvironmentNames {
		if name == reserved {
			return true
		}
	}
	return false
}

// GarageEnvFromReservedExample reports whether source could inject any
// operator-reserved Garage environment variable and returns an example name.
func GarageEnvFromReservedExample(source corev1.EnvFromSource) (string, bool) {
	for _, reserved := range operatorReservedGarageEnvironmentNames {
		if source.Prefix == "" || strings.HasPrefix(reserved, source.Prefix) {
			return reserved, true
		}
	}
	return "", false
}

// NeutralizeLegacyGarageEnvironmentForValidation permits already-persisted
// unsafe or overlong environment entries to remain byte-for-byte unchanged or
// be removed on update while rejecting any new or modified unsafe entry.
func NeutralizeLegacyGarageEnvironmentForValidation(
	field string,
	oldEnv, newEnv []corev1.EnvVar,
	oldEnvFrom, newEnvFrom []corev1.EnvFromSource,
) ([]corev1.EnvVar, []corev1.EnvFromSource, []string, error) {
	var warnings []string

	oldUnsafeEnv := make([]corev1.EnvVar, 0)
	for i := range oldEnv {
		if GarageEnvironmentNameReserved(oldEnv[i].Name) {
			oldUnsafeEnv = append(oldUnsafeEnv, oldEnv[i])
		}
	}
	filteredEnv := make([]corev1.EnvVar, 0, len(newEnv))
	retainedUnsafeEnv := false
	for i := range newEnv {
		if !GarageEnvironmentNameReserved(newEnv[i].Name) {
			filteredEnv = append(filteredEnv, newEnv[i])
			continue
		}
		match := semanticEnvVarIndex(oldUnsafeEnv, newEnv[i])
		if match < 0 {
			return nil, nil, warnings, fmt.Errorf(
				"%s.env[%d] introduces or changes operator-reserved %s; a released unsafe entry may only remain byte-for-byte unchanged or be removed",
				field, i, newEnv[i].Name,
			)
		}
		oldUnsafeEnv = append(oldUnsafeEnv[:match], oldUnsafeEnv[match+1:]...)
		retainedUnsafeEnv = true
	}
	safeEnv := filteredEnv

	oldUnsafeEnvFrom := make([]corev1.EnvFromSource, 0)
	for i := range oldEnvFrom {
		if _, unsafe := GarageEnvFromReservedExample(oldEnvFrom[i]); unsafe {
			oldUnsafeEnvFrom = append(oldUnsafeEnvFrom, oldEnvFrom[i])
		}
	}
	filteredEnvFrom := make([]corev1.EnvFromSource, 0, len(newEnvFrom))
	retainedUnsafeEnvFrom := false
	for i := range newEnvFrom {
		if _, unsafe := GarageEnvFromReservedExample(newEnvFrom[i]); !unsafe {
			filteredEnvFrom = append(filteredEnvFrom, newEnvFrom[i])
			continue
		}
		match := semanticEnvFromIndex(oldUnsafeEnvFrom, newEnvFrom[i])
		if match < 0 {
			return nil, nil, warnings, fmt.Errorf(
				"%s.envFrom[%d] introduces or changes a source capable of injecting operator-reserved Garage variables; a released unsafe entry may only remain byte-for-byte unchanged or be removed",
				field, i,
			)
		}
		oldUnsafeEnvFrom = append(oldUnsafeEnvFrom[:match], oldUnsafeEnvFrom[match+1:]...)
		retainedUnsafeEnvFrom = true
	}
	safeEnvFrom := filteredEnvFrom

	grandfatherOverlong := false
	if len(newEnv) > MaximumGarageEnvironmentEntries && len(oldEnv) > MaximumGarageEnvironmentEntries {
		if !semanticEnvVarSubset(newEnv, oldEnv) {
			return nil, nil, warnings, fmt.Errorf(
				"%s.env exceeds the supported %d-entry limit and may only shrink by removing byte-for-byte unchanged entries",
				field, MaximumGarageEnvironmentEntries,
			)
		}
		// The old object already exceeded the newly enforced bound. Suppress the
		// length check on the validation copy only; the real object and rendered
		// Pod keep the exact non-expanding list.
		safeEnv = nil
		grandfatherOverlong = true
	}

	if retainedUnsafeEnv || retainedUnsafeEnvFrom {
		warnings = append(warnings, fmt.Sprintf(
			"%s retains unchanged released environment entries that could override operator-managed Garage config or credentials; the operator ignores them and they should be removed",
			field,
		))
	}
	if grandfatherOverlong {
		warnings = append(warnings, fmt.Sprintf(
			"%s.env exceeds the supported %d-entry limit; this non-expanding update is temporarily tolerated so entries can be removed",
			field, MaximumGarageEnvironmentEntries,
		))
	}
	return safeEnv, safeEnvFrom, warnings, nil
}

func semanticEnvVarIndex(haystack []corev1.EnvVar, needle corev1.EnvVar) int {
	for i := range haystack {
		if equality.Semantic.DeepEqual(haystack[i], needle) {
			return i
		}
	}
	return -1
}

func semanticEnvFromIndex(haystack []corev1.EnvFromSource, needle corev1.EnvFromSource) int {
	for i := range haystack {
		if equality.Semantic.DeepEqual(haystack[i], needle) {
			return i
		}
	}
	return -1
}

func semanticEnvVarSubset(subset, superset []corev1.EnvVar) bool {
	remaining := append([]corev1.EnvVar(nil), superset...)
	for i := range subset {
		match := semanticEnvVarIndex(remaining, subset[i])
		if match < 0 {
			return false
		}
		remaining = append(remaining[:match], remaining[match+1:]...)
	}
	return true
}

// ValidateNoOperatorReservedLayoutTags rejects user-supplied Garage layout tags
// that collide with operator-managed tag prefixes.
func ValidateNoOperatorReservedLayoutTags(tags []string, field string) error {
	for i, tag := range tags {
		for _, prefix := range OperatorReservedLayoutTagPrefixes {
			if strings.HasPrefix(tag, prefix) {
				return fmt.Errorf(
					"%s[%d] %q uses operator-managed prefix %q; configure ownership, tier, pool, and RPC address through their typed fields",
					field, i, tag, prefix,
				)
			}
		}
	}
	return nil
}

// ValidatePositiveQuantity rejects a non-nil zero or negative quantity.
func ValidatePositiveQuantity(value *resource.Quantity, field string) error {
	if value != nil && value.Sign() <= 0 {
		return fmt.Errorf("%s must be greater than zero", field)
	}
	return nil
}

// ValidateClusterQuantityGrowth rejects shrinking or clearing a live PVC size.
func ValidateClusterQuantityGrowth(field string, oldQuantity, newQuantity *resource.Quantity) error {
	if equality.Semantic.DeepEqual(oldQuantity, newQuantity) {
		return nil
	}
	if oldQuantity == nil || newQuantity == nil || newQuantity.Cmp(*oldQuantity) < 0 {
		return fmt.Errorf("%s may only grow while the default StatefulSet/PVC group has live replicas", field)
	}
	return nil
}

// LegacyClusterSemanticZero reports whether a legacy ignored PVC field value is
// semantically empty/removed.
func LegacyClusterSemanticZero(value any) bool {
	switch typed := value.(type) {
	case *string:
		return typed == nil
	case *metav1.LabelSelector:
		return typed == nil
	case []corev1.PersistentVolumeAccessMode:
		return len(typed) == 0
	case map[string]string:
		return len(typed) == 0
	default:
		return value == nil
	}
}

// ValidateLegacyClusterIgnoredField permits a previously ignored PVC field to
// stay unchanged or be removed, but rejects introducing or editing it.
func ValidateLegacyClusterIgnoredField(field string, oldValue, newValue any) error {
	if equality.Semantic.DeepEqual(oldValue, newValue) || LegacyClusterSemanticZero(newValue) {
		return nil
	}
	return fmt.Errorf("%s was ignored by the released renderer and may only remain unchanged or be removed", field)
}

// ValidateLegacyClusterPVCOnlyFields validates transitions on PVC-only fields
// that were ignored when a volume used an ephemeral EmptyDir.
func ValidateLegacyClusterPVCOnlyFields(
	field string,
	oldStorageClass, newStorageClass *string,
	oldSelector, newSelector *metav1.LabelSelector,
	oldAccessModes, newAccessModes []corev1.PersistentVolumeAccessMode,
	oldLabels, newLabels, oldAnnotations, newAnnotations map[string]string,
) error {
	for _, transition := range []struct {
		name     string
		oldValue any
		newValue any
	}{
		{name: "storageClassName", oldValue: oldStorageClass, newValue: newStorageClass},
		{name: "selector", oldValue: oldSelector, newValue: newSelector},
		{name: "accessModes", oldValue: oldAccessModes, newValue: newAccessModes},
		{name: "labels", oldValue: oldLabels, newValue: newLabels},
		{name: "annotations", oldValue: oldAnnotations, newValue: newAnnotations},
	} {
		if err := ValidateLegacyClusterIgnoredField(
			field+"."+transition.name, transition.oldValue, transition.newValue,
		); err != nil {
			return err
		}
	}
	return nil
}

// InvalidClusterVolumeSelector reports whether a non-nil LabelSelector fails
// Kubernetes selector parsing.
func InvalidClusterVolumeSelector(selector *metav1.LabelSelector) bool {
	if selector == nil {
		return false
	}
	_, err := metav1.LabelSelectorAsSelector(selector)
	return err != nil
}

// RejectDataSourceRefChange rejects mutating a PVC dataSourceRef after creation.
func RejectDataSourceRefChange(field string, oldRef, newRef *corev1.TypedObjectReference) error {
	if equality.Semantic.DeepEqual(oldRef, newRef) {
		return nil
	}
	return fmt.Errorf("%s is immutable after GarageCluster creation; set the restore source when creating a new cluster", field)
}

// UnsupportedClaimTemplateError returns the standard rejection error for
// unsupported operator-managed claimTemplate fields.
func UnsupportedClaimTemplateError(field string) error {
	return fmt.Errorf("%s: unsupported for operator-managed storage because arbitrary claim templates can violate Garage identity isolation; use size, storageClassName, accessModes, selector, labels, and annotations, or an ordinary GarageNode existingClaim", field)
}
