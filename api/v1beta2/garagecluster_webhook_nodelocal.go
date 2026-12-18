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
	"encoding/json"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/workloadidentity"
)

// validateNodeLocalPoolConversionTransport reserves the annotations used to
// project v1beta2-only pools through a v1beta1 read/write and guarantees that
// the resulting annotation set stays under Kubernetes' 256KiB metadata limit.
// Without the budget check, a valid v1beta2 PodTemplate could produce a
// v1beta1 view that the API server can read but can never write back.
func (r *GarageCluster) validateNodeLocalPoolConversionTransport() error {
	return r.validateNodeLocalPoolConversionTransportWithOptions(false)
}

func (r *GarageCluster) validateNodeLocalPoolConversionTransportWithOptions(allowLegacyBudget bool) error {
	if r.Annotations != nil {
		if _, found := r.Annotations[v1beta1PoolConversionPayloadAnnotation]; found {
			return fmt.Errorf(
				"metadata.annotations[%q] is reserved for v1beta1 API conversion",
				v1beta1PoolConversionPayloadAnnotation,
			)
		}
		if _, found := r.Annotations[v1beta1GatewayConversionPayloadAnnotation]; found {
			return fmt.Errorf(
				"metadata.annotations[%q] is reserved for v1beta1 API conversion",
				v1beta1GatewayConversionPayloadAnnotation,
			)
		}
		for _, component := range strings.Split(r.Annotations[v1beta2OnlyAnnotation], ",") {
			if component == v1beta1PoolConversionMarker || component == v1beta1GatewayConversionMarker {
				return fmt.Errorf(
					"metadata.annotations[%q] component %q is reserved for v1beta1 API conversion",
					v1beta2OnlyAnnotation,
					component,
				)
			}
		}
	}
	total, err := r.projectedV1beta1ConversionAnnotationSize()
	if err != nil {
		return err
	}
	if total > kubernetesTotalAnnotationSizeLimit && !allowLegacyBudget {
		return fmt.Errorf(
			"v1beta2-only storage.nodeLocalPools/gateway data is too large to round-trip through v1beta1 conversion annotations: projected annotation size %d exceeds Kubernetes limit %d",
			total,
			kubernetesTotalAnnotationSizeLimit,
		)
	}
	return nil
}

func (r *GarageCluster) projectedV1beta1ConversionAnnotationSize() (int, error) {
	// Conversion always preserves unified gateways and also preserves an edge
	// gateway whenever it contains a v1beta2-only field. This package cannot call
	// the spoke package's exact projection predicate without an import cycle, so
	// conservatively budget the full GatewaySpec for every gateway shape. The
	// small overestimate for a fully v1beta1-representable edge gateway prevents
	// an Env/EnvFrom/readiness/RPC field from passing hub admission and then
	// overflowing Kubernetes' annotation limit on a v1beta1 read.
	if !r.HasNodeLocalPools() && r.Spec.Gateway == nil {
		return 0, nil
	}
	total := 0
	markers := make([]string, 0, 2)
	if r.HasNodeLocalPools() {
		payload, err := json.Marshal(r.Spec.Storage.NodeLocalPools)
		if err != nil {
			return 0, fmt.Errorf("serializing storage.nodeLocalPools for v1beta1 conversion: %w", err)
		}
		total += len(v1beta1PoolConversionPayloadAnnotation) + len(payload)
		markers = append(markers, v1beta1PoolConversionMarker)
	}
	if r.Spec.Gateway != nil {
		payload, err := json.Marshal(r.Spec.Gateway)
		if err != nil {
			return 0, fmt.Errorf("serializing gateway tier for v1beta1 conversion: %w", err)
		}
		total += len(v1beta1GatewayConversionPayloadAnnotation) + len(payload)
		markers = append(markers, v1beta1GatewayConversionMarker)
	}
	markerPresent := false
	for key, value := range r.Annotations {
		if key == v1beta1PoolConversionPayloadAnnotation || key == v1beta1GatewayConversionPayloadAnnotation {
			continue
		}
		if key == v1beta2OnlyAnnotation {
			markerPresent = true
			for _, marker := range markers {
				value = appendProjectedConversionComponent(value, marker)
			}
		}
		total += len(key) + len(value)
	}
	if !markerPresent {
		total += len(v1beta2OnlyAnnotation) + len(strings.Join(markers, ","))
	}
	return total, nil
}

// appendProjectedConversionComponent must remain byte-for-byte equivalent to
// v1beta1.appendAnnotationComponent. Admission budgets the annotation set that
// conversion will actually write; counting a duplicate reserved marker would
// inflate the legacy baseline and could admit later payload growth beyond the
// Kubernetes annotation limit.
func appendProjectedConversionComponent(current, component string) string {
	for _, existing := range strings.Split(current, ",") {
		if existing == component {
			return current
		}
	}
	if current == "" {
		return component
	}
	return current + "," + component
}

func nodeLocalPoolMap(cluster *GarageCluster) map[string]*NodeLocalPoolSpec {
	out := make(map[string]*NodeLocalPoolSpec)
	if cluster == nil || cluster.Spec.Storage == nil {
		return out
	}
	for i := range cluster.Spec.Storage.NodeLocalPools {
		pool := &cluster.Spec.Storage.NodeLocalPools[i]
		out[pool.Name] = pool
	}
	return out
}

// nodeLocalPoolDataHostPathMappings returns the container-path to host-path
// mapping. Capacity/readOnly/type edits are deliberately excluded because they
// do not change which on-disk Garage drive is mounted at a persisted data_dir
// path.
func nodeLocalPoolDataHostPathMappings(pool *NodeLocalPoolSpec) map[string]string {
	if pool == nil {
		return nil
	}
	if pool.Data != nil {
		return map[string]string{nodeLocalPoolDataDir: pool.Data.HostPath}
	}
	mappings := make(map[string]string, len(pool.DataPaths))
	for i := range pool.DataPaths {
		mappings[pool.DataPaths[i].Path] = pool.DataPaths[i].HostPath
	}
	return mappings
}

func nodeLocalPoolHostPathTypeByContainerPath(pool *NodeLocalPoolSpec) map[string]corev1.HostPathType {
	if pool == nil {
		return nil
	}
	if pool.Data != nil {
		return map[string]corev1.HostPathType{
			nodeLocalPoolDataDir: effectiveDaemonSetHostPathType(pool.Data.HostPathType),
		}
	}
	pathTypes := make(map[string]corev1.HostPathType, len(pool.DataPaths))
	for i := range pool.DataPaths {
		pathTypes[pool.DataPaths[i].Path] = effectiveDaemonSetHostPathType(pool.DataPaths[i].HostPathType)
	}
	return pathTypes
}

func effectiveDaemonSetHostPathType(value corev1.HostPathType) corev1.HostPathType {
	if value == "" {
		return corev1.HostPathDirectory
	}
	return value
}

func daemonSetHostPathTypeLoosens(oldType, newType corev1.HostPathType) bool {
	return effectiveDaemonSetHostPathType(oldType) == corev1.HostPathDirectory &&
		effectiveDaemonSetHostPathType(newType) != corev1.HostPathDirectory
}

// validateNodeLocalPoolDataTransition enforces the ordering Garage's persisted
// DataLayout requires. An existing container path may not suddenly point at a
// different disk. Paths may be added and may transition to readOnly, but cannot
// be detached in place: upstream layout-history/rebalance completion does not
// prove that the HostPath directory itself contains no remaining blocks.
//
// A single `data` directory can be migrated safely by changing to dataPaths
// while retaining `/data/data` with the same HostPath and adding the new path.
func validateNodeLocalPoolDataTransition(
	nodeLocalPoolName string,
	oldPool, newPool *NodeLocalPoolSpec,
) error {
	oldMappings := nodeLocalPoolDataHostPathMappings(oldPool)
	newMappings := nodeLocalPoolDataHostPathMappings(newPool)
	oldPathTypes := nodeLocalPoolHostPathTypeByContainerPath(oldPool)
	newPathTypes := nodeLocalPoolHostPathTypeByContainerPath(newPool)

	newContainerByHostPath := make(map[string]string, len(newMappings))
	for containerPath, hostPath := range newMappings {
		newContainerByHostPath[hostPath] = containerPath
	}
	for containerPath, oldHostPath := range oldMappings {
		if newHostPath, retained := newMappings[containerPath]; retained {
			if newHostPath != oldHostPath {
				return fmt.Errorf(
					"spec.storage.nodeLocalPools[%q] cannot remap data path %q from hostPath %q to %q in place; retain the old mapping, or remove and fully drain the whole pool before recreating it with another disk layout",
					nodeLocalPoolName, containerPath, oldHostPath, newHostPath,
				)
			}
			if daemonSetHostPathTypeLoosens(oldPathTypes[containerPath], newPathTypes[containerPath]) {
				return fmt.Errorf(
					"spec.storage.nodeLocalPools[%q] data path %q hostPathType cannot be loosened from Directory to DirectoryOrCreate: a missing data disk must fail closed",
					nodeLocalPoolName,
					containerPath,
				)
			}
			continue
		}
		if movedTo := newContainerByHostPath[oldHostPath]; movedTo != "" {
			return fmt.Errorf(
				"spec.storage.nodeLocalPools[%q] cannot move hostPath %q from container path %q to %q in one update because Garage persists drive identity by data_dir path",
				nodeLocalPoolName, oldHostPath, containerPath, movedTo,
			)
		}
		return fmt.Errorf(
			"spec.storage.nodeLocalPools[%q] cannot remove data path %q (%s) in place: Garage layout and rebalance completion do not prove the HostPath is empty; retain it (mark it readOnly before active rebalance), or drain and recreate the whole pool only after independently verifying the disk is empty",
			nodeLocalPoolName, containerPath, oldHostPath,
		)
	}
	return nil
}

func (r *GarageCluster) validateNodeLocalPools() error {
	pools := r.Spec.Storage.NodeLocalPools
	seenNames := make(map[string]struct{}, len(pools))
	for i := range pools {
		pool := &pools[i]
		field := fmt.Sprintf("spec.storage.nodeLocalPools[%q]", pool.Name)
		if pool.Name == "" {
			return fmt.Errorf("spec.storage.nodeLocalPools[%d].name: required", i)
		}
		if errs := utilvalidation.IsDNS1123Label(pool.Name); len(errs) > 0 {
			return fmt.Errorf("%s.name: %s", field, strings.Join(errs, "; "))
		}
		if _, duplicate := seenNames[pool.Name]; duplicate {
			return fmt.Errorf("spec.storage.nodeLocalPools[%d].name: duplicate pool name %q", i, pool.Name)
		}
		seenNames[pool.Name] = struct{}{}
		if pool.Capacity == nil || pool.Capacity.Sign() <= 0 || pool.Capacity.Value() < 1024 {
			return fmt.Errorf("%s.capacity: must be at least 1Ki", field)
		}
		if len(pool.Selector.MatchLabels) == 0 && len(pool.Selector.MatchExpressions) == 0 {
			return fmt.Errorf("%s.selector: a non-empty desired-membership selector is required", field)
		}
		if _, err := metav1.LabelSelectorAsSelector(&pool.Selector); err != nil {
			return fmt.Errorf("%s.selector: %w", field, err)
		}
		selectorKeys := make([]string, 0, len(pool.Selector.MatchLabels)+len(pool.Selector.MatchExpressions))
		for key := range pool.Selector.MatchLabels {
			selectorKeys = append(selectorKeys, key)
		}
		for j := range pool.Selector.MatchExpressions {
			selectorKeys = append(selectorKeys, pool.Selector.MatchExpressions[j].Key)
		}
		for _, key := range selectorKeys {
			if strings.HasPrefix(key, "garage.rajsingh.info/gc-") {
				return fmt.Errorf("%s.selector: %q is reserved for the operator's drain-safe activation labels", field, key)
			}
		}
		if pool.PodTemplate != nil && pool.PodTemplate.Affinity != nil && pool.PodTemplate.Affinity.NodeAffinity != nil &&
			pool.PodTemplate.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil {
			return fmt.Errorf("%s.podTemplate.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution: not supported; selector is the durable membership boundary and node affinity may only express preferences", field)
		}
		if pool.Metadata == nil {
			return fmt.Errorf("%s.metadata: required", field)
		}
		if err := validateAbsoluteHostPath(pool.Metadata.HostPath, field+".metadata.hostPath"); err != nil {
			return err
		}
		if !validHostPathType(pool.Metadata.HostPathType) {
			return fmt.Errorf("%s.metadata.hostPathType: must be Directory or DirectoryOrCreate", field)
		}
		if (pool.Data == nil) == (len(pool.DataPaths) == 0) {
			return fmt.Errorf("%s: exactly one of data or dataPaths must be set", field)
		}

		hostPaths := []namedPath{{field: field + ".metadata.hostPath", value: path.Clean(pool.Metadata.HostPath)}}
		if pool.Data != nil {
			if err := validateAbsoluteHostPath(pool.Data.HostPath, field+".data.hostPath"); err != nil {
				return err
			}
			if !validHostPathType(pool.Data.HostPathType) {
				return fmt.Errorf("%s.data.hostPathType: must be Directory or DirectoryOrCreate", field)
			}
			hostPaths = append(hostPaths, namedPath{field: field + ".data.hostPath", value: path.Clean(pool.Data.HostPath)})
		} else {
			mountPaths := make([]namedPath, 0, len(pool.DataPaths))
			hasWritablePath := false
			totalWritableCapacity := resource.Quantity{}
			for j := range pool.DataPaths {
				dataPath := &pool.DataPaths[j]
				pathField := fmt.Sprintf("%s.dataPaths[%d]", field, j)
				if err := validateAbsoluteContainerPath(dataPath.Path, pathField+".path"); err != nil {
					return err
				}
				if err := validateAbsoluteHostPath(dataPath.HostPath, pathField+".hostPath"); err != nil {
					return err
				}
				if !validHostPathType(dataPath.HostPathType) {
					return fmt.Errorf("%s.hostPathType: must be Directory or DirectoryOrCreate", pathField)
				}
				switch {
				case dataPath.ReadOnly && dataPath.Capacity != nil:
					return fmt.Errorf("%s.capacity: must be omitted when readOnly is true", pathField)
				case !dataPath.ReadOnly && (dataPath.Capacity == nil || dataPath.Capacity.Sign() <= 0):
					return fmt.Errorf("%s.capacity: a positive capacity is required unless readOnly is true", pathField)
				case !dataPath.ReadOnly:
					hasWritablePath = true
					totalWritableCapacity.Add(*dataPath.Capacity)
				}
				mountPaths = append(mountPaths, namedPath{field: pathField + ".path", value: path.Clean(dataPath.Path)})
				hostPaths = append(hostPaths, namedPath{field: pathField + ".hostPath", value: path.Clean(dataPath.HostPath)})
			}
			if !hasWritablePath {
				return fmt.Errorf("%s.dataPaths: at least one writable path with positive capacity is required", field)
			}
			if pool.Capacity.Cmp(totalWritableCapacity) > 0 {
				return fmt.Errorf("%s.capacity: %s exceeds the combined writable dataPaths capacity %s",
					field, pool.Capacity.String(), totalWritableCapacity.String())
			}
			if err := validateDistinctPaths(mountPaths); err != nil {
				return err
			}
		}
		if err := validateDistinctPaths(hostPaths); err != nil {
			return err
		}
		if err := validateNodeRPCAddressTemplate(nodeLocalPoolRPCPublicAddrTemplate(pool), field+".network.rpcPublicAddrTemplate"); err != nil {
			return err
		}
		if err := validateNodeLocalPoolPodLabels(nodeLocalPoolPodLabels(pool), field+".podTemplate.podLabels"); err != nil {
			return err
		}
		if err := validateNodeLocalPoolPodAnnotations(nodeLocalPoolPodAnnotations(pool), field+".podTemplate.podAnnotations"); err != nil {
			return err
		}
	}
	return nil
}

func nodeLocalPoolRPCPublicAddrTemplate(pool *NodeLocalPoolSpec) string {
	if pool == nil || pool.Network == nil {
		return ""
	}
	return pool.Network.RPCPublicAddrTemplate
}

func nodeLocalPoolPodLabels(pool *NodeLocalPoolSpec) map[string]string {
	if pool == nil || pool.PodTemplate == nil {
		return nil
	}
	return pool.PodTemplate.PodLabels
}

func nodeLocalPoolPodAnnotations(pool *NodeLocalPoolSpec) map[string]string {
	if pool == nil || pool.PodTemplate == nil {
		return nil
	}
	return pool.PodTemplate.PodAnnotations
}

func validateNodeRPCAddressTemplate(value, field string) error {
	if value == "" {
		return nil
	}
	if !strings.Contains(value, "{nodeName}") {
		return fmt.Errorf("%s: must contain {nodeName} so every node identity has a distinct address", field)
	}
	rendered := strings.ReplaceAll(value, "{nodeName}", "node")
	host, portText, err := net.SplitHostPort(rendered)
	if err != nil {
		return fmt.Errorf("%s: must render as host:port: %w", field, err)
	}
	dnsHost := strings.TrimSuffix(host, ".")
	if host == "" || (net.ParseIP(host) == nil && len(utilvalidation.IsDNS1123Subdomain(dnsHost)) > 0) {
		return fmt.Errorf("%s: host must render as an IP address or DNS subdomain", field)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%s: port must be between 1 and 65535", field)
	}
	return nil
}

func validateNodeLocalPoolPodLabels(labels map[string]string, field string) error {
	return workloadidentity.ValidatePodLabels(labels, field)
}

func validateGarageClusterPodLabelUpdate(oldObj, newObj *GarageCluster) (admission.Warnings, error) {
	var warnings admission.Warnings
	validate := func(oldLabels, newLabels map[string]string, field string) error {
		fieldWarnings, err := workloadidentity.ValidatePodLabelUpdate(oldLabels, newLabels, field)
		warnings = append(warnings, fieldWarnings...)
		return err
	}

	var oldStorageLabels, newStorageLabels map[string]string
	if oldObj != nil && oldObj.Spec.Storage != nil {
		oldStorageLabels = oldObj.Spec.Storage.PodLabels
	}
	if newObj != nil && newObj.Spec.Storage != nil {
		newStorageLabels = newObj.Spec.Storage.PodLabels
	}
	if err := validate(oldStorageLabels, newStorageLabels, "spec.storage.podLabels"); err != nil {
		return warnings, err
	}

	var oldGatewayLabels, newGatewayLabels map[string]string
	if oldObj != nil && oldObj.Spec.Gateway != nil {
		oldGatewayLabels = oldObj.Spec.Gateway.PodLabels
	}
	if newObj != nil && newObj.Spec.Gateway != nil {
		newGatewayLabels = newObj.Spec.Gateway.PodLabels
	}
	if err := validate(oldGatewayLabels, newGatewayLabels, "spec.gateway.podLabels"); err != nil {
		return warnings, err
	}

	oldPools := make(map[string]map[string]string)
	if oldObj != nil && oldObj.Spec.Storage != nil {
		for i := range oldObj.Spec.Storage.NodeLocalPools {
			pool := &oldObj.Spec.Storage.NodeLocalPools[i]
			oldPools[pool.Name] = nodeLocalPoolPodLabels(pool)
		}
	}
	if newObj != nil && newObj.Spec.Storage != nil {
		for i := range newObj.Spec.Storage.NodeLocalPools {
			pool := &newObj.Spec.Storage.NodeLocalPools[i]
			field := fmt.Sprintf("spec.storage.nodeLocalPools[%q].podTemplate.podLabels", pool.Name)
			if err := validate(oldPools[pool.Name], nodeLocalPoolPodLabels(pool), field); err != nil {
				return warnings, err
			}
		}
	}
	return warnings, nil
}

func neutralizeGarageClusterReservedPodLabels(cluster *GarageCluster) {
	if cluster == nil {
		return
	}
	if cluster.Spec.Storage != nil {
		cluster.Spec.Storage.PodLabels = workloadidentity.UserPodLabels(cluster.Spec.Storage.PodLabels)
		for i := range cluster.Spec.Storage.NodeLocalPools {
			pool := &cluster.Spec.Storage.NodeLocalPools[i]
			if pool.PodTemplate != nil {
				pool.PodTemplate.PodLabels = workloadidentity.UserPodLabels(pool.PodTemplate.PodLabels)
			}
		}
	}
	if cluster.Spec.Gateway != nil {
		cluster.Spec.Gateway.PodLabels = workloadidentity.UserPodLabels(cluster.Spec.Gateway.PodLabels)
	}
}

// ParseNodeLocalOutOfServiceAnnotation reads pool/kubernetes-node from
// garage.rajsingh.info/node-local-out-of-service.
func ParseNodeLocalOutOfServiceAnnotation(value string) (poolName, kubernetesNodeName string, ok bool) {
	poolName, kubernetesNodeName, ok = strings.Cut(strings.TrimSpace(value), "/")
	return poolName, kubernetesNodeName, ok && poolName != "" && kubernetesNodeName != "" &&
		!strings.Contains(kubernetesNodeName, "/")
}

// ParseNodeLocalReplaceIdentityAnnotation reads
// pool/kubernetes-node/old-64-hex-id from
// garage.rajsingh.info/node-local-replace-identity.
func ParseNodeLocalReplaceIdentityAnnotation(value string) (poolName, kubernetesNodeName, oldNodeID string, ok bool) {
	poolName, rest, cutOK := strings.Cut(strings.TrimSpace(value), "/")
	kubernetesNodeName, oldNodeID, second := strings.Cut(rest, "/")
	oldNodeID = strings.ToLower(strings.TrimSpace(oldNodeID))
	return poolName, kubernetesNodeName, oldNodeID, cutOK && second && poolName != "" &&
		kubernetesNodeName != "" && !strings.Contains(kubernetesNodeName, "/") &&
		isCanonicalGarageNodeID(oldNodeID)
}

// IsNodeLocalOutOfServiceAcknowledgeUnverifiedValue reports whether value is
// a valid garage.rajsingh.info/node-local-out-of-service-acknowledge-unverified
// value: one 64-hex Garage node ID.
func IsNodeLocalOutOfServiceAcknowledgeUnverifiedValue(value string) bool {
	return isCanonicalGarageNodeID(strings.ToLower(strings.TrimSpace(value)))
}

func isCanonicalGarageNodeID(nodeID string) bool {
	if len(nodeID) != 64 {
		return false
	}
	for i := 0; i < len(nodeID); i++ {
		c := nodeID[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (r *GarageCluster) validateNodeLocalServiceHoldAnnotations() error {
	if r == nil {
		return nil
	}
	hold, holdRequested := r.Annotations[nodeLocalOutOfServiceAnnotation]
	replace, replaceRequested := r.Annotations[nodeLocalReplaceIdentityAnnotation]
	if holdRequested && replaceRequested {
		return fmt.Errorf("annotations %s and %s cannot be set together; finish or remove one request before starting the other",
			nodeLocalOutOfServiceAnnotation, nodeLocalReplaceIdentityAnnotation)
	}
	if ack, ackRequested := r.Annotations[nodeLocalOutOfServiceAckAnnotation]; ackRequested {
		if !holdRequested {
			return fmt.Errorf("annotation %s requires %s; set both together and remove both together",
				nodeLocalOutOfServiceAckAnnotation, nodeLocalOutOfServiceAnnotation)
		}
		if !IsNodeLocalOutOfServiceAcknowledgeUnverifiedValue(ack) {
			return fmt.Errorf("annotation %s must be the held node's exact 64-hex Garage node ID",
				nodeLocalOutOfServiceAckAnnotation)
		}
	}
	if holdRequested {
		pool, _, ok := ParseNodeLocalOutOfServiceAnnotation(hold)
		if !ok {
			return fmt.Errorf("annotation %s must name one selected pool and Kubernetes Node as pool/node", nodeLocalOutOfServiceAnnotation)
		}
		if !r.hasDeclaredNodeLocalPool(pool) {
			return fmt.Errorf("annotation %s names pool %q, which is not declared on this GarageCluster", nodeLocalOutOfServiceAnnotation, pool)
		}
		if len(r.Spec.RemoteClusters) != 0 || r.Spec.ConnectTo != nil || r.IsLayoutFollower() {
			return fmt.Errorf("annotation %s currently requires a single-site layout writer", nodeLocalOutOfServiceAnnotation)
		}
	}
	if replaceRequested {
		pool, _, _, ok := ParseNodeLocalReplaceIdentityAnnotation(replace)
		if !ok {
			return fmt.Errorf("annotation %s must name pool/node/old-64-hex-garage-node-id", nodeLocalReplaceIdentityAnnotation)
		}
		if !r.hasDeclaredNodeLocalPool(pool) {
			return fmt.Errorf("annotation %s names pool %q, which is not declared on this GarageCluster", nodeLocalReplaceIdentityAnnotation, pool)
		}
		if len(r.Spec.RemoteClusters) != 0 || r.Spec.ConnectTo != nil || r.IsLayoutFollower() {
			return fmt.Errorf("annotation %s currently requires a single-site layout writer", nodeLocalReplaceIdentityAnnotation)
		}
	}
	return nil
}

func (r *GarageCluster) hasDeclaredNodeLocalPool(name string) bool {
	if r == nil || r.Spec.Storage == nil {
		return false
	}
	for i := range r.Spec.Storage.NodeLocalPools {
		if r.Spec.Storage.NodeLocalPools[i].Name == name {
			return true
		}
	}
	return false
}

func validateNodeLocalPoolPodAnnotations(annotations map[string]string, field string) error {
	reserved := map[string]struct{}{
		"garage.rajsingh.info/config-hash":                      {},
		"garage.rajsingh.info/node-id":                          {},
		"garage.rajsingh.info/pod-spec-hash":                    {},
		nodeLocalPoolKubernetesNodeLabel:                        {},
		"garage.rajsingh.info/node-local-pool-activation-label": {},
	}
	for key := range annotations {
		if errs := utilvalidation.IsQualifiedName(key); len(errs) > 0 {
			return fmt.Errorf("%s: invalid key %q: %s", field, key, strings.Join(errs, "; "))
		}
		if _, found := reserved[key]; found {
			return fmt.Errorf("%s: %q is operator-managed and cannot be overridden", field, key)
		}
	}
	return nil
}

type namedPath struct {
	field string
	value string
}

func validHostPathType(value corev1.HostPathType) bool {
	return value == "" || value == corev1.HostPathDirectory || value == corev1.HostPathDirectoryOrCreate
}

func validateAbsoluteHostPath(value, field string) error {
	if value == "" {
		return fmt.Errorf("%s: required", field)
	}
	if !path.IsAbs(value) {
		return fmt.Errorf("%s: must be an absolute path", field)
	}
	clean := path.Clean(value)
	if clean == "/" {
		return fmt.Errorf("%s: mounting the host root is not allowed", field)
	}
	if clean != value {
		return fmt.Errorf("%s: must be normalized (use %q)", field, clean)
	}
	return nil
}

func validateAbsoluteContainerPath(value, field string) error {
	if value == "" || !path.IsAbs(value) {
		return fmt.Errorf("%s: must be an absolute path", field)
	}
	if strings.ContainsAny(value, "\"\\\n\r\t") {
		return fmt.Errorf("%s: quotes, backslashes, and control characters are not allowed", field)
	}
	clean := path.Clean(value)
	for _, reserved := range operatorManagedMountsForValidation {
		if clean == "/" || pathsOverlap(clean, reserved) {
			return fmt.Errorf("%s: path %q conflicts with operator-managed mount %q", field, clean, reserved)
		}
	}
	if clean != value {
		return fmt.Errorf("%s: must be normalized (use %q)", field, clean)
	}
	return nil
}

var operatorManagedMountsForValidation = []string{
	"/data/metadata",
	"/etc/garage",
	// Reserve the whole credential tree so future startup-only Secret mounts do
	// not silently collide with a user data path added in an older API object.
	"/secrets",
	"/var/run/garage-volume-markers",
}

func validateDistinctPaths(paths []namedPath) error {
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			if pathsOverlap(paths[i].value, paths[j].value) {
				return fmt.Errorf("%s and %s must be distinct, non-overlapping directories", paths[i].field, paths[j].field)
			}
		}
	}
	return nil
}

func pathsOverlap(a, b string) bool {
	a = path.Clean(a)
	b = path.Clean(b)
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
