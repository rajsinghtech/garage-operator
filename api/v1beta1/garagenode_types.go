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
	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// NodeNetworkConfig configures per-node RPC address overrides.
// Parallel to GarageCluster's NetworkConfig but scoped to node-level settings.
// Only fields that meaningfully differ per-node are included here; all other
// network settings are inherited from the parent GarageCluster.
type NodeNetworkConfig struct {
	// RPCPublicAddr is the externally-routable RPC address for this node (host:port).
	// Overrides the cluster-level network.rpcPublicAddr for this specific node.
	// When publicEndpoint is also set to LoadBalancer and this is empty, the operator
	// derives rpc_public_addr from the assigned LoadBalancer ingress IP automatically.
	// On a node-local-pool-backed node it is published only in the replicated layout
	// tags; the shared DaemonSet ConfigMap cannot carry per-node settings.
	// +optional
	RPCPublicAddr string `json:"rpcPublicAddr,omitempty"`
}

// NodeStorageConfig configures storage volumes for a GarageNode.
// Parallel to GarageCluster's StorageConfig, with the addition of existingClaim
// to support pre-provisioned PVCs.
//
// +kubebuilder:validation:XValidation:rule="!(has(self.data) && has(self.dataPaths) && size(self.dataPaths) > 0)",message="storage.data and storage.dataPaths are mutually exclusive"
type NodeStorageConfig struct {
	// Metadata volume for node identity and cluster state.
	// +optional
	Metadata *NodeVolumeConfig `json:"metadata,omitempty"`

	// Data volume for block storage. Ignored for gateway nodes.
	// Mutually exclusive with DataPaths.
	// +optional
	Data *NodeVolumeConfig `json:"data,omitempty"`

	// DataPaths configures multiple data directories for multi-HDD nodes.
	// Each entry produces a separate volume/mount/PVC at /var/lib/garage/data-<idx>
	// and the corresponding garage.toml `data_dir = [...]` array form. Use this for
	// multi-HDD nodes; mutually exclusive with .data.
	// +optional
	DataPaths []NodeVolumeConfig `json:"dataPaths,omitempty"`

	// MetadataFsync enables fsync on metadata writes for this node.
	// Overrides the cluster-level storage.metadataFsync setting.
	// +optional
	MetadataFsync *bool `json:"metadataFsync,omitempty"`

	// DataFsync enables fsync on data block writes for this node.
	// Overrides the cluster-level storage.dataFsync setting.
	// +optional
	DataFsync *bool `json:"dataFsync,omitempty"`

	// MetadataSnapshotsDir overrides the cluster-level storage.metadataSnapshotsDir
	// (garage.toml `metadata_snapshots_dir`) for this node.
	// +optional
	MetadataSnapshotsDir string `json:"metadataSnapshotsDir,omitempty"`

	// MetadataAutoSnapshotInterval overrides the cluster-level
	// storage.metadataAutoSnapshotInterval (garage.toml `metadata_auto_snapshot_interval`)
	// for this node.
	// +kubebuilder:validation:Pattern=`^(\d+(\.\d+)?\s*(ns|us|ms|s|m|h|d|w|M|y)\s*)+$`
	// +optional
	MetadataAutoSnapshotInterval string `json:"metadataAutoSnapshotInterval,omitempty"`
}

// NodeLoggingConfig overrides per-node logging behavior. Fields are independent
// of the cluster-level LoggingConfig but apply only to this node's pod.
type NodeLoggingConfig struct {
	// Level sets the log level using RUST_LOG format.
	// +optional
	Level string `json:"level,omitempty"`

	// Syslog enables logging to syslog. When nil, inherits cluster-level setting.
	// +optional
	Syslog *bool `json:"syslog,omitempty"`

	// Journald enables logging to systemd journald. When nil, inherits cluster-level setting.
	// +optional
	Journald *bool `json:"journald,omitempty"`
}

// NodeVolumeConfig defines the source of a storage volume for a GarageNode.
// Parallel to GarageCluster's VolumeConfig, extended with existingClaim for
// pre-provisioned PVCs. A volume must name an ExistingClaim, request a Size,
// or explicitly use EmptyDir; ReadOnly alone is not a Kubernetes volume source.
//
// ExistingClaim and Size may also be set together inside a multi-HDD
// `storage.dataPaths[]` entry — there ExistingClaim binds the PVC and Size
// is the capacity advertised to Garage in `data_dir = [{path, capacity}]`.
// Combining them on `storage.{metadata,data}` is allowed by the webhook but
// has no effect since those slots don't emit a TOML capacity field.
// +kubebuilder:validation:XValidation:rule="!has(self.volumeAttributesClassName) || !has(self.type) || self.type != 'EmptyDir'",message="volumeAttributesClassName is only valid for PersistentVolumeClaim volumes"
// +kubebuilder:validation:XValidation:rule="!has(self.volumeAttributesClassName) || !has(self.existingClaim) || size(self.existingClaim) == 0",message="volumeAttributesClassName cannot be combined with existingClaim: the referenced claim is user-managed"
type NodeVolumeConfig struct {
	// ExistingClaim references a pre-existing PVC by name in the cluster namespace.
	// GarageNode cycle automation never reuses or infers a replacement from this
	// claim; create a distinct replacement GarageNode and drain this identity.
	// +optional
	ExistingClaim string `json:"existingClaim,omitempty"`

	// SubPath mounts a subdirectory of the existingClaim PVC at this volume's
	// Garage directory instead of the claim root. It is only valid together
	// with existingClaim. Pointing storage.metadata and storage.data (or
	// storage.dataPaths[] entries) at the same existingClaim with distinct,
	// non-nested subPaths keeps a node's metadata and data on one PVC, so one
	// ordinary volume snapshot covers both. Every volume that shares a claim
	// with another volume of the same node must set a subPath. The pod then
	// declares that claim once. Immutable like the rest of the volume source.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[^/.[:space:]][^/[:space:]]*(/[^/.[:space:]][^/[:space:]]*)*$`
	// +optional
	SubPath string `json:"subPath,omitempty"`

	// Size creates a dynamically provisioned PVC with this capacity. For
	// multi-HDD `storage.dataPaths[]` entries it may also be set alongside
	// `existingClaim` to declare the capacity advertised to Garage.
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`

	// StorageClassName for the dynamically provisioned PVC.
	// Uses the cluster default if not specified.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`

	// VolumeAttributesClassName is the name of a cluster-scoped Kubernetes
	// VolumeAttributesClass applied to every PVC generated for this volume role.
	// The class's driver must match the StorageClass provisioner; the operator
	// does not check that or whether the class exists. Valid only for
	// PersistentVolumeClaim volumes. Unlike storageClassName it may be changed
	// while replicas are live: the operator updates bound claims in place, which
	// asks the CSI driver to modify the volume. Requires Kubernetes 1.34+ (or
	// 1.31-1.33 with the VolumeAttributesClass feature enabled) and a driver that
	// supports ModifyVolume. Removing a configured value from a live volume is
	// rejected.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	VolumeAttributesClassName *string `json:"volumeAttributesClassName,omitempty"`

	// Type specifies the volume type. Defaults to PersistentVolumeClaim.
	// Use EmptyDir for ephemeral storage (e.g. testing).
	// +optional
	Type VolumeType `json:"type,omitempty"`

	// AccessModes for the dynamically provisioned PVC.
	// Defaults to [ReadWriteOnce] if not specified.
	// +optional
	AccessModes []corev1.PersistentVolumeAccessMode `json:"accessModes,omitempty"`

	// Selector matches pre-provisioned PersistentVolumes for a newly created
	// claim. Kubernetes does not dynamically provision a PV when this is set;
	// StorageClassName must also match the target PV. It is immutable for a live
	// GarageNode because changing an already bound claim cannot move the durable
	// node_key or block data safely.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Labels to set on dynamically provisioned PVCs.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to set on dynamically provisioned PVCs.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// DataSourceRef is the opt-in restore source for this node's newly created PVC.
	// Auto-generated nodes inherit the parent volume's source. Manual nodes may set
	// it on a new claim; it cannot be combined with existingClaim.
	// +optional
	DataSourceRef *corev1.TypedObjectReference `json:"dataSourceRef,omitempty"`

	// Path is the in-container mount path for this volume. Only honored on
	// multi-HDD `storage.dataPaths[]` entries — both the K8s volumeMount and
	// the rendered garage.toml `data_dir = [{ path = ... }]` use this value.
	// Defaults to `/data/data-<i>` when unset. The legacy-STS migration
	// propagates `cluster.spec.storage.data.paths[i].path` so that on first
	// boot Garage's DataLayout sees the same paths it stored under
	// pre-migration, avoiding partition reassignment and unnecessary
	// cross-peer block refetch (../garage src/block/layout.rs).
	// +optional
	Path string `json:"path,omitempty"`

	// ReadOnly marks the entry as a legacy read-only path on multi-HDD
	// `storage.dataPaths[]`. Renders as garage.toml `read_only = true`;
	// no `capacity` is emitted. New use on `storage.{metadata,data}` is rejected;
	// unchanged released objects are tolerated only for cleanup and migration.
	// +optional
	ReadOnly bool `json:"readOnly,omitempty"`
}

// NodeBacking selects the workload that backs a GarageNode's pod.
type NodeBacking string

const (
	// NodeBackingStatefulSet is the default: the GarageNode owns a
	// single-replica StatefulSet.
	NodeBackingStatefulSet NodeBacking = "StatefulSet"
	// NodeBackingNodeLocalPool marks the GarageNode as backed by a cluster-owned
	// node-local-pool workload on a specific Kubernetes node.
	NodeBackingNodeLocalPool NodeBacking = "NodeLocalPool"
)

// GarageNodeSpec defines the desired state of GarageNode.
//
// A GarageNode represents one durable Garage process identity and layout role.
// In Manual mode users create GarageNodes directly. Auto-mode default storage,
// unified gateways, and named node-local pools also use operator-owned GarageNodes
// internally so every identity follows the same layout and drain lifecycle.
//
// Use Manual layout when you need:
//   - Heterogeneous storage (different size or storage class per node)
//   - Per-node CPU/memory resource limits
//   - Fine-grained zone assignment within a cluster
//   - External nodes (VMs, bare metal, or nodes in another K8s cluster)
//
// For a uniform default PVC group, prefer layoutPolicy: Auto — the operator creates
// and manages the GarageNode resources.
//
// Pod configuration fields are inherited from the parent GarageCluster and can be
// overridden per-node. Fields not specified here fall through to the cluster default.
//
// +kubebuilder:validation:XValidation:rule="self.gateway || has(self.external) || has(self.capacity)",message="capacity is required for non-gateway managed nodes"
// +kubebuilder:validation:XValidation:rule="!has(self.initContainers) || !has(self.extraContainers) || !self.initContainers.exists(i, self.extraContainers.exists(e, e.name == i.name))",message="initContainers and extraContainers names must be unique across both lists"
// +kubebuilder:validation:XValidation:rule="self.clusterRef.name == oldSelf.clusterRef.name",message="clusterRef.name is immutable after creation"
// +kubebuilder:validation:XValidation:rule="has(self.clusterRef.__namespace__) == has(oldSelf.clusterRef.__namespace__) && (!has(self.clusterRef.__namespace__) || self.clusterRef.__namespace__ == oldSelf.clusterRef.__namespace__)",message="clusterRef.namespace is immutable after creation"
// +kubebuilder:validation:XValidation:rule="(has(self.backing) ? self.backing : 'StatefulSet') == (has(oldSelf.backing) ? oldSelf.backing : 'StatefulSet')",message="backing is immutable after creation"
// +kubebuilder:validation:XValidation:rule="(has(self.gateway) ? self.gateway : false) == (has(oldSelf.gateway) ? oldSelf.gateway : false)",message="gateway is immutable after creation"
// +kubebuilder:validation:XValidation:rule="has(self.external) == has(oldSelf.external)",message="external versus operator-managed ownership is immutable after creation"
// +kubebuilder:validation:XValidation:rule="has(self.nodeId) == has(oldSelf.nodeId) && (!has(self.nodeId) || self.nodeId == oldSelf.nodeId)",message="nodeId is immutable after creation"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.backing) || oldSelf.backing != 'NodeLocalPool' || (((!has(self.kubernetesNodeName) || size(self.kubernetesNodeName) == 0) ? (!has(oldSelf.kubernetesNodeName) || size(oldSelf.kubernetesNodeName) == 0) : (has(oldSelf.kubernetesNodeName) && self.kubernetesNodeName == oldSelf.kubernetesNodeName)) && ((!has(self.nodeLocalPoolName) || size(self.nodeLocalPoolName) == 0) ? (!has(oldSelf.nodeLocalPoolName) || size(oldSelf.nodeLocalPoolName) == 0) : (has(oldSelf.nodeLocalPoolName) && self.nodeLocalPoolName == oldSelf.nodeLocalPoolName)))",message="kubernetesNodeName and nodeLocalPoolName are immutable for a node-local-pool-backed GarageNode"
type GarageNodeSpec struct {
	// ClusterRef references the GarageCluster this node belongs to.
	// The GarageNode inherits configuration from this cluster.
	// +required
	ClusterRef ClusterReference `json:"clusterRef"`

	// NodeID is the public key of the Garage node. For an external node it is
	// authoritative because there is no managed Pod. For a managed node it is
	// only an expected identity pin: before any layout or status mutation the
	// operator directly queries the exact owned Pod and requires equality. If
	// omitted, the operator discovers the identity from that Pod.
	// +kubebuilder:validation:Pattern=`^[a-fA-F0-9]{64}$`
	// +optional
	NodeID string `json:"nodeId,omitempty"`

	// Zone is the zone assignment for this node.
	// Used for data placement and fault tolerance.
	// +required
	Zone string `json:"zone"`

	// ZoneFrom derives the layout zone from a label on the Kubernetes Node this
	// node's pod is scheduled to, instead of using the static Zone above. Zone
	// stays required and is the fallback before the pod is scheduled or when the
	// readable Node does not carry the label. If the operator cannot read the
	// required Kubernetes Node, reconciliation fails closed; it does not silently
	// substitute Zone. Cluster-scoped installation is required.
	//
	// The resolved value is reported as status.zone.
	//
	// Not valid on external nodes — there is no pod, so there is no Kubernetes
	// Node to read a label from.
	// +optional
	ZoneFrom *ZoneSource `json:"zoneFrom,omitempty"`

	// Capacity is the storage capacity to report to Garage for this node.
	// Required unless Gateway is true.
	// +optional
	Capacity *resource.Quantity `json:"capacity,omitempty"`

	// Gateway marks this node as a gateway-only node (no storage).
	// Gateway nodes handle API requests but don't store data blocks. Immutable:
	// delete and drain the old identity before changing its storage tier.
	// +optional
	Gateway bool `json:"gateway"`

	// Tags are custom tags for this node in the Garage layout.
	// +optional
	Tags []string `json:"tags,omitempty"`

	// External marks this node as an external node (not managed by this operator).
	// When set, no StatefulSet is created - the node is assumed to exist externally.
	// +optional
	External *ExternalNodeConfig `json:"external,omitempty"`

	// Backing selects the workload that backs this node's pod.
	// StatefulSet (default when empty): this GarageNode owns a single-replica
	// StatefulSet. NodeLocalPool: the pod comes from a cluster-owned node-local workload
	// in spec.storage.nodeLocalPools — no StatefulSet, ConfigMap, or Service is
	// created by this GarageNode; it only manages the Garage layout role for the
	// Kubernetes Node and membership set named below. Immutable after creation.
	// +kubebuilder:validation:Enum=StatefulSet;NodeLocalPool
	// +optional
	Backing NodeBacking `json:"backing,omitempty"`

	// KubernetesNodeName is the name of the Kubernetes node this GarageNode
	// represents. Required when backing is NodeLocalPool: node_id discovery
	// selects the managed node-local-pool Pod scheduled on this Kubernetes node.
	// Immutable for node-local-pool-backed GarageNodes.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	KubernetesNodeName string `json:"kubernetesNodeName,omitempty"`

	// NodeLocalPoolName is the name of the parent GarageCluster's
	// spec.storage.nodeLocalPools entry that owns this node. Required and
	// immutable when backing is NodeLocalPool; omitted for StatefulSet-backed and
	// external GarageNodes.
	// +kubebuilder:validation:MaxLength=63
	// +optional
	NodeLocalPoolName string `json:"nodeLocalPoolName,omitempty"`

	// Storage configures storage volumes for this node's StatefulSet.
	// Required for managed nodes (not External).
	// +optional
	Storage *NodeStorageConfig `json:"storage,omitempty"`

	// ---- Pod Configuration Overrides ----
	// These fields override the defaults inherited from GarageCluster.

	// Image overrides the Garage container image.
	// If not specified, inherits from GarageCluster.
	// +optional
	Image string `json:"image,omitempty"`

	// ImageRepository overrides just the repository portion of the Garage image.
	// If not specified, inherits from GarageCluster.
	// Ignored if image is set.
	// +optional
	ImageRepository string `json:"imageRepository,omitempty"`

	// Resources overrides compute resources for the Garage container.
	// If not specified, inherits from GarageCluster.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// NodeSelector overrides node selection constraints.
	// If not specified, inherits from GarageCluster.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// Tolerations overrides pod tolerations.
	// If not specified, inherits from GarageCluster.
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// Affinity overrides pod affinity rules.
	// If not specified, inherits from GarageCluster.
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`

	// PodAnnotations are additional annotations to add to this node's pod.
	// Merged with annotations from GarageCluster (node-specific takes precedence).
	// +optional
	PodAnnotations map[string]string `json:"podAnnotations,omitempty"`

	// PodLabels are additional labels to add to this node's pod.
	// Merged with labels from GarageCluster (node-specific takes precedence).
	// +optional
	PodLabels map[string]string `json:"podLabels,omitempty"`

	// InitContainers run before the Garage container, after any operator-injected
	// init containers. Entries with restartPolicy: Always are native sidecars
	// (Kubernetes 1.29+ beta, GA in 1.33). Names garage, purge-cluster-layout and
	// the prefix garage-operator- are reserved.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(c, c.name != 'garage' && c.name != 'purge-cluster-layout' && !c.name.startsWith('garage-operator-'))",message="container name is operator-reserved"
	// +listType=map
	// +listMapKey=name
	// +optional
	InitContainers []v1beta2.PodExtraContainer `json:"initContainers,omitempty"`

	// ExtraContainers run beside the Garage container in the same pod and network
	// namespace. They cannot mount operator-owned volumes.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(c, c.name != 'garage' && c.name != 'purge-cluster-layout' && !c.name.startsWith('garage-operator-'))",message="container name is operator-reserved"
	// +listType=map
	// +listMapKey=name
	// +optional
	ExtraContainers []v1beta2.PodExtraContainer `json:"extraContainers,omitempty"`

	// ExtraVolumes are added to the pod. Operator-owned volume names are reserved
	// (config, metadata, data, data-<N>, rpc-secret, admin-token, metrics-token).
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:XValidation:rule="self.all(v, !(v.name in ['config','metadata','data','rpc-secret','admin-token','metrics-token']) && !v.name.matches('^data-[0-9]+$'))",message="volume name is operator-reserved"
	// +listType=map
	// +listMapKey=name
	// +optional
	ExtraVolumes []v1beta2.PodExtraVolume `json:"extraVolumes,omitempty"`

	// PriorityClassName overrides the priority class for this node's pod.
	// If not specified, inherits from GarageCluster.
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`

	// ImagePullPolicy overrides the image pull policy for this node's container.
	// If not specified, inherits from GarageCluster.
	// +kubebuilder:validation:Enum=Always;Never;IfNotPresent
	// +optional
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`

	// ImagePullSecrets overrides the image pull secrets for this node's pod.
	// If not specified, inherits from GarageCluster.
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// ServiceAccountName overrides the service account for this node's pod.
	// If not specified, inherits from GarageCluster.
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`

	// SecurityContext overrides the pod-level security context for this node.
	// If not specified, inherits from GarageCluster.
	// +optional
	SecurityContext *corev1.PodSecurityContext `json:"securityContext,omitempty"`

	// ContainerSecurityContext overrides the container-level security context for this node.
	// If not specified, inherits from GarageCluster.
	// +optional
	ContainerSecurityContext *corev1.SecurityContext `json:"containerSecurityContext,omitempty"`

	// TopologySpreadConstraints overrides topology spread constraints for this node's pod.
	// If not specified, inherits from GarageCluster.
	// +optional
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`

	// Network configures per-node RPC address overrides.
	// Parallel to GarageCluster's spec.network but scoped to this node only.
	// +optional
	Network *NodeNetworkConfig `json:"network,omitempty"`

	// PublicEndpoint configures a Kubernetes Service exposing this node's RPC port.
	// Parallel to GarageCluster's spec.publicEndpoint. When set to LoadBalancer type
	// without network.rpcPublicAddr, the operator derives rpc_public_addr from the
	// assigned ingress IP automatically.
	// +optional
	PublicEndpoint *PublicEndpointConfig `json:"publicEndpoint,omitempty"`

	// Maintenance configures maintenance mode for this node.
	// +optional
	Maintenance *NodeMaintenanceSpec `json:"maintenance,omitempty"`

	// Env overrides environment variables for this node's container. Merged with
	// cluster-level env (from spec.storage.env or spec.gateway.env, depending on
	// tier); per-node entries take precedence on ordinary key collisions.
	// Garage config-path and RPC/Admin/metrics credential variables are
	// operator-reserved because drain safety and mesh identity rely on the
	// rendered config and pinned immutable Secrets.
	// +optional
	Env []corev1.EnvVar `json:"env,omitempty"`

	// EnvFrom overrides envFrom sources for this node's container. Replaces (does
	// not merge) the cluster-level envFrom when set. A source prefix must not be
	// capable of injecting an operator-reserved Garage variable.
	// +optional
	EnvFrom []corev1.EnvFromSource `json:"envFrom,omitempty"`

	// Logging overrides cluster-level spec.logging for this node. A non-nil field
	// here wins over the cluster value; a nil field falls through to the cluster.
	// +optional
	Logging *NodeLoggingConfig `json:"logging,omitempty"`
}

// NodeMaintenanceSpec configures maintenance mode for a single GarageNode.
// When Suspended is true, the operator pauses ALL reconciliation for this node:
// the StatefulSet, ConfigMap, per-node Service, and layout entry are left untouched
// so cluster operators can perform PVC maintenance, hardware swaps, or other manual
// operations without the operator fighting them. The node remains in the cluster
// layout as-is.
type NodeMaintenanceSpec struct {
	// Suspended pauses operator reconciliation for this node when true.
	// +optional
	Suspended bool `json:"suspended,omitempty"`
}

// ExternalNodeConfig configures an external node
type ExternalNodeConfig struct {
	// Address is the IP or hostname of the external node
	// +kubebuilder:validation:MinLength=1
	// +required
	Address string `json:"address"`

	// Port is the RPC port of the external node
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3901
	Port int32 `json:"port,omitempty"`

	// RemoteClusterRef is retained for API compatibility but is not supported.
	// Setting it is rejected because the operator has no remote-cluster client
	// integration for GarageNode reconciliation.
	// +optional
	RemoteClusterRef *ClusterReference `json:"remoteClusterRef,omitempty"`
}

// GarageNodeStatus defines the observed state of GarageNode
type GarageNodeStatus struct {
	// NodeID is the discovered or assigned node ID
	// +optional
	NodeID string `json:"nodeId,omitempty"`

	// Zone is the layout zone actually assigned to this node. Equal to
	// spec.zone unless spec.zoneFrom resolved a different value from the
	// Kubernetes Node the pod is scheduled to.
	// +optional
	Zone string `json:"zone,omitempty"`

	// Phase represents the current phase
	// +kubebuilder:validation:Enum=Pending;Creating;Running;Ready;Degraded;Updating;Deleting;Failed;Unknown
	// +optional
	Phase string `json:"phase,omitempty"`

	// InLayout indicates if this node is part of the current layout
	// +optional
	InLayout bool `json:"inLayout"`

	// LayoutVersion is the layout version when this node was added
	// +optional
	LayoutVersion int64 `json:"layoutVersion,omitempty"`

	// Connected indicates if the node is currently connected
	// +optional
	Connected bool `json:"connected"`

	// LastSeen is when the node was last seen connected
	// +optional
	LastSeen *metav1.Time `json:"lastSeen,omitempty"`

	// Address is the node's address in the cluster
	// +optional
	Address string `json:"address,omitempty"`

	// Hostname is the hostname reported by this Garage node
	// +optional
	Hostname string `json:"hostname,omitempty"`

	// Tags are the tags assigned to this node in the layout
	// +optional
	Tags []string `json:"tags,omitempty"`

	// ManagedPVCs records convention-named PVC reservations made by this
	// controller. A pending entry contains only a one-way nonce commitment; a
	// bound entry contains the exact server-assigned UID. Names and public
	// annotations are not ownership proof. Legacy claims are pinned here once
	// while their exact live StatefulSet and Pod still prove continuity.
	// +optional
	// +listType=map
	// +listMapKey=name
	ManagedPVCs []ManagedNodePVCStatus `json:"managedPVCs,omitempty"`

	// DataPartition contains disk space info for the data partition
	// Note: Garage reports a single partition even with multiple data paths
	// +optional
	DataPartition *DiskPartitionStatus `json:"dataPartition,omitempty"`

	// MetadataPartition contains disk space info for the metadata partition
	// +optional
	MetadataPartition *DiskPartitionStatus `json:"metadataPartition,omitempty"`

	// Version is the Garage version on this node
	// +optional
	Version string `json:"version,omitempty"`

	// DBEngine is the metadata database engine reported by the node's GetNodeInfo API (e.g., lmdb, sqlite, fjall).
	// +optional
	DBEngine string `json:"dbEngine,omitempty"`

	// GarageFeatures lists the Cargo build features reported by the node's GetNodeInfo API (e.g., webadmin, k2v, metrics).
	// +optional
	GarageFeatures []string `json:"garageFeatures,omitempty"`

	// Partitions is the number of partitions assigned to this node
	// +optional
	Partitions int `json:"partitions,omitempty"`

	// StoredData is retained for API compatibility but is not currently populated;
	// Garage reports assigned partitions and disk free space, not per-node stored bytes.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	StoredData *resource.Quantity `json:"storedData,omitempty"`

	// RepairInProgress is retained for API compatibility but is not currently
	// populated because Garage's Admin API exposes no per-node repair status.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	RepairInProgress bool `json:"repairInProgress"`

	// RepairType is retained for API compatibility but is not currently populated.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	RepairType string `json:"repairType,omitempty"`

	// RepairProgress is retained for API compatibility but is not currently populated.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	RepairProgress string `json:"repairProgress,omitempty"`

	// BlockErrors is retained for API compatibility but is not currently populated;
	// Garage's node-status API does not expose a per-node block error count.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	BlockErrors int32 `json:"blockErrors,omitempty"`

	// ObservedGeneration is the last observed generation
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ObservedPodUID is the UID of the workload pod whose Garage identity was
	// directly observed. The operator persists it with the first authenticated
	// NodeID and refreshes it with status so a replacement pod cannot inherit
	// stale identity, connectivity, or layout evidence from its predecessor.
	// +optional
	ObservedPodUID string `json:"observedPodUid,omitempty"`

	// ParentDeletionRequestGeneration is a controller-owned handoff from the
	// GarageCluster reconciler. A non-zero value means that parent generation
	// still intends to delete this GarageNode after reversible drain preparation.
	// Binding the request to the parent generation makes a spec change cancel the
	// request before any role is removed. A user-set drain annotation never sets
	// this field and therefore remains prepare-only.
	// +optional
	ParentDeletionRequestGeneration int64 `json:"parentDeletionRequestGeneration,omitempty"`

	// ClusterAdminEndpoint is the resolved Garage Admin API endpoint last used
	// to manage this node's layout entry. Captured on each successful reconcile
	// so that a delete-time finalizer can still attempt to drop the layout
	// entry when the parent GarageCluster CR has already been deleted (edge
	// gateway pattern via spec.connectTo.adminApiEndpoint).
	// +optional
	ClusterAdminEndpoint string `json:"clusterAdminEndpoint,omitempty"`

	// ClusterAdminTokenSecretRef references the Admin API token secret last
	// used to manage this node's layout entry. The secret lives in the same
	// namespace as the GarageNode. Paired with ClusterAdminEndpoint to enable
	// best-effort finalize against an external admin API after the parent
	// GarageCluster CR is gone.
	// +optional
	ClusterAdminTokenSecretRef *corev1.SecretKeySelector `json:"clusterAdminTokenSecretRef,omitempty"`

	// CyclePhase tracks progress of a graceful node cycle triggered by the
	// garage.rajsingh.info/cycle annotation. Empty when no cycle is active.
	// Used to make the add-before-remove state machine resumable/idempotent
	// across requeues: a non-empty value means a sibling has already been
	// provisioned, so the operator continues the swap rather than re-provisioning.
	// +kubebuilder:validation:Enum=Provisioning;Syncing;Draining
	// +optional
	CyclePhase string `json:"cyclePhase,omitempty"`

	// CycleSiblingName is the name of the sibling GarageNode provisioned for an
	// in-progress cycle (the replacement that takes over this node's layout slot).
	// +optional
	CycleSiblingName string `json:"cycleSiblingName,omitempty"`

	// CycleSiblingNodeID is the exact discovered Garage node ID of the cycle
	// sibling. It binds later promotion to the identity that was admitted into the
	// settled layout and the source's durable drain destination proof.
	// +optional
	CycleSiblingNodeID string `json:"cycleSiblingNodeId,omitempty"`

	// Conditions represent the current state
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ManagedNodePVCStatus is the controller-owned identity reservation for one
// convention-named GarageNode PVC.
// +kubebuilder:validation:XValidation:rule="has(self.uid) != has(self.pendingReservationHash)",message="exactly one of uid and pendingReservationHash must be set"
type ManagedNodePVCStatus struct {
	// Name is the exact PersistentVolumeClaim name.
	Name string `json:"name"`

	// UID is the immutable API-server identity observed when the claim was
	// created or safely migrated.
	// Exactly one of UID and PendingReservationHash is set.
	// +optional
	UID types.UID `json:"uid,omitempty"`

	// PendingReservationHash is a SHA-256 commitment to a cryptographically
	// random nonce stamped on a PVC before its UID can be observed. It closes
	// the create/status-update crash window without making the public status
	// value sufficient to forge a controller reservation.
	// Exactly one of UID and PendingReservationHash is set.
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	// +optional
	PendingReservationHash string `json:"pendingReservationHash,omitempty"`
}

// DiskPartitionStatus contains disk space information for a partition
type DiskPartitionStatus struct {
	// Available is the available disk space
	// +optional
	Available *resource.Quantity `json:"available,omitempty"`

	// Total is the total disk space
	// +optional
	Total *resource.Quantity `json:"total,omitempty"`

	// UsedPercent is the percentage of disk space used (0-100)
	// +optional
	UsedPercent int32 `json:"usedPercent,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=gn,categories=garage,singular=garagenode
// +kubebuilder:printcolumn:name="Cluster",type="string",JSONPath=".spec.clusterRef.name"
// Zone reports status.zone (the effective zone) rather than spec.zone so the
// column stays truthful when spec.zoneFrom derives it from a Node label.
// +kubebuilder:printcolumn:name="Zone",type="string",JSONPath=".status.zone"
// +kubebuilder:printcolumn:name="Capacity",type="string",JSONPath=".spec.capacity"
// +kubebuilder:printcolumn:name="Gateway",type="boolean",JSONPath=".spec.gateway"
// +kubebuilder:printcolumn:name="Connected",type="boolean",JSONPath=".status.connected"
// +kubebuilder:printcolumn:name="InLayout",type="boolean",JSONPath=".status.inLayout"
// +kubebuilder:printcolumn:name="Phase",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GarageNode is the Schema for the garagenodes API
type GarageNode struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec GarageNodeSpec `json:"spec"`

	// +optional
	Status GarageNodeStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// GarageNodeList contains a list of GarageNode
type GarageNodeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []GarageNode `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GarageNode{}, &GarageNodeList{})
}
