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
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// DeletionPolicy controls whether deleting a GarageCluster tears down a whole
// store or first drains one site from a surviving federated Garage layout.
type DeletionPolicy string

const (
	DeletionPolicyDestroy DeletionPolicy = "Destroy"
	DeletionPolicyDrain   DeletionPolicy = "Drain"
)

// GarageClusterSpec defines the desired state of GarageCluster
// +kubebuilder:validation:XValidation:rule="!has(self.gateway) || !self.gateway || has(self.connectTo)",message="connectTo is required when gateway is true"
// +kubebuilder:validation:XValidation:rule="(has(self.gateway) && self.gateway) || !has(self.connectTo)",message="connectTo can only be specified when gateway is true"
// +kubebuilder:validation:XValidation:rule="!has(self.layoutManagement) || !has(self.layoutManagement.siteRole) || self.layoutManagement.siteRole != 'Follower' || (has(self.remoteClusters) && size(self.remoteClusters) > 0)",message="layoutManagement.siteRole: Follower requires at least one remoteClusters entry (a Follower with nothing to follow is a cluster nobody can assign roles to)"
// +kubebuilder:validation:XValidation:rule="!has(self.layoutManagement) || !has(self.layoutManagement.siteRole) || self.layoutManagement.siteRole != 'Follower' || !has(self.connectTo)",message="layoutManagement.siteRole: Follower is not supported with connectTo; edge gateways and management handles act on their layout owner"
// +kubebuilder:validation:XValidation:rule="!has(self.initContainers) || !has(self.extraContainers) || !self.initContainers.exists(i, self.extraContainers.exists(e, e.name == i.name))",message="initContainers and extraContainers names must be unique across both lists"
// +kubebuilder:validation:XValidation:rule="(has(self.gateway) ? self.gateway : false) == (has(oldSelf.gateway) ? oldSelf.gateway : false)",message="spec.gateway is immutable after creation"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.layoutPolicy) || oldSelf.layoutPolicy != 'Manual' || (has(self.layoutPolicy) && self.layoutPolicy == 'Manual')",message="layoutPolicy transition from Manual to Auto is not supported (one-way only)"
// +kubebuilder:validation:XValidation:rule="((has(oldSelf.storage.layoutPolicy) ? oldSelf.storage.layoutPolicy : (has(oldSelf.layoutPolicy) ? oldSelf.layoutPolicy : 'Auto')) != 'Manual') || ((has(self.storage.layoutPolicy) ? self.storage.layoutPolicy : (has(self.layoutPolicy) ? self.layoutPolicy : 'Auto')) == 'Manual')",message="spec.storage.layoutPolicy transition from Manual to Auto is not supported (one-way only)"
type GarageClusterSpec struct {
	// Image specifies the Garage container image to use.
	// Takes precedence over imageRepository if both are set.
	// +optional
	Image string `json:"image,omitempty"`

	// ImageRepository overrides just the repository portion of the default Garage image,
	// preserving the default tag for automatic version upgrades.
	// For example, setting this to "my-mirror/garage" with the default tag v2.6.0
	// produces "my-mirror/garage:v2.6.0".
	// Ignored if image is set.
	// +optional
	ImageRepository string `json:"imageRepository,omitempty"`

	// ImagePullPolicy specifies the image pull policy
	// +kubebuilder:default="IfNotPresent"
	// +optional
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`

	// ImagePullSecrets specifies secrets for pulling images from private registries
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// Replicas controls the legacy operator-managed storage or gateway group.
	// Set it to 0 to disable that group. Ordinary Manual GarageNodes remain
	// independently declared, as do v1beta2 node-local pools preserved through
	// the conversion payload.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=3
	Replicas int32 `json:"replicas"`

	// Replication configures data replication settings.
	// If omitted, defaults to factor: 3 and consistencyMode: consistent.
	// +optional
	Replication *ReplicationConfig `json:"replication,omitempty"`

	// Storage configures storage settings for metadata and data.
	// Optional - sensible defaults are provided:
	// - Storage clusters: 10Gi metadata, 100Gi data
	// - Gateway clusters: 1Gi metadata only (data uses EmptyDir)
	// +optional
	Storage StorageConfig `json:"storage,omitempty"`

	// Network configures RPC and API networking
	// +optional
	Network NetworkConfig `json:"network,omitempty"`

	// S3API configures the S3-compatible API endpoint
	// +optional
	S3API *S3APIConfig `json:"s3Api,omitempty"`

	// K2VAPI configures the K2V (key-value) API endpoint.
	// Omit to disable K2V.
	// +optional
	K2VAPI *K2VAPIConfig `json:"k2vApi,omitempty"`

	// WebAPI configures the static website hosting endpoint.
	// Enabled by default with rootDomain ".<name>.<namespace>.svc".
	// Set webApi.enabled: false to turn off.
	// +optional
	WebAPI *WebAPIConfig `json:"webApi,omitempty"`

	// Admin configures the admin API endpoint and metrics
	// +optional
	Admin *AdminConfig `json:"admin,omitempty"`

	// Database configures the metadata database engine
	// +optional
	Database *DatabaseConfig `json:"database,omitempty"`

	// Blocks configures block storage settings
	// +optional
	Blocks *BlockConfig `json:"blocks,omitempty"`

	// Discovery configures peer discovery mechanisms
	// +optional
	Discovery *DiscoveryConfig `json:"discovery,omitempty"`

	// Security configures security-related settings
	// +optional
	Security *SecurityConfig `json:"security,omitempty"`

	// Logging configures logging behavior for Garage nodes
	// +optional
	Logging *LoggingConfig `json:"logging,omitempty"`

	// Resources specifies compute resources for Garage pods
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`

	// NodeSelector for pod scheduling
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// Tolerations for pod scheduling
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// Affinity for pod scheduling
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`

	// PodAnnotations to add to Garage pods
	// +optional
	PodAnnotations map[string]string `json:"podAnnotations,omitempty"`

	// PodLabels to add to Garage pods
	// +optional
	PodLabels map[string]string `json:"podLabels,omitempty"`

	// InitContainers run before the Garage container, after any operator-injected
	// init containers. Entries with restartPolicy: Always are native sidecars
	// (Kubernetes 1.29+ beta, GA in 1.33). Names garage, purge-cluster-layout and
	// the prefix garage-operator- are reserved. Applies to the Garage pods of
	// this cluster (the gateway tier when gateway is true).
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

	// PriorityClassName for Garage pods
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`

	// ServiceAccountName for Garage pods
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`

	// SecurityContext for Garage pods
	// +optional
	SecurityContext *corev1.PodSecurityContext `json:"securityContext,omitempty"`

	// ContainerSecurityContext for Garage containers
	// +optional
	ContainerSecurityContext *corev1.SecurityContext `json:"containerSecurityContext,omitempty"`

	// HostUsers sets spec.hostUsers on every Garage pod of this cluster. false
	// runs them in a per-pod user namespace. Unset leaves the Kubernetes
	// default (true).
	// +optional
	HostUsers *bool `json:"hostUsers,omitempty"`

	// TopologySpreadConstraints for pod scheduling
	// +optional
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`

	// Zone is the static Garage layout zone used by members of this cluster and
	// the fallback for storage members whose ZoneFrom label cannot be resolved.
	// Garage distributes object replicas across actual layout zones for fault
	// tolerance. When ZoneFrom is configured, one workload-owning cluster may
	// contain roles in multiple zones.
	//
	// Single-zone deployments may omit this (Garage uses a default zone).
	//
	// Examples: "us-east-1", "rack-a", "dc1", "zone-a"
	// +optional
	Zone string `json:"zone,omitempty"`

	// ZoneFrom derives each storage node's layout zone from a label on the
	// Kubernetes Node its pod is scheduled to, instead of using the single
	// cluster-wide Zone above. Zone remains the fallback.
	// +optional
	ZoneFrom *ZoneSource `json:"zoneFrom,omitempty"`

	// PublicEndpoint configures how remote clusters reach this cluster's nodes
	// Required for multi-cluster federation
	// +optional
	PublicEndpoint *PublicEndpointConfig `json:"publicEndpoint,omitempty"`

	// RemoteClusters lists Garage clusters in other Kubernetes clusters to federate with.
	// The operator connects to each remote cluster's Admin API to discover its nodes,
	// merge them into the shared layout, and keep the layout in sync as nodes come and go.
	// All clusters in a federation must share the same RPC secret.
	// +optional
	RemoteClusters []RemoteClusterConfig `json:"remoteClusters,omitempty"`

	// LayoutManagement controls automatic layout application behavior.
	// With autoApply disabled, gateway tombstones are reported but are neither
	// staged nor applied; remove those exact roles with the Garage CLI or enable
	// autoApply. The force-layout-apply annotation is only a legacy/bootstrap
	// below-replication-factor override and does not approve tombstones.
	// +optional
	LayoutManagement *LayoutManagementConfig `json:"layoutManagement,omitempty"`

	// LayoutPolicy controls whether node layouts are automatically managed or manually configured.
	// - "Auto": The controller automatically assigns all local pods to the layout using the
	//   cluster's zone and derives capacity from data PVC size. No GarageNode resources needed.
	// - "Manual": You must create GarageNode resources for each node you want in the layout.
	//   Use this for fine-grained control over zones, capacities, or external nodes.
	// +kubebuilder:validation:Enum=Auto;Manual
	// +kubebuilder:default="Auto"
	// +optional
	LayoutPolicy string `json:"layoutPolicy,omitempty"`

	// DeletionPolicy is Destroy for whole-store teardown or Drain for federated
	// site retirement. When omitted, standalone clusters retain legacy Destroy
	// behavior. Federated deletion requires an explicit choice and fails closed as
	// Drain if admission is bypassed.
	// +kubebuilder:validation:Enum=Destroy;Drain
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`

	// DefaultNodeTags are tags applied to all auto-managed nodes.
	// Only used when LayoutPolicy is "Auto".
	// For per-node tags, use LayoutPolicy "Manual" with GarageNode resources.
	// +optional
	DefaultNodeTags []string `json:"defaultNodeTags,omitempty"`

	// CapacityReservePercent reserves a percentage of PVC capacity for overhead.
	// Only used when LayoutPolicy is "Auto".
	// For example, setting this to 10 will report 90% of PVC size as node capacity.
	// This is useful to reserve headroom for filesystem overhead, snapshots, or growth.
	// Default: 0 (use full PVC size as capacity)
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=50
	// +optional
	CapacityReservePercent int `json:"capacityReservePercent,omitempty"`

	// PodDisruptionBudget configures a PodDisruptionBudget for the cluster's StatefulSet.
	// When set, the operator creates a PDB to limit voluntary pod disruptions during
	// node maintenance, rolling updates, or cluster autoscaler actions.
	// If omitted, no PDB is created.
	// +optional
	PodDisruptionBudget *PodDisruptionBudgetConfig `json:"podDisruptionBudget,omitempty"`

	// Gateway marks this cluster as a gateway-only cluster.
	// Gateway clusters don't store data - they only handle API requests.
	// When true:
	// - Creates a StatefulSet with metadata PVC only (for node identity persistence)
	// - Data storage uses EmptyDir (gateways don't store blocks)
	// - Pods are registered as gateway nodes in the layout (capacity=null)
	// - Must specify connectTo to reference a storage cluster
	// +optional
	Gateway bool `json:"gateway"`

	// ConnectTo specifies the storage cluster this gateway cluster connects to.
	// Required when gateway=true. The gateway cluster will:
	// - Use the same RPC secret as the storage cluster
	// - Connect to the storage cluster's nodes
	// - Register its pods as gateway nodes in the storage cluster's layout
	// +optional
	ConnectTo *ConnectToConfig `json:"connectTo,omitempty"`

	// Monitoring configures Prometheus integration for this cluster.
	// +optional
	Monitoring *MonitoringSpec `json:"monitoring,omitempty"`

	// Maintenance configures maintenance mode for this cluster.
	// +optional
	Maintenance *MaintenanceSpec `json:"maintenance,omitempty"`

	// Workers configures Garage background worker behavior.
	// Settings are applied to all nodes on every reconcile via the Admin API.
	// Unset fields leave the corresponding worker variable at its Garage default.
	// +optional
	Workers *WorkersConfig `json:"workers,omitempty"`
}

// MonitoringSpec configures Prometheus monitoring for the Garage cluster.
type MonitoringSpec struct {
	// Enabled creates a ServiceMonitor targeting the admin API /metrics endpoint.
	// Requires prometheus-operator to be installed in the cluster.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Interval is the Prometheus scrape interval (e.g. "30s", "1m").
	// Defaults to the Prometheus global scrape interval when unset.
	// +optional
	Interval string `json:"interval,omitempty"`

	// AdditionalLabels are added to the ServiceMonitor metadata.
	// +optional
	AdditionalLabels map[string]string `json:"additionalLabels,omitempty"`

	// MetricRelabelings are applied to samples scraped from the admin /metrics
	// endpoint before ingestion (set as the ServiceMonitor endpoint's
	// metricRelabelings). Use them to drop high-cardinality series that nothing
	// queries — e.g. the per-method rpc_duration_* histograms, which dominate a
	// Garage node's metric series count.
	// +optional
	MetricRelabelings []monitoringv1.RelabelConfig `json:"metricRelabelings,omitempty"`
}

// WorkersConfig configures Garage background worker behavior.
// Values are applied via the Admin API SetWorkerVariable endpoint on every reconcile.
type WorkersConfig struct {
	// ScrubTranquility controls how aggressively the block integrity scrub runs.
	// Higher values add more pauses between block checks, reducing disk I/O at the cost
	// of longer scrub duration. Maps to the "scrub-tranquility" worker variable.
	// +kubebuilder:validation:Minimum=0
	// +optional
	ScrubTranquility *int32 `json:"scrubTranquility,omitempty"`

	// ResyncWorkerCount sets the number of parallel block resync worker goroutines.
	// Higher values increase resync throughput at the cost of disk I/O.
	// Maps to the "resync-worker-count" worker variable.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=8
	// +optional
	ResyncWorkerCount *int32 `json:"resyncWorkerCount,omitempty"`

	// ResyncTranquility controls how aggressively the block resync worker runs.
	// Higher values add more pauses between block resyncs.
	// Maps to the "resync-tranquility" worker variable.
	// +kubebuilder:validation:Minimum=0
	// +optional
	ResyncTranquility *int32 `json:"resyncTranquility,omitempty"`
}

// MaintenanceSpec configures maintenance mode for the cluster.
type MaintenanceSpec struct {
	// Suspended pauses all reconciliation for this cluster.
	// The operator will not make any changes while suspended.
	// +optional
	Suspended bool `json:"suspended"`
}

// PodDisruptionBudgetConfig configures PodDisruptionBudget for Garage pods
// +kubebuilder:validation:XValidation:rule="!(has(self.minAvailable) && has(self.maxUnavailable))",message="minAvailable and maxUnavailable are mutually exclusive"
type PodDisruptionBudgetConfig struct {
	// Enabled enables PodDisruptionBudget creation
	// +kubebuilder:default=true
	// +optional
	Enabled bool `json:"enabled"`

	// MinAvailable specifies the minimum number of pods that must be available.
	// Can be an absolute number (e.g., 2) or a percentage (e.g., "50%").
	// Mutually exclusive with MaxUnavailable.
	// +optional
	MinAvailable *intstr.IntOrString `json:"minAvailable,omitempty"`

	// MaxUnavailable specifies the maximum number of pods that can be unavailable.
	// Can be an absolute number (e.g., 1) or a percentage (e.g., "25%").
	// Mutually exclusive with MinAvailable.
	// +optional
	MaxUnavailable *intstr.IntOrString `json:"maxUnavailable,omitempty"`
}

// ReplicationConfig configures data replication
// +kubebuilder:validation:XValidation:rule="has(self.zoneRedundancyMinZones) == (has(self.zoneRedundancyMode) && self.zoneRedundancyMode == 'AtLeast')",message="zoneRedundancyMinZones must be set if and only if zoneRedundancyMode is AtLeast"
// +kubebuilder:validation:XValidation:rule="!has(self.zoneRedundancyMinZones) || self.zoneRedundancyMinZones <= (has(self.factor) ? self.factor : 3)",message="zoneRedundancyMinZones cannot exceed replication factor"
type ReplicationConfig struct {
	// Factor is the replication factor (1, 2, 3, 5, 7, etc.)
	// Must be the same on all nodes in the cluster
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=7
	// +kubebuilder:default=3
	Factor int `json:"factor"`

	// ConsistencyMode controls quorum behavior for read/write operations.
	//
	// Values:
	// - "consistent" (default): Require quorum for both reads and writes.
	//   Safest option, ensures strong consistency.
	// - "degraded": Allow reads from single node when quorum unavailable.
	//   May return stale data during network partitions.
	// - "dangerous": Allow reads AND writes without quorum.
	//   WARNING: May lose data during failures!
	// +kubebuilder:validation:Enum=consistent;degraded;dangerous
	// +kubebuilder:default="consistent"
	// +optional
	ConsistencyMode string `json:"consistencyMode,omitempty"`

	// ZoneRedundancyMode controls how data is distributed across zones.
	// "Maximum": spread replicas across as many zones as possible (default).
	// "AtLeast": require replicas in at least ZoneRedundancyMinZones zones.
	// +kubebuilder:validation:Enum=Maximum;AtLeast
	// +optional
	ZoneRedundancyMode string `json:"zoneRedundancyMode,omitempty"`

	// ZoneRedundancyMinZones is the minimum number of zones required.
	// Only valid when ZoneRedundancyMode is "AtLeast". Must not exceed the replication factor.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=7
	// +optional
	ZoneRedundancyMinZones *int `json:"zoneRedundancyMinZones,omitempty"`
}

// StorageConfig configures storage for metadata and data
type StorageConfig struct {
	// Metadata configures metadata storage
	// +optional
	Metadata *VolumeConfig `json:"metadata,omitempty"`

	// Data configures data block storage
	// +optional
	Data *VolumeConfig `json:"data,omitempty"`

	// RPCPublicAddr is the externally-routable rpc_public_addr advertised by
	// storage pods. Supports an `{ordinal}` placeholder for per-pod addresses.
	// Round-trips losslessly with v1beta2 spec.storage.rpcPublicAddr.
	// +optional
	RPCPublicAddr string `json:"rpcPublicAddr,omitempty"`

	// LayoutPolicy overrides the cluster layoutPolicy for the storage tier only
	// (Auto/Manual). Round-trips losslessly with v1beta2 spec.storage.layoutPolicy.
	// +optional
	LayoutPolicy string `json:"layoutPolicy,omitempty"`

	// MetadataSnapshotsDir specifies directory for metadata snapshots
	// +optional
	MetadataSnapshotsDir string `json:"metadataSnapshotsDir,omitempty"`

	// MetadataAutoSnapshotInterval enables automatic metadata snapshots.
	// Uses Garage duration format: "6h", "1d", "1w", etc.
	// +kubebuilder:validation:Pattern=`^(\d+(\.\d+)?\s*(ns|us|ms|s|m|h|d|w|M|y)\s*)+$`
	// +optional
	MetadataAutoSnapshotInterval string `json:"metadataAutoSnapshotInterval,omitempty"`

	// MetadataFsync enables fsync on metadata writes for this node.
	// +optional
	MetadataFsync bool `json:"metadataFsync"`

	// DataFsync enables fsync for data block writes
	// +optional
	DataFsync bool `json:"dataFsync"`

	// PVCRetentionPolicy controls whether PVCs are deleted when the StatefulSet is deleted or scaled down.
	// Requires Kubernetes 1.23+. If not specified, defaults to Retain for both policies.
	// +optional
	PVCRetentionPolicy *PVCRetentionPolicy `json:"pvcRetentionPolicy,omitempty"`

	// Env is a list of environment variables to set on the Garage container in
	// the storage tier. Garage config-path and RPC/Admin/metrics credential
	// variables are operator-reserved because drain safety and mesh identity rely
	// on the rendered config and pinned immutable Secrets.
	// +optional
	Env []corev1.EnvVar `json:"env,omitempty"`

	// EnvFrom is a list of sources to populate environment variables in the
	// Garage container for the storage tier. A source prefix must not be capable
	// of injecting an operator-reserved Garage variable.
	// +optional
	EnvFrom []corev1.EnvFromSource `json:"envFrom,omitempty"`
}

// StorageDrainUnverifiedPeersPolicy controls whether automatic drain may
// proceed when one or more current positive-capacity Garage processes are not
// managed by this GarageCluster's Kubernetes control plane.
type StorageDrainUnverifiedPeersPolicy string

const (
	// StorageDrainUnverifiedPeersBlock is the safe default. External GarageNodes,
	// foreign/federated roles, and roles whose process incarnation cannot be
	// mapped to a locally managed pod block automatic drain.
	StorageDrainUnverifiedPeersBlock StorageDrainUnverifiedPeersPolicy = "Block"
	// StorageDrainUnverifiedPeersAssumeConsistent is an explicit operator
	// attestation that every unverified Garage process is already running literal
	// consistencyMode=consistent and that topology mutations are serialized
	// across sites. It is not an online safety guarantee.
	StorageDrainUnverifiedPeersAssumeConsistent StorageDrainUnverifiedPeersPolicy = "AssumeConsistent"
)

// StorageDrainConfig configures layout-wide positive-capacity removal safety.
type StorageDrainConfig struct {
	// UnverifiedPeersPolicy defaults to Block. AssumeConsistent is required for
	// federated or externally managed processes and is a deliberate maintenance
	// assertion, not an online safety guarantee.
	// +kubebuilder:validation:Enum=Block;AssumeConsistent
	// +kubebuilder:default=Block
	// +optional
	UnverifiedPeersPolicy StorageDrainUnverifiedPeersPolicy `json:"unverifiedPeersPolicy,omitempty"`
}

// PVCRetentionPolicy controls PVC lifecycle for StatefulSet volumes.
// This maps to StatefulSet's persistentVolumeClaimRetentionPolicy field.
type PVCRetentionPolicy struct {
	// WhenDeleted specifies what happens to PVCs when the StatefulSet is deleted.
	// - "Retain" (default): PVCs are kept for manual cleanup or data recovery
	// - "Delete": PVCs are automatically deleted with the StatefulSet
	// +kubebuilder:validation:Enum=Retain;Delete
	// +kubebuilder:default="Retain"
	// +optional
	WhenDeleted string `json:"whenDeleted,omitempty"`

	// WhenScaled specifies what happens to PVCs when the StatefulSet is scaled down.
	// - "Retain" (default): PVCs are kept when scaling down (allows scale back up)
	// - "Delete": PVCs for removed replicas are deleted
	// +kubebuilder:validation:Enum=Retain;Delete
	// +kubebuilder:default="Retain"
	// +optional
	WhenScaled string `json:"whenScaled,omitempty"`
}

// VolumeType specifies the type of volume to use
// +kubebuilder:validation:Enum=PersistentVolumeClaim;EmptyDir
type VolumeType string

const (
	// VolumeTypePVC uses a PersistentVolumeClaim (default)
	VolumeTypePVC VolumeType = "PersistentVolumeClaim"
	// VolumeTypeEmptyDir uses an EmptyDir volume (ephemeral)
	VolumeTypeEmptyDir VolumeType = "EmptyDir"
)

// VolumeConfig configures a persistent volume
// +kubebuilder:validation:XValidation:rule="!has(self.volumeAttributesClassName) || !has(self.type) || self.type == 'PersistentVolumeClaim'",message="volumeAttributesClassName is only valid for PersistentVolumeClaim volumes"
type VolumeConfig struct {
	// Type specifies the volume type: PersistentVolumeClaim (default) or EmptyDir.
	// When EmptyDir, data is lost on pod restart - only use for testing.
	// +kubebuilder:default="PersistentVolumeClaim"
	// +optional
	Type VolumeType `json:"type,omitempty"`

	// Size of the volume.
	// - For PVC: storage request (defaults to 10Gi for metadata if not specified)
	// - For EmptyDir: optional sizeLimit (if omitted, uses available node resources)
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`

	// StorageClassName for the PVC. Only valid when Type=PersistentVolumeClaim.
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

	// AccessModes for the PVC. Only valid when Type=PersistentVolumeClaim.
	// +optional
	AccessModes []corev1.PersistentVolumeAccessMode `json:"accessModes,omitempty"`

	// Selector matches pre-provisioned PVs for newly created claims. Kubernetes
	// does not dynamically provision a PV when this is set. Only valid when
	// Type=PersistentVolumeClaim; StorageClassName must also match the target PV.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Labels to set on the PVC. Only valid when Type=PersistentVolumeClaim.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to set on the PVC. Only valid when Type=PersistentVolumeClaim.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// DataSourceRef is the opt-in restore source for every generated PVC of this
	// volume role. Setting it copies the same same-namespace, non-core group
	// populator onto each Auto ordinal of this role; the populator must map
	// target claim i to source-group member i. A core PVC or single-volume clone
	// is not a safe source. Metadata and data are independent roles: restore
	// identity by setting this on metadata, object blocks by setting it on data.
	// It is immutable after the GarageCluster is created.
	// +optional
	DataSourceRef *corev1.TypedObjectReference `json:"dataSourceRef,omitempty"`

	// VolumeClaimTemplateSpec is retained for API compatibility but is not
	// supported by operator-managed workloads. Admission rejects new or changed
	// values; an unchanged legacy value is tolerated only so it can be removed.
	// Arbitrary claim-template dataSource or volumeName settings can clone a
	// metadata node_key or bind multiple Garage identities to one disk. Use the
	// explicit PVC fields above, or pre-provision a PVC and reference it from an
	// ordinary GarageNode storage existingClaim.
	// Deprecated: use explicit PVC fields or GarageNode existingClaim.
	// +optional
	VolumeClaimTemplateSpec *corev1.PersistentVolumeClaimSpec `json:"volumeClaimTemplateSpec,omitempty"`

	// Paths configures multiple data directories for multi-disk setups.
	// Only valid for data volumes — webhook rejects this on metadata volumes.
	// Only valid when Type=PersistentVolumeClaim.
	// +optional
	Paths []DataPath `json:"paths,omitempty"`
}

// DataPathVolumeConfig is PVC config for a single data path.
// It mirrors VolumeConfig but omits the Paths field to avoid a
// recursive type reference that breaks controller-gen schema generation.
// +kubebuilder:validation:XValidation:rule="!has(self.volumeAttributesClassName) || !has(self.type) || self.type == 'PersistentVolumeClaim'",message="volumeAttributesClassName is only valid for PersistentVolumeClaim volumes"
type DataPathVolumeConfig struct {
	// Type specifies the volume type: PersistentVolumeClaim (default) or EmptyDir.
	// +kubebuilder:default="PersistentVolumeClaim"
	// +optional
	Type VolumeType `json:"type,omitempty"`

	// Size of the volume (storage request).
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`

	// StorageClassName for the PVC.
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

	// AccessModes for the PVC.
	// +optional
	AccessModes []corev1.PersistentVolumeAccessMode `json:"accessModes,omitempty"`

	// Selector matches pre-provisioned PVs for newly created claims. Kubernetes
	// does not dynamically provision a PV when this is set; StorageClassName must
	// also match the target PV.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Labels to set on the PVC.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to set on the PVC.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// DataSourceRef is the opt-in restore source for this data path's PVC across
	// every Auto ordinal. Same group-populator contract as VolumeConfig.dataSourceRef.
	// +optional
	DataSourceRef *corev1.TypedObjectReference `json:"dataSourceRef,omitempty"`

	// VolumeClaimTemplateSpec is retained for API compatibility but is not
	// supported by operator-managed workloads. Admission rejects new or changed
	// values; an unchanged legacy value is tolerated only so it can be removed.
	// Use the explicit PVC fields above, or pre-provision a PVC and reference it
	// from an ordinary GarageNode storage existingClaim.
	// Deprecated: use explicit PVC fields or GarageNode existingClaim.
	// +optional
	VolumeClaimTemplateSpec *corev1.PersistentVolumeClaimSpec `json:"volumeClaimTemplateSpec,omitempty"`
}

// DataPath specifies a data directory with capacity
type DataPath struct {
	// Path to the data directory
	// +required
	Path string `json:"path"`

	// Capacity of the drive (required unless readOnly)
	// +optional
	Capacity *resource.Quantity `json:"capacity,omitempty"`

	// ReadOnly marks directory as legacy read-only for migrations
	// +optional
	ReadOnly bool `json:"readOnly"`

	// Volume configuration if using PVC
	// +optional
	Volume *DataPathVolumeConfig `json:"volume,omitempty"`
}

// NetworkConfig configures RPC and networking
type NetworkConfig struct {
	// RPCBindPort is the port for inter-cluster RPC
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3901
	RPCBindPort int32 `json:"rpcBindPort,omitempty"`

	// RPCBindAddress is a custom wildcard TCP bind address for the RPC server.
	// Managed workloads accept "0.0.0.0:3901" or "[::]:3901" so the
	// generated Service can reach every Garage process.
	// If set, this overrides RPCBindPort.
	// +optional
	RPCBindAddress string `json:"rpcBindAddress,omitempty"`

	// RPCPublicAddr is the external address for other nodes to contact this node
	// +optional
	RPCPublicAddr string `json:"rpcPublicAddr,omitempty"`

	// RPCPublicAddrSubnet filters autodiscovered IPs to specific subnet
	// +optional
	RPCPublicAddrSubnet string `json:"rpcPublicAddrSubnet,omitempty"`

	// RPCBindOutgoing pre-binds outgoing sockets to same IP
	// +optional
	RPCBindOutgoing bool `json:"rpcBindOutgoing"`

	// RPCSecret is a reference to a secret containing the RPC secret
	// The secret must have a key 'rpc-secret' with a 32-byte hex-encoded value
	// +optional
	RPCSecretRef *corev1.SecretKeySelector `json:"rpcSecretRef,omitempty"`

	// RPCPingTimeout sets the RPC ping timeout (e.g. "10s", "500ms").
	// +optional
	RPCPingTimeout *metav1.Duration `json:"rpcPingTimeout,omitempty"`

	// RPCTimeout sets the RPC call timeout (e.g. "30s").
	// +optional
	RPCTimeout *metav1.Duration `json:"rpcTimeout,omitempty"`

	// BootstrapPeers lists initial peers for cluster formation.
	//
	// Format: "<node_public_key>@<ip_or_hostname>:<port>"
	//
	// Example:
	// - "563e1ac825ee3323aa441e72c26d1030d6d4414aeb3dd25287c531e7fc2bc95d@10.0.0.1:3901"
	// - "ec79480e0ce52ae26fd00c9da684e4fa56f77571b9b8560382f859930e63571d@garage-2.example.com:3901"
	// +optional
	BootstrapPeers []string `json:"bootstrapPeers,omitempty"`

	// Service configures operator-managed Kubernetes Services for the cluster
	// (API, gateway, headless, and public-endpoint RPC), including optional IP family fields
	// +optional
	Service *ServiceConfig `json:"service,omitempty"`
}

// ServiceMeta carries user-defined labels and annotations to apply to an operator-managed Service.
type ServiceMeta struct {
	// Labels to add to the service. Operator-managed labels take precedence on conflict.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to add to the service.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ServiceConfig configures operator-managed Kubernetes Services.
//
// ipFamilyPolicy and ipFamilies apply to every Service the operator reconciles
// for the GarageCluster: the primary API Service (<cr>), the ready-only API
// Service (<cr>-ready), the unified-tier gateway API Service (<cr>-gateway),
// the headless RPC Service (<cr>-headless, ClusterIP=None), and public-endpoint
// RPC Services (<cr>-rpc and per-node LoadBalancers). Unset leaves each
// Service's live IP-family fields unmanaged.
//
// +kubebuilder:validation:XValidation:rule="!has(self.ipFamilyPolicy) || self.ipFamilyPolicy != 'SingleStack' || !has(self.ipFamilies) || size(self.ipFamilies) <= 1",message="ipFamilies may list at most one family when ipFamilyPolicy is SingleStack"
// +kubebuilder:validation:XValidation:rule="!has(self.ipFamilies) || size(self.ipFamilies) < 2 || self.ipFamilies[0] != self.ipFamilies[1]",message="ipFamilies must not repeat the same family"
type ServiceConfig struct {
	// Type of service.
	// +kubebuilder:validation:Enum=ClusterIP;NodePort;LoadBalancer
	// +kubebuilder:default="ClusterIP"
	// +optional
	Type corev1.ServiceType `json:"type,omitempty"`

	ServiceMeta `json:",inline"`

	// LoadBalancerIP for LoadBalancer type.
	// +optional
	LoadBalancerIP string `json:"loadBalancerIP,omitempty"`

	// LoadBalancerSourceRanges for LoadBalancer type.
	// +optional
	LoadBalancerSourceRanges []string `json:"loadBalancerSourceRanges,omitempty"`

	// ExternalTrafficPolicy for LoadBalancer/NodePort.
	// +kubebuilder:validation:Enum=Cluster;Local
	// +optional
	ExternalTrafficPolicy corev1.ServiceExternalTrafficPolicy `json:"externalTrafficPolicy,omitempty"`

	// IPFamilyPolicy for every operator-managed Service. Unset keeps the
	// Kubernetes default (on create) or the last applied live value (on
	// update); set SingleStack to return to single-stack. Headless Services
	// (ClusterIP=None) still accept these fields for dual-stack EndpointSlices.
	// +kubebuilder:validation:Enum=SingleStack;PreferDualStack;RequireDualStack
	// +optional
	IPFamilyPolicy *corev1.IPFamilyPolicy `json:"ipFamilyPolicy,omitempty"`

	// IPFamilies for every operator-managed Service, primary family first.
	// Unset keeps the Kubernetes default (on create) or the last applied live
	// value (on update). The primary family is immutable on an existing
	// Service (enforced by the Kubernetes API server); a rejected update
	// surfaces as a reconcile error.
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=IPv4;IPv6
	// +listType=atomic
	// +optional
	IPFamilies []corev1.IPFamily `json:"ipFamilies,omitempty"`
}

// S3APIConfig configures the S3-compatible API
type S3APIConfig struct {
	// BindPort is the port to bind for S3 API
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3900
	BindPort int32 `json:"bindPort,omitempty"`

	// BindAddress is a custom wildcard TCP bind address for the S3 API.
	// Managed workloads accept "0.0.0.0:3900" or "[::]:3900" so the
	// generated Service and probes can reach every Garage process.
	// If set, this overrides BindPort.
	// +optional
	BindAddress string `json:"bindAddress,omitempty"`

	// Region is the AWS S3 region name to use
	// +kubebuilder:default="garage"
	Region string `json:"region"`

	// RootDomain is the root domain suffix for vhost-style S3 access.
	// When set, buckets can be accessed via <bucket-name>.<root-domain>.
	//
	// Examples:
	// - ".s3.garage.tld" -> Access bucket "mybucket" at "mybucket.s3.garage.tld"
	// - ".s3.example.com" -> Access bucket "data" at "data.s3.example.com"
	//
	// Note: Include the leading dot.
	// +optional
	RootDomain string `json:"rootDomain,omitempty"`

	// PublicEndpoint is the public S3 URL advertised in auto-generated client
	// configurations (Garage s3_api.public_endpoint). Must be a complete URL
	// with a scheme and host, for example "https://s3.example.com". There is no
	// default. Rendered only for Garage v2.5.0 and newer; older tagged images
	// skip the key and admission warns.
	// +optional
	PublicEndpoint string `json:"publicEndpoint,omitempty"`

	// PublicEndpointPathStyle, when set, selects path-style (true) or
	// virtual-hosted (false) URLs in those auto-generated S3 client
	// configurations (Garage s3_api.public_endpoint_path_style). Unset omits
	// the key so Garage applies its own default. Setting false requires
	// rootDomain; Garage v2.5.0+ will not start otherwise. Rendered only for
	// Garage v2.5.0 and newer; older tagged images skip the key and admission
	// warns.
	// +optional
	PublicEndpointPathStyle *bool `json:"publicEndpointPathStyle,omitempty"`
}

// K2VAPIConfig configures the K2V (key-value) API.
// Presence of this field enables K2V — omit to disable.
type K2VAPIConfig struct {
	// BindPort is the port to bind for K2V API
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3904
	BindPort int32 `json:"bindPort,omitempty"`

	// BindAddress is a custom wildcard TCP bind address for the K2V API.
	// If set, this overrides BindPort.
	// +optional
	BindAddress string `json:"bindAddress,omitempty"`

	// PublicEndpoint is the public K2V URL advertised in auto-generated client
	// configurations (Garage k2v_api.public_endpoint). Must be a complete URL
	// with a scheme and host, for example "https://k2v.example.com". There is
	// no default. Rendered only for Garage v2.5.0 and newer; older tagged
	// images skip the key and admission warns.
	// +optional
	PublicEndpoint string `json:"publicEndpoint,omitempty"`
}

// WebAPIConfig configures static website hosting.
// Website hosting is enabled by default. To disable, set webApi.enabled: false.
// If rootDomain is omitted, defaults to ".<name>.<namespace>.svc".
type WebAPIConfig struct {
	// Enabled controls whether the web endpoint is active.
	// Defaults to true. Set to false to disable.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Scheme is the URL scheme used when publishing bucket website URLs.
	// Set to https when TLS is terminated in front of the Garage Web API.
	// Defaults to http.
	// +kubebuilder:validation:Enum=http;https
	// +kubebuilder:default=http
	// +optional
	Scheme string `json:"scheme,omitempty"`

	// RootDomain is the root domain suffix for bucket website access.
	// Bucket websites are accessible via <bucket-name>.<root-domain>.
	// Defaults to ".<cluster-name>.<namespace>.svc" if not specified.
	//
	// Examples:
	// - ".web.garage.tld" -> Access bucket "site" website at "site.web.garage.tld"
	// - ".sites.example.com" -> Access bucket "blog" at "blog.sites.example.com"
	//
	// Note: Include the leading dot.
	// +optional
	RootDomain string `json:"rootDomain,omitempty"`

	// BindPort is the port to bind for web serving
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3902
	BindPort int32 `json:"bindPort,omitempty"`

	// BindAddress is a custom wildcard TCP bind address for the Web API.
	// If set, this overrides BindPort.
	// +optional
	BindAddress string `json:"bindAddress,omitempty"`

	// AddHostToMetrics adds the domain name to metrics labels for per-domain tracking.
	// +optional
	AddHostToMetrics bool `json:"addHostToMetrics"`
}

// AdminConfig configures the admin API and metrics.
// The admin port is always active — restrict access via NetworkPolicy if needed.
type AdminConfig struct {
	// BindPort is the port to bind for admin API. The effective Admin API TCP
	// port is immutable after the GarageCluster is created.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=3903
	BindPort int32 `json:"bindPort,omitempty"`

	// BindAddress is a custom wildcard TCP bind address for the Admin API.
	// Managed workloads accept "0.0.0.0:3903" or "[::]:3903". Unix sockets,
	// empty hosts, loopback, and specific hosts are rejected
	// because Services and direct Pod probes must reach every Garage process.
	// If set, its port overrides BindPort for all generated endpoints. The
	// effective Admin API TCP port is immutable after GarageCluster creation.
	// +optional
	BindAddress string `json:"bindAddress,omitempty"`

	// AdminTokenSecretRef references the secret the operator uses to authenticate
	// with Garage's Admin API. The operator reads this token to manage buckets, keys,
	// and layout on behalf of GarageBucket/GarageKey/GarageNode resources.
	// Required for gateway clusters that use connectTo — the operator needs admin API
	// access to issue ConnectNode commands. If omitted for storage clusters, layout
	// management and bucket/key reconciliation are unavailable.
	// Use GarageAdminToken to create tokens for external tooling; this field is
	// specifically for the operator's own access.
	// +optional
	AdminTokenSecretRef *corev1.SecretKeySelector `json:"adminTokenSecretRef,omitempty"`

	// MetricsTokenSecretRef references a secret containing a token that protects
	// the /metrics endpoint. Only used when metricsRequireToken is true.
	// +optional
	MetricsTokenSecretRef *corev1.SecretKeySelector `json:"metricsTokenSecretRef,omitempty"`

	// MetricsRequireToken requires Bearer token authentication for the /metrics endpoint.
	// When true, Prometheus scrape configs must include the token from metricsTokenSecretRef.
	// +optional
	MetricsRequireToken bool `json:"metricsRequireToken"`

	// TraceSink is the OpenTelemetry collector address for tracing
	// Example: "http://localhost:4317"
	// +optional
	TraceSink string `json:"traceSink,omitempty"`
	// WebUI exposes Garage's web admin UI (served on this Admin API port by
	// Garage v2.6.0 and newer) through a generated Ingress or HTTPRoute. It
	// controls exposure only; Garage always serves the UI on the admin port
	// and the operator cannot turn it off. Unset exposes nothing. Not
	// supported on management handles (spec.connectTo without storage or
	// gateway), which run no Garage workload.
	// +optional
	WebUI *WebUIConfig `json:"webUI,omitempty"`
}

// WebUIConfig declares how the operator exposes Garage's web admin UI outside
// the cluster. It controls exposure only: Garage v2.6.0 and newer (official
// images, built with the "webadmin" feature) always serve the UI on the Admin
// API port at /ui/, and the operator cannot turn that off. Without this field
// nothing is exposed; the UI stays reachable in-cluster through the <cluster>
// Service's admin port (status.endpoints.webUI.inCluster).
//
// The generated Ingress or HTTPRoute is named <cluster>-webui, lives in the
// cluster's namespace, is controller-owned by the GarageCluster, and routes
// the whole host (path prefix "/") to the <cluster> Service's admin port. The
// UI loads its assets from /ui/ and calls the Admin API at /v2/ on its own
// origin, so it must own the root of a dedicated host. Exposing the UI
// therefore also exposes the full Admin API and, unless
// spec.admin.metricsRequireToken is set, /metrics.
//
// Exactly one of ingress or gateway must be set.
// +kubebuilder:validation:XValidation:rule="has(self.ingress) != has(self.gateway)",message="exactly one of webUI.ingress or webUI.gateway must be set"
type WebUIConfig struct {
	// Hostname is the external hostname the UI is served on. Wildcards are
	// not supported.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$`
	// +required
	Hostname string `json:"hostname"`

	// Scheme is the URL scheme published in status.endpoints.webUI.external.
	// It does not configure TLS. When unset it is https if
	// ingress.tlsSecretName is set and http otherwise; set it to https when
	// TLS is terminated elsewhere (for example on the Gateway listener).
	// +kubebuilder:validation:Enum=http;https
	// +optional
	Scheme string `json:"scheme,omitempty"`

	// Ingress configures a generated Kubernetes Ingress. Mutually exclusive
	// with Gateway. Requires the operator's Ingress support (chart value
	// ingress.enabled); otherwise WebUIExposed is False with reason
	// IngressDisabled.
	// +optional
	Ingress *WebUIIngressConfig `json:"ingress,omitempty"`

	// Gateway configures a generated Gateway API HTTPRoute. Mutually exclusive
	// with Ingress. Requires the Gateway API CRDs and the operator's Gateway API
	// support (chart value gatewayAPI.enabled); otherwise WebUIExposed is False with
	// reason GatewayAPIUnavailable.
	// +optional
	Gateway *WebUIGatewayConfig `json:"gateway,omitempty"`
}

// WebUIIngressConfig configures the Ingress generated for the web admin UI.
// It has the same shape as GarageBucket's websiteExposure.ingress.
type WebUIIngressConfig struct {
	// IngressClassName is the ingress class the Ingress must match
	// (spec.ingressClassName). When empty, the Ingress is left without a
	// class so the cluster's default ingress controller picks it up.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	IngressClassName string `json:"ingressClassName,omitempty"`

	// TLSSecretName is the name of a TLS Secret in the cluster's namespace,
	// attached to the Ingress (spec.tls) for the hostname. The Secret must
	// already exist (or be issued by cert-manager from an annotation); the
	// operator does not provision certificates.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	TLSSecretName string `json:"tlsSecretName,omitempty"`

	// Labels to add to the Ingress. Operator-managed labels take precedence
	// on conflict.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to add to the Ingress (for example cert-manager or
	// ingress-controller annotations).
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// WebUIGatewayConfig configures the Gateway API HTTPRoute generated for the
// web admin UI. It has the same shape as GarageBucket's
// websiteExposure.gateway.
type WebUIGatewayConfig struct {
	// ParentRefs are passed through verbatim to the HTTPRoute's
	// spec.parentRefs (Gateway names, optional sectionName, and optional
	// cross-namespace references). A parentRef without a namespace refers to
	// the cluster's namespace. At least one is required.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +required
	ParentRefs []gatewayv1.ParentReference `json:"parentRefs"`

	// Labels to add to the HTTPRoute. Operator-managed labels take precedence
	// on conflict.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to add to the HTTPRoute.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// WebUIEndpoints reports where the web admin UI can be reached.
type WebUIEndpoints struct {
	// InCluster is the UI URL through the <cluster> Service's admin port,
	// always published for operator-managed clusters. Garage serves the UI
	// there only when it was built with the "webadmin" feature (official
	// images v2.6.0 and newer); see the WebUIAvailable condition.
	// +optional
	InCluster string `json:"inCluster,omitempty"`

	// External is the UI URL on spec.admin.webUI.hostname, published once
	// the generated Ingress or HTTPRoute is in place (WebUIExposed=True).
	// +optional
	External string `json:"external,omitempty"`
}

// DatabaseConfig configures the metadata database
type DatabaseConfig struct {
	// Engine specifies the database engine to use
	// +kubebuilder:validation:Enum=lmdb;sqlite;fjall
	// +kubebuilder:default="lmdb"
	// +optional
	Engine string `json:"engine,omitempty"`

	// LMDBMapSize is the virtual memory region size for LMDB
	// +optional
	LMDBMapSize *resource.Quantity `json:"lmdbMapSize,omitempty"`

	// FjallBlockCacheSize is the block cache size for Fjall
	// +optional
	FjallBlockCacheSize *resource.Quantity `json:"fjallBlockCacheSize,omitempty"`
}

// BlockConfig configures block storage settings
type BlockConfig struct {
	// Size is the size of data blocks (default: 1M)
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`

	// RAMBufferMax is the maximum RAM for buffering blocks
	// +optional
	RAMBufferMax *resource.Quantity `json:"ramBufferMax,omitempty"`

	// MaxConcurrentReads is the maximum simultaneous block file reads
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxConcurrentReads *int `json:"maxConcurrentReads,omitempty"`

	// MaxConcurrentWritesPerRequest is the maximum parallel block writes per PUT request.
	// Higher values improve throughput but increase memory usage.
	// Default: 3. Recommended: 10-30 for NVMe, 3-10 for HDD.
	// Added in Garage v2.2.0.
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxConcurrentWritesPerRequest *int `json:"maxConcurrentWritesPerRequest,omitempty"`

	// CompressionLevel is the zstd compression level
	// 1-19: standard, 20-22: ultra, -1 to -99: fast, "none": disabled
	// +kubebuilder:validation:Pattern=`^(none|0|-?[1-9][0-9]*)$`
	// +optional
	CompressionLevel *string `json:"compressionLevel,omitempty"`

	// DisableScrub disables automatic monthly data directory scrub
	// +optional
	DisableScrub bool `json:"disableScrub"`

	// UseLocalTZ runs lifecycle worker at midnight in local timezone
	// +optional
	UseLocalTZ bool `json:"useLocalTZ"`
}

// DiscoveryConfig configures peer discovery mechanisms
type DiscoveryConfig struct {
	// Kubernetes configures Kubernetes-based peer discovery
	// +optional
	Kubernetes *KubernetesDiscoveryConfig `json:"kubernetes,omitempty"`

	// Consul configures Consul-based peer discovery
	// +optional
	Consul *ConsulDiscoveryConfig `json:"consul,omitempty"`
}

// KubernetesDiscoveryConfig configures Kubernetes peer discovery
type KubernetesDiscoveryConfig struct {
	// Enabled enables Kubernetes-based discovery
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Namespace for Garage custom resources
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// ServiceName label to filter custom resources
	// +optional
	ServiceName string `json:"serviceName,omitempty"`

	// SkipCRD skips automatic CRD creation/patching
	// +optional
	SkipCRD bool `json:"skipCRD"`
}

// ConsulDiscoveryConfig configures Consul peer discovery
// +kubebuilder:validation:XValidation:rule="has(self.clientCertSecretRef) == has(self.clientKeySecretRef)",message="clientCertSecretRef and clientKeySecretRef must be configured together"
// +kubebuilder:validation:XValidation:rule="!has(self.clientCertSecretRef) || !has(self.api) || self.api != 'agent'",message="clientCertSecretRef is supported only with api: catalog"
type ConsulDiscoveryConfig struct {
	// Enabled enables Consul-based discovery
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// API specifies the service registration API ("catalog" or "agent")
	// +kubebuilder:validation:Enum=catalog;agent
	// +kubebuilder:default="catalog"
	// +optional
	API string `json:"api,omitempty"`

	// HTTPAddr is the full HTTP(S) address of Consul server
	// +optional
	HTTPAddr string `json:"httpAddr,omitempty"`

	// ServiceName for Garage RPC port registration
	// +optional
	ServiceName string `json:"serviceName,omitempty"`

	// CACert is the CA certificate for TLS connection
	// +optional
	CACert string `json:"caCert,omitempty"`

	// CACertSecretRef references a secret containing the CA certificate
	// +optional
	CACertSecretRef *corev1.SecretKeySelector `json:"caCertSecretRef,omitempty"`

	// ClientCertSecretRef references a secret containing client TLS cert
	// +optional
	ClientCertSecretRef *corev1.SecretKeySelector `json:"clientCertSecretRef,omitempty"`

	// ClientKeySecretRef references a secret containing client TLS key
	// +optional
	ClientKeySecretRef *corev1.SecretKeySelector `json:"clientKeySecretRef,omitempty"`

	// TokenSecretRef references a secret containing the bearer token
	// +optional
	TokenSecretRef *corev1.SecretKeySelector `json:"tokenSecretRef,omitempty"`

	// TLSSkipVerify skips TLS hostname verification
	// +optional
	TLSSkipVerify bool `json:"tlsSkipVerify"`

	// Tags are additional service tags
	// +optional
	Tags []string `json:"tags,omitempty"`

	// Meta is service metadata key-value pairs
	// +optional
	Meta map[string]string `json:"meta,omitempty"`

	// Datacenters for WAN federation
	// +optional
	Datacenters []string `json:"datacenters,omitempty"`
}

// SecurityConfig configures security settings
type SecurityConfig struct {
	// AllowInsecureSecretPermissions bypasses Garage's check that secret files
	// (RPC secret, admin token) are not world-readable on disk.
	// Only enable if your container security model handles file permissions externally.
	// Enabling this weakens the defense-in-depth for credential exposure.
	// +optional
	AllowInsecureSecretPermissions bool `json:"allowInsecureSecretPermissions"`

	// AllowPunycode allows punycode in bucket names
	// +optional
	AllowPunycode bool `json:"allowPunycode"`

	// TLS configures TLS settings
	// +optional
	TLS *TLSConfig `json:"tls,omitempty"`
}

// TLSConfig is retained for API compatibility but rejected by admission because
// Garage removed rpc_tls. Use a transparent tunnel or service mesh instead.
//
// IMPORTANT LIMITATION: Garage does NOT natively support TLS termination for its APIs
// (S3, K2V, Web, Admin). TLS settings here only apply to RPC communication between
// Garage nodes for internal replication and cluster coordination.
//
// For TLS on the S3/Admin APIs, use one of these approaches:
// - Service mesh (Istio, Linkerd) with mTLS
// - External load balancer with TLS termination
// - Sidecar proxy (nginx, envoy) in the pod
type TLSConfig struct {
	// Enabled enables TLS for inter-node RPC communication.
	// NOTE: This does NOT enable TLS for S3/Admin APIs - use a service mesh or load balancer for that.
	// +optional
	Enabled bool `json:"enabled"`

	// CertSecretRef references a secret containing the TLS certificate for RPC
	// +optional
	CertSecretRef *corev1.SecretKeySelector `json:"certSecretRef,omitempty"`

	// KeySecretRef references a secret containing the TLS private key for RPC
	// +optional
	KeySecretRef *corev1.SecretKeySelector `json:"keySecretRef,omitempty"`

	// CASecretRef references a secret containing the CA certificate for verifying peer nodes
	// +optional
	CASecretRef *corev1.SecretKeySelector `json:"caSecretRef,omitempty"`
}

// LoggingConfig configures logging behavior for Garage nodes
type LoggingConfig struct {
	// Level sets the log level using RUST_LOG format.
	//
	// Examples:
	// - "info": Default info level for all components
	// - "debug": Debug level for all components
	// - "garage=debug": Debug only for garage module
	// - "garage=debug,netapp=info": Fine-grained per-component levels
	// - "garage=trace,netapp=debug,rusoto=warn": Multiple components
	//
	// See https://docs.rs/env_logger for full syntax.
	// +optional
	Level string `json:"level,omitempty"`

	// Syslog enables logging to syslog (requires Garage built with syslog feature)
	// +optional
	Syslog bool `json:"syslog"`

	// Journald enables logging to systemd journald (requires Garage built with journald feature)
	// +optional
	Journald bool `json:"journald"`
}

// PublicEndpointConfig defines how this cluster's nodes are exposed to remote clusters
// for RPC communication. Choose the type based on your infrastructure:
//
//   - LoadBalancer: cloud-managed RPC LoadBalancer; optionally one per node
//   - NodePort: map each pod to a K8s node port (cheaper, requires stable node IPs)
//   - ExternalIP: explicit pod→IP mapping (bare-metal or custom routing)
//   - Headless: rely on DNS headless service (requires each node to be DNS-resolvable)
type PublicEndpointConfig struct {
	// Type specifies how nodes are exposed to remote clusters for RPC
	// +kubebuilder:validation:Enum=LoadBalancer;NodePort;ExternalIP;Headless
	// +required
	Type string `json:"type"`

	// LoadBalancer configuration
	// +optional
	LoadBalancer *LoadBalancerEndpointConfig `json:"loadBalancer,omitempty"`

	// NodePort configuration
	// +optional
	NodePort *NodePortEndpointConfig `json:"nodePort,omitempty"`

	// ExternalIP is retained for API compatibility but is not supported.
	// Setting it is rejected because the operator does not consume the explicit
	// address mapping or template.
	// +optional
	ExternalIP *ExternalIPEndpointConfig `json:"externalIP,omitempty"`
}

// LoadBalancerEndpointConfig for LoadBalancer exposure
type LoadBalancerEndpointConfig struct {
	ServiceMeta `json:",inline"`

	// PerNode creates a separate LoadBalancer service per GarageCluster pod instead
	// of one shared LoadBalancer service. In auto-layout GarageCluster mode, those
	// services are used for operator-driven reverse ConnectClusterNodes calls; the
	// pods still share one Garage ConfigMap, so distinct per-pod rpc_public_addr
	// values are not written into Garage config. Use Manual layout with GarageNode
	// resources when each node also needs its own advertised rpc_public_addr.
	// +optional
	PerNode bool `json:"perNode"`
}

// NodePortEndpointConfig for NodePort exposure
type NodePortEndpointConfig struct {
	ServiceMeta `json:",inline"`

	// ExternalAddresses are the externally-reachable IPs or hostnames of the Kubernetes nodes.
	// The operator maps Garage pod N to ExternalAddresses[N % len(ExternalAddresses)],
	// so the order should be stable. Must have at least one entry.
	// +required
	ExternalAddresses []string `json:"externalAddresses"`

	// BasePort is the starting NodePort; Garage pod N is exposed on BasePort+N.
	// If omitted, the controller allocates starting from the RPC port base (30901).
	// +kubebuilder:validation:Minimum=30000
	// +kubebuilder:validation:Maximum=32767
	// +optional
	BasePort int32 `json:"basePort,omitempty"`
}

// ExternalIPEndpointConfig is retained for API compatibility but is unsupported.
type ExternalIPEndpointConfig struct {
	// Addresses is retained for API compatibility but is unsupported.
	// +optional
	Addresses map[string]string `json:"addresses,omitempty"`

	// AddressTemplate is retained for API compatibility but is unsupported.
	// +optional
	AddressTemplate string `json:"addressTemplate,omitempty"`
}

// RemoteClusterConfig defines a Garage cluster in another Kubernetes cluster
type RemoteClusterConfig struct {
	// Name is a friendly name for this remote cluster
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`

	// Zone is the zone name for nodes in this remote cluster
	// +kubebuilder:validation:MinLength=1
	// +required
	Zone string `json:"zone"`

	// Connection defines how to connect to this remote cluster
	// +required
	Connection RemoteClusterConnection `json:"connection"`

	// DefaultCapacity is retained for API compatibility but is not supported.
	// Remote role capacity is copied from the source cluster's committed or
	// staged layout and cannot be overridden by the importing cluster.
	// +optional
	DefaultCapacity *resource.Quantity `json:"defaultCapacity,omitempty"`
}

// RemoteClusterConnection defines how to connect to a remote cluster
type RemoteClusterConnection struct {
	// AdminAPIEndpoint is the admin API endpoint of the remote cluster
	// This should be a reachable HTTP/HTTPS URL (e.g., via Tailscale, LoadBalancer, or port-forward)
	// Example: "http://garage-remote.tailscale:3903"
	// +kubebuilder:validation:MinLength=1
	// +required
	AdminAPIEndpoint string `json:"adminApiEndpoint"`

	// AdminTokenSecretRef references the admin token for the remote cluster's API
	// If not specified, uses the local cluster's admin token (for shared-token setups)
	// +optional
	AdminTokenSecretRef *corev1.SecretKeySelector `json:"adminTokenSecretRef,omitempty"`

	// GatewayRPCEndpointTemplate is a hostname:port template used by federation
	// to connect to remote gateway pods individually. The literal `{ordinal}`
	// is replaced with each remote gateway pod's ordinal (0, 1, ...).
	// Example: "ottawa-garage-gw-{ordinal}.keiretsu.ts.net:3901"
	// +optional
	GatewayRPCEndpointTemplate string `json:"gatewayRpcEndpointTemplate,omitempty"`

	// StorageRPCEndpointTemplate is a hostname:port template used by federation
	// to connect to remote storage pods individually, mirroring
	// GatewayRPCEndpointTemplate. The literal `{ordinal}` is replaced with each
	// remote storage pod's ordinal (0, 1, ...).
	//
	// Example: "ottawa-storage-{ordinal}.keiretsu.ts.net:3901"
	// +optional
	StorageRPCEndpointTemplate string `json:"storageRpcEndpointTemplate,omitempty"`
}

// ConnectToConfig specifies how a gateway cluster connects to a storage cluster.
//
// Common patterns:
//
//	# Same namespace — simplest, operator resolves everything automatically
//	clusterRef:
//	  name: garage-storage
//
//	# Cross-namespace or external cluster — provide credentials explicitly
//	rpcSecretRef:
//	  name: garage-rpc-secret
//	  key: rpc-secret
//	bootstrapPeers:
//	  - "abc123...@storage.example.com:3901"
//	adminApiEndpoint: "http://garage-storage.other-ns:3903"
//	adminTokenSecretRef:
//	  name: garage-admin-token
//	  key: admin-token
type ConnectToConfig struct {
	// ClusterRef references a GarageCluster in the same namespace.
	// When set, the operator automatically reads the RPC secret and admin token from
	// the referenced cluster — no need to set rpcSecretRef or adminTokenSecretRef.
	// +optional
	ClusterRef *ClusterReference `json:"clusterRef,omitempty"`

	// RPCSecretRef references a secret containing the shared RPC secret.
	// Required when clusterRef is not set or references a different namespace.
	// The secret must have a key with a 32-byte hex-encoded value.
	// +optional
	RPCSecretRef *corev1.SecretKeySelector `json:"rpcSecretRef,omitempty"`

	// BootstrapPeers are initial peers for cluster formation.
	// Required when clusterRef is not set (the operator can't auto-discover peers).
	// Format: "<64-hex-node-id>@<ip_or_hostname>:<port>"
	// +optional
	BootstrapPeers []string `json:"bootstrapPeers,omitempty"`

	// AdminAPIEndpoint is the storage cluster's Admin API URL.
	// Used by the operator to discover nodes and register this gateway's pods.
	// Required when clusterRef is not set or is in a different namespace.
	// Example: "http://garage-storage.other-namespace:3903"
	// +optional
	AdminAPIEndpoint string `json:"adminApiEndpoint,omitempty"`

	// AdminTokenSecretRef references the storage cluster's admin token.
	// Required when adminApiEndpoint is set and the storage cluster requires auth.
	// If clusterRef is in the same namespace, the operator reads the token automatically.
	// +optional
	AdminTokenSecretRef *corev1.SecretKeySelector `json:"adminTokenSecretRef,omitempty"`
}

// LayoutSiteRole is the part this site plays in Garage layout changes.
// +kubebuilder:validation:Enum=Writer;Follower
type LayoutSiteRole string

const (
	// LayoutSiteRoleWriter may stage, apply, revert and otherwise change the
	// shared Garage layout. It is the behavior of an unset siteRole.
	LayoutSiteRoleWriter LayoutSiteRole = "Writer"
	// LayoutSiteRoleFollower never changes the shared Garage layout.
	LayoutSiteRoleFollower LayoutSiteRole = "Follower"
)

// LayoutManagementConfig controls cluster layout management
type LayoutManagementConfig struct {
	// AutoApply automatically applies staged layout changes
	// +optional
	AutoApply bool `json:"autoApply"`

	// MinNodesHealthy is the minimum healthy nodes required before applying layout changes.
	//
	// Deprecated: MinNodesHealthy is currently a no-op and is ignored by the
	// controller; it will be removed in the next API version.
	// +kubebuilder:validation:Minimum=0
	// +optional
	MinNodesHealthy int `json:"minNodesHealthy,omitempty"`

	// Drain is the layout-wide positive-capacity removal policy. It mirrors the
	// v1beta2 hub so conversion preserves external/federated assertions even on
	// connection-only management handles.
	// +optional
	Drain *StorageDrainConfig `json:"drain,omitempty"`

	// SiteRole selects whether this GarageCluster may change the shared Garage
	// layout. Absent is equivalent to Writer, the behavior of every release
	// before this field existed. A Follower never stages, applies, reverts,
	// or removes roles; it only reconciles its own workloads and reports
	// status. Exactly one site in a federation should be the Writer.
	// +optional
	SiteRole LayoutSiteRole `json:"siteRole,omitempty"`

	// RedundancyVerification configures the FullyReplicated proof (#474).
	// +optional
	RedundancyVerification *RedundancyVerificationConfig `json:"redundancyVerification,omitempty"`
}

// RedundancyVerificationConfig configures when the operator proves full
// redundancy on its own. A proof always runs when the
// garage.rajsingh.info/verify-redundancy annotation gets a new value.
type RedundancyVerificationConfig struct {
	// OnTopologyChange starts a blocks-only proof, one local storage node at
	// a time, when the storage nodes, zones or capacities of the layout change
	// after the operator recorded its baseline. Off by default: proofs then
	// run only from the annotation. Ignored on a Follower site.
	// +optional
	OnTopologyChange bool `json:"onTopologyChange,omitempty"`
}

// LayoutWriterStatus reports this site's effective layout role.
type LayoutWriterStatus struct {
	// Role is the role the controller is currently enforcing.
	// +kubebuilder:validation:Enum=Writer;Follower
	Role LayoutSiteRole `json:"role"`
}

// StorageRolloutStatus records the exact managed pod handoff currently owned
// by the GarageCluster controller. It is status-only transaction state shared
// with the v1beta2 hub during API conversion.
type StorageRolloutStatus struct {
	// +optional
	GarageNodeName string `json:"garageNodeName,omitempty"`
	// +optional
	NodeLocalPoolName string `json:"nodeLocalPoolName,omitempty"`
	// +optional
	KubernetesNodeName string `json:"kubernetesNodeName,omitempty"`
	GarageNodeUID      string `json:"garageNodeUid"`
	GarageNodeID       string `json:"garageNodeId"`
	WorkloadUID        string `json:"workloadUid"`
	// Recovery fails closed before a 33rd retired controller incarnation so the
	// exact old-Pod exclusion set remains bounded in the conversion transport.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	RetiredWorkloadUIDs []string `json:"retiredWorkloadUids,omitempty"`
	// +optional
	PersistentVolumeClaims []StorageRolloutPersistentVolumeClaimStatus `json:"persistentVolumeClaims,omitempty"`
	// +optional
	StatefulSetWorkloadRecreationSafe bool `json:"statefulSetWorkloadRecreationSafe,omitempty"`
	// +optional
	KubernetesNodeUID string `json:"kubernetesNodeUid,omitempty"`
	// +optional
	WorkloadFenced     bool   `json:"workloadFenced,omitempty"`
	PreviousPodUID     string `json:"previousPodUid"`
	DesiredPodSpecHash string `json:"desiredPodSpecHash"`
	DesiredConfigHash  string `json:"desiredConfigHash"`
	// +optional
	ClusterGeneration int64 `json:"clusterGeneration,omitempty"`
	// +optional
	GarageNodeGeneration int64 `json:"garageNodeGeneration,omitempty"`
	// +optional
	RecoveryRequest string `json:"recoveryRequest,omitempty"`
	// +optional
	RecoveryPodName string `json:"recoveryPodName,omitempty"`
	// +optional
	RecoveryPodUID string `json:"recoveryPodUid,omitempty"`
}

// StorageRolloutPersistentVolumeClaimStatus mirrors the hub's exact
// StatefulSet storage-identity boundary during conversion.
type StorageRolloutPersistentVolumeClaimStatus struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// StorageDrainActorStatus identifies the exact object authorized to advance a
// cluster-wide storage-drain transaction.
type StorageDrainActorStatus struct {
	APIVersion string `json:"apiVersion"`
	// +kubebuilder:validation:Enum=GarageCluster;GarageNode
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// StorageDrainStatus is controller-owned, cluster-wide data-safety evidence
// used before a positive-capacity Garage process is stopped. Settled history is
// a quorum-safe all-registered-table barrier only in literal consistent mode;
// degraded and dangerous modes are unsupported for automatic drain. It mirrors
// the v1beta2 hub so conversion preserves an in-flight transaction.
type StorageDrainStatus struct {
	Actor                 StorageDrainActorStatus `json:"actor"`
	TransactionID         string                  `json:"transactionId"`
	TargetHash            string                  `json:"targetHash"`
	StartedAt             metav1.Time             `json:"startedAt"`
	RoleRemovalNodeIDs    []string                `json:"roleRemovalNodeIds"`
	RemovedStorageNodeIDs []string                `json:"removedStorageNodeIds"`
	// +optional
	UnavailableSourceNodeIDs []string `json:"unavailableSourceNodeIds,omitempty"`
	LayoutVersion            uint64   `json:"layoutVersion"`
	// +optional
	VerificationNodeIDs []string `json:"verificationNodeIds,omitempty"`
	// +optional
	ManagedPodUIDs map[string]string `json:"managedPodUids,omitempty"`
	// +optional
	RepairBaselines map[string]uint64 `json:"repairBaselines,omitempty"`
	// +optional
	RepairWorkerIDs map[string]uint64 `json:"repairWorkerIds,omitempty"`
	// +optional
	ResyncErrorBaselines map[string]uint64 `json:"resyncErrorBaselines,omitempty"`
	QueueLength          uint64            `json:"queueLength"`
	ErrorCount           uint64            `json:"errorCount"`
	RequiresEmptyQueue   bool              `json:"requiresEmptyQueue"`
	// +optional
	QuietSince *metav1.Time `json:"quietSince,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
}

// GarageClusterStatus defines the observed state of GarageCluster
type GarageClusterStatus struct {
	// Phase represents the current phase of the cluster
	// +kubebuilder:validation:Enum=Pending;Creating;Running;Ready;Degraded;Updating;Deleting;Failed;Unknown
	// +optional
	Phase string `json:"phase,omitempty"`

	// Replicas is the total number of Garage pods targeted by this cluster
	Replicas int32 `json:"replicas"`

	// Selector is the serialized label selector for pods managed by this cluster.
	// This is the aggregate cluster selector and is not used by the scale
	// subresource.
	Selector string `json:"selector"`

	// ScaleReplicas is the actual number of non-terminating Pods selected by
	// ScaleSelector. For a storage view this includes only the default
	// StatefulSet/PVC group and excludes node-local pools and gateways. For a
	// v1beta1 edge-gateway view it includes the gateway Pods.
	// +optional
	ScaleReplicas int32 `json:"scaleReplicas,omitempty"`

	// ScaleSelector is the serialized exact Pod selector paired with
	// ScaleReplicas by the scale subresource. It is deliberately narrower than
	// Selector so hidden v1beta2 node-local pools or unified gateways do not
	// contaminate v1beta1 scale status.
	// +optional
	ScaleSelector string `json:"scaleSelector,omitempty"`

	// ClusterID is the unique identifier of the Garage cluster
	// +optional
	ClusterID string `json:"clusterId,omitempty"`

	// BuildInfo contains Garage build information
	// +optional
	BuildInfo *GarageBuildInfo `json:"buildInfo,omitempty"`

	// ReadyReplicas is the number of ready Garage pods
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`

	// Nodes contains status information for each node
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	Nodes []NodeStatus `json:"nodes,omitempty"`

	// LayoutVersion is the current layout version
	// +optional
	LayoutVersion int64 `json:"layoutVersion,omitempty"`

	// StagedLayoutVersion is the staged layout version pending application
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	StagedLayoutVersion *int64 `json:"stagedLayoutVersion,omitempty"`

	// StagedRoles is the number of roles in the staged layout
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	StagedRoles int32 `json:"stagedRoles,omitempty"`

	// LayoutPreview shows what would change if staged layout is applied
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	LayoutPreview *LayoutPreviewStatus `json:"layoutPreview,omitempty"`

	// Health contains cluster health information
	// +optional
	Health *ClusterHealth `json:"health,omitempty"`

	// StorageStats contains cluster-wide storage statistics
	// +optional
	StorageStats *ClusterStorageStats `json:"storageStats,omitempty"`

	// ActiveRepairs contains currently running repair operations
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	ActiveRepairs []RepairStatus `json:"activeRepairs,omitempty"`

	// WorkerCount is the total number of background workers
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	WorkerCount int32 `json:"workerCount,omitempty"`

	// WorkersFailed is the number of failed workers
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	WorkersFailed int32 `json:"workersFailed,omitempty"`

	// Workers contains detailed information about background workers
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	Workers *WorkersStatus `json:"workers,omitempty"`

	// LayoutHistory contains layout version history
	// +optional
	LayoutHistory *LayoutHistoryStatus `json:"layoutHistory,omitempty"`

	// BlockErrors is the count of blocks with sync errors across all nodes:
	// the largest per-node count reported by the block resync workers, a
	// lower bound when more than one node reports errors. Block hashes
	// (blockErrorDetails.topErrors) are listed only while a requested
	// verify-redundancy proof runs and the set has at most 4096 records;
	// the count is then the exact number of distinct blocks.
	// Absent means not observed (Admin API unreachable, or a node that can
	// hold blocks did not answer; silent capacityless gateways are ignored).
	// 0 means observed with no errors.
	// +optional
	BlockErrors *int32 `json:"blockErrors,omitempty"`

	// BlockErrorDetails provides detailed information about block errors
	// +optional
	BlockErrorDetails *BlockErrorsStatus `json:"blockErrorDetails,omitempty"`

	// ResyncQueueLength is the total block resync queue depth across all nodes.
	// Absent means not observed (Admin API unreachable, or a node that can
	// hold blocks did not answer; silent capacityless gateways are ignored).
	// 0 means observed and drained.
	// +optional
	ResyncQueueLength *int64 `json:"resyncQueueLength,omitempty"`

	// StorageDrain records the single cluster-wide positive-capacity removal and
	// block-migration proof.
	// +optional
	StorageDrain *StorageDrainStatus `json:"storageDrain,omitempty"`

	// AutoModePVCHandoffs mirrors the hub version's controller-owned retained
	// PVC identity handoffs so conversion cannot erase an in-flight replacement.
	// +optional
	// +listType=map
	// +listMapKey=pvcName
	AutoModePVCHandoffs []AutoModePVCHandoffStatus `json:"autoModePvcHandoffs,omitempty"`

	// FactorMigration is mirrored from the storage version so v1beta1 status
	// conversion and delete admission cannot erase or overlook an in-flight
	// replication-factor migration.
	// +optional
	FactorMigration *FactorMigrationStatus `json:"factorMigration,omitempty"`

	// ScrubStatus contains the status of data scrub operations
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	ScrubStatus *ScrubStatus `json:"scrubStatus,omitempty"`

	// LifecycleStatus contains the status of bucket lifecycle operations
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	LifecycleStatus *LifecycleStatus `json:"lifecycleStatus,omitempty"`

	// LastOperation records the result of the most recently triggered operational annotation
	// (trigger-snapshot, trigger-repair, scrub-command)
	// +optional
	LastOperation *LastOperationStatus `json:"lastOperation,omitempty"`

	// Endpoints contains service endpoints
	// +optional
	Endpoints *ClusterEndpoints `json:"endpoints,omitempty"`

	// RemoteClusters contains status of remote clusters in the federation
	// +optional
	RemoteClusters []RemoteClusterStatus `json:"remoteClusters,omitempty"`

	// TotalNodes is the total nodes across all clusters (local + remote)
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	TotalNodes int `json:"totalNodes,omitempty"`

	// DrainingNodes is the count of nodes that are draining data from an older layout version.
	// These nodes had a storage role in a previous layout and are migrating data to other nodes.
	// A non-zero value indicates a layout transition is in progress.
	// +optional
	DrainingNodes int `json:"drainingNodes,omitempty"`

	// StorageRollout is controller-owned durable state for the single managed
	// pod handoff currently in progress.
	// +optional
	StorageRollout *StorageRolloutStatus `json:"storageRollout,omitempty"`

	// LayoutWriter reports the layout role the controller is currently
	// enforcing for this site. Nil until the controller first records it.
	// +optional
	LayoutWriter *LayoutWriterStatus `json:"layoutWriter,omitempty"`

	// Redundancy reports block-resync progress and the last full-redundancy
	// proof. Absent on clusters without a storage tier, on connectTo clusters,
	// and until the controller first observes Garage.
	// +optional
	Redundancy *RedundancyStatus `json:"redundancy,omitempty"`

	// ObservedGeneration is the last observed generation
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions represent the current state of the cluster
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AutoModePVCHandoffStatus mirrors the v1beta2 retained Auto-mode PVC handoff
// for lossless status conversion.
type AutoModePVCHandoffStatus struct {
	SlotName                   string `json:"slotName"`
	PVCName                    string `json:"pvcName"`
	PVCUID                     string `json:"pvcUid"`
	PreviousGarageNodeUID      string `json:"previousGarageNodeUid"`
	ReplacementReservationHash string `json:"replacementReservationHash,omitempty"`
	ReplacementGarageNodeUID   string `json:"replacementGarageNodeUid,omitempty"`
}

// FactorMigrationStatus mirrors the v1beta2 coordinated replication-factor
// migration transaction for lossless conversion and admission safety.
type FactorMigrationStatus struct {
	// +kubebuilder:validation:Enum=Validating;ScalingDown;Purging;Verifying;RebuildingLayout;Converging;Completed;Failed
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	FromFactor int `json:"fromFactor,omitempty"`
	// +optional
	ToFactor int `json:"toFactor,omitempty"`
	// +optional
	Force bool `json:"force,omitempty"`
	// +optional
	PurgeID string `json:"purgeId,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// +optional
	PhaseStartedAt *metav1.Time `json:"phaseStartedAt,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
}

// WorkersStatus contains detailed information about background workers
type WorkersStatus struct {
	// Total is the total number of background workers
	// +optional
	Total int32 `json:"total,omitempty"`

	// Busy is the number of busy/active workers
	// +optional
	Busy int32 `json:"busy,omitempty"`

	// Idle is the number of idle workers
	// +optional
	Idle int32 `json:"idle,omitempty"`

	// Errored is the number of workers with errors
	// +optional
	Errored int32 `json:"errored,omitempty"`

	// Errors contains details about worker errors
	// +optional
	Errors []WorkerError `json:"errors,omitempty"`

	// Variables contains runtime worker configuration variables
	// These can be adjusted through the Admin API to tune background worker behavior
	// +optional
	Variables map[string]string `json:"variables,omitempty"`
}

// WorkerError contains information about a worker error
type WorkerError struct {
	// WorkerID is the worker identifier
	// +optional
	WorkerID int64 `json:"workerId,omitempty"`

	// Name is the worker name
	// +optional
	Name string `json:"name,omitempty"`

	// ConsecutiveErrors is the count of consecutive errors
	// +optional
	ConsecutiveErrors int32 `json:"consecutiveErrors,omitempty"`

	// LastError is the last error message
	// +optional
	LastError string `json:"lastError,omitempty"`

	// LastErrorSecsAgo is seconds since the last error
	// +optional
	LastErrorSecsAgo int64 `json:"lastErrorSecsAgo,omitempty"`
}

// LayoutHistoryStatus contains layout version history information
type LayoutHistoryStatus struct {
	// CurrentVersion is the current layout version
	// +optional
	CurrentVersion int64 `json:"currentVersion,omitempty"`

	// MinAck is the minimum acknowledged layout version by all nodes
	// +optional
	MinAck int64 `json:"minAck,omitempty"`

	// Versions contains at most 64 current, draining, and recent historical
	// layout versions for diagnosis. Controller safety decisions read Garage's
	// complete live layout history instead of relying on this bounded projection.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Versions []LayoutVersionInfo `json:"versions,omitempty"`
}

// LayoutVersionInfo contains information about a layout version
type LayoutVersionInfo struct {
	// Version is the layout version number
	// +optional
	Version int64 `json:"version,omitempty"`

	// Status is the version status (Current, Draining, Historical)
	// +optional
	Status string `json:"status,omitempty"`

	// StorageNodes is the number of storage nodes in this version
	// +optional
	StorageNodes int `json:"storageNodes,omitempty"`

	// GatewayNodes is the number of gateway nodes in this version
	// +optional
	GatewayNodes int `json:"gatewayNodes,omitempty"`
}

// LayoutPreviewStatus shows what would change if staged layout changes are applied
type LayoutPreviewStatus struct {
	// NodesAdded shows node IDs that would be added to the layout
	// +optional
	NodesAdded []string `json:"nodesAdded,omitempty"`

	// NodesRemoved shows node IDs that would be removed from the layout
	// +optional
	NodesRemoved []string `json:"nodesRemoved,omitempty"`

	// NodesModified shows node IDs with changed configuration (zone, capacity, tags)
	// +optional
	NodesModified []string `json:"nodesModified,omitempty"`

	// ZonesAffected shows which zones would be affected by the changes
	// +optional
	ZonesAffected []string `json:"zonesAffected,omitempty"`

	// PartitionTransfers is the estimated number of partition transfers
	// +optional
	PartitionTransfers int32 `json:"partitionTransfers,omitempty"`

	// DataTransferEstimate is a human-readable estimate of data movement (e.g., "~50 GB")
	// +optional
	DataTransferEstimate string `json:"dataTransferEstimate,omitempty"`
}

// BlockErrorsStatus provides detailed information about block sync errors
type BlockErrorsStatus struct {
	// Count is the total number of blocks with errors
	// +optional
	Count int32 `json:"count,omitempty"`

	// LastErrorAt is when the most recent block error occurred
	// +optional
	LastErrorAt *metav1.Time `json:"lastErrorAt,omitempty"`

	// TopErrors contains details about the most problematic blocks
	// Limited to top 10 blocks by error count
	// +optional
	TopErrors []BlockErrorDetail `json:"topErrors,omitempty"`
}

// BlockErrorDetail contains information about a specific block error
type BlockErrorDetail struct {
	// BlockHash is the hash of the affected block
	// +optional
	BlockHash string `json:"blockHash,omitempty"`

	// ErrorCount is the number of times this block failed to sync
	// +optional
	ErrorCount int32 `json:"errorCount,omitempty"`

	// LastError is the most recent error message for this block
	// +optional
	LastError string `json:"lastError,omitempty"`

	// LastAttempt is when the last sync attempt occurred
	// +optional
	LastAttempt *metav1.Time `json:"lastAttempt,omitempty"`

	// NextRetry is when the next sync retry is scheduled
	// +optional
	NextRetry *metav1.Time `json:"nextRetry,omitempty"`
}

// ClusterStorageStats contains cluster-wide storage statistics
type ClusterStorageStats struct {
	// TotalCapacity is the total storage capacity across all nodes
	// +optional
	TotalCapacity *resource.Quantity `json:"totalCapacity,omitempty"`

	// UsedCapacity is the used storage across all nodes
	// +optional
	UsedCapacity *resource.Quantity `json:"usedCapacity,omitempty"`

	// AvailableCapacity is the available storage across all nodes
	// +optional
	AvailableCapacity *resource.Quantity `json:"availableCapacity,omitempty"`

	// TotalPartitions is the total number of partitions in the layout
	// +optional
	TotalPartitions int32 `json:"totalPartitions,omitempty"`

	// HealthyPartitions is the number of partitions with full redundancy
	// +optional
	HealthyPartitions int32 `json:"healthyPartitions,omitempty"`
}

// RepairStatus contains status of a repair operation
type RepairStatus struct {
	// Type is the repair operation type (Tables, Blocks, Scrub, Rebalance, etc.)
	// +optional
	Type string `json:"type,omitempty"`

	// NodeID is the node running this repair
	// +optional
	NodeID string `json:"nodeId,omitempty"`

	// Progress is a human-readable progress description
	// +optional
	Progress string `json:"progress,omitempty"`

	// StartedAt is when the repair started
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
}

// ScrubStatus contains the status of data scrub operations across the cluster.
// These values are read from Garage's worker variables via the Admin API.
type ScrubStatus struct {
	// Running indicates if a scrub is currently running on any node
	// +optional
	Running bool `json:"running"`

	// Paused indicates if the scrub is paused
	// +optional
	Paused bool `json:"paused"`

	// Progress is a human-readable progress description (e.g., "45% complete")
	// +optional
	Progress string `json:"progress,omitempty"`

	// TranquilityLevel is the current tranquility setting (higher = less aggressive)
	// +optional
	TranquilityLevel int `json:"tranquilityLevel,omitempty"`

	// LastCompleted is when the last scrub completed (from scrub-last-completed worker variable)
	// +optional
	LastCompleted *metav1.Time `json:"lastCompleted,omitempty"`

	// NextRun is when the next scrub is scheduled to run (from scrub-next-run worker variable)
	// +optional
	NextRun *metav1.Time `json:"nextRun,omitempty"`

	// CorruptedBlocks is the number of corrupted blocks found in the last scrub
	// (from scrub-corruptions_detected worker variable)
	// +optional
	CorruptedBlocks int32 `json:"corruptedBlocks,omitempty"`

	// NodeStatuses contains per-node scrub status
	// +optional
	NodeStatuses []NodeScrubStatus `json:"nodeStatuses,omitempty"`
}

// NodeScrubStatus contains scrub status for a single node
type NodeScrubStatus struct {
	// NodeID is the node identifier
	// +optional
	NodeID string `json:"nodeId,omitempty"`

	// Running indicates if scrub is running on this node
	// +optional
	Running bool `json:"running"`

	// Progress percentage (0-100)
	// +optional
	Progress int `json:"progress,omitempty"`

	// ItemsChecked is the number of items checked
	// +optional
	ItemsChecked int64 `json:"itemsChecked,omitempty"`

	// ErrorsFound is the number of errors found on this node
	// +optional
	ErrorsFound int32 `json:"errorsFound,omitempty"`
}

// LastOperationStatus records the result of the most recently triggered operational annotation.
type LastOperationStatus struct {
	// Type is the operation type (e.g. "Snapshot", "Repair:Blocks", "Scrub:start")
	// +optional
	Type string `json:"type,omitempty"`

	// TriggeredAt is when the operation was triggered
	// +optional
	TriggeredAt *metav1.Time `json:"triggeredAt,omitempty"`

	// Succeeded indicates the operation completed without error
	// +optional
	Succeeded bool `json:"succeeded"`

	// Error contains the error message when Succeeded is false
	// +optional
	Error string `json:"error,omitempty"`
}

// LifecycleStatus contains the status of bucket lifecycle operations.
// These values are read from Garage's worker variables via the Admin API.
type LifecycleStatus struct {
	// LastCompleted is when the last lifecycle worker run completed
	// (from lifecycle-last-completed worker variable)
	// +optional
	LastCompleted *metav1.Time `json:"lastCompleted,omitempty"`
}

// RemoteClusterStatus is the status of a remote cluster
type RemoteClusterStatus struct {
	// Name is the cluster name
	// +optional
	Name string `json:"name,omitempty"`

	// Zone is the cluster's zone
	// +optional
	Zone string `json:"zone,omitempty"`

	// Nodes is the number of nodes in this cluster
	// +optional
	Nodes int `json:"nodes,omitempty"`

	// HealthyNodes is the number of healthy nodes
	// +optional
	HealthyNodes int `json:"healthyNodes,omitempty"`

	// Connected indicates if we can reach this cluster
	// +optional
	Connected bool `json:"connected"`

	// LastSeen is when we last successfully connected
	// +optional
	LastSeen *metav1.Time `json:"lastSeen,omitempty"`
}

// NodeStatus contains status information for a Garage node
type NodeStatus struct {
	// NodeID is the public key of the node
	// +optional
	NodeID string `json:"nodeId,omitempty"`

	// PodName is the name of the pod running this node
	// +optional
	PodName string `json:"podName,omitempty"`

	// Zone is the zone assignment of the node
	// +optional
	Zone string `json:"zone,omitempty"`

	// Capacity is the storage capacity of the node
	// +optional
	Capacity *resource.Quantity `json:"capacity,omitempty"`

	// Gateway indicates if the node is gateway-only
	// +optional
	Gateway bool `json:"gateway"`

	// Connected indicates if the node is connected to the cluster
	// +optional
	Connected bool `json:"connected"`

	// DataDiskAvailable is the available space on data disk
	// +optional
	DataDiskAvailable *resource.Quantity `json:"dataDiskAvailable,omitempty"`

	// DataDiskTotal is the total space on data disk
	// +optional
	DataDiskTotal *resource.Quantity `json:"dataDiskTotal,omitempty"`

	// MetadataDiskAvailable is the available space on metadata disk
	// +optional
	MetadataDiskAvailable *resource.Quantity `json:"metadataDiskAvailable,omitempty"`

	// MetadataDiskTotal is the total space on metadata disk
	// +optional
	MetadataDiskTotal *resource.Quantity `json:"metadataDiskTotal,omitempty"`

	// Version is the Garage version running on this node
	// +optional
	Version string `json:"version,omitempty"`
}

// ClusterHealth contains cluster health information
type ClusterHealth struct {
	// Status is the overall cluster status
	// +optional
	Status string `json:"status,omitempty"`

	// Healthy indicates if all nodes are connected
	// +optional
	Healthy bool `json:"healthy"`

	// Available indicates if quorum is available
	// +optional
	Available bool `json:"available"`

	// KnownNodes is the number of nodes seen in cluster
	// +optional
	KnownNodes int `json:"knownNodes,omitempty"`

	// ConnectedNodes is the number of currently connected nodes
	// +optional
	ConnectedNodes int `json:"connectedNodes,omitempty"`

	// StorageNodes is the number of storage nodes in layout
	// +optional
	StorageNodes int `json:"storageNodes,omitempty"`

	// StorageNodesOK is the number of connected storage nodes
	// +optional
	StorageNodesOK int `json:"storageNodesOk,omitempty"`

	// Partitions is the total partitions in layout
	// +optional
	Partitions int `json:"partitions,omitempty"`

	// PartitionsQuorum is partitions with quorum connectivity
	// +optional
	PartitionsQuorum int `json:"partitionsQuorum,omitempty"`

	// PartitionsAllOK is partitions with all nodes connected
	// +optional
	PartitionsAllOK int `json:"partitionsAllOk,omitempty"`
}

// ClusterEndpoints contains service endpoint information
type ClusterEndpoints struct {
	// S3 is the S3 API endpoint
	// +optional
	S3 string `json:"s3,omitempty"`

	// K2V is the K2V API endpoint
	// +optional
	K2V string `json:"k2v,omitempty"`

	// Web is the web hosting endpoint
	// +optional
	Web string `json:"web,omitempty"`

	// Admin is the admin API endpoint
	// +optional
	Admin string `json:"admin,omitempty"`

	// Metrics is the Prometheus metrics endpoint (typically Admin + /metrics)
	// +optional
	Metrics string `json:"metrics,omitempty"`

	// RPC is the internal RPC endpoint
	// +optional
	RPC string `json:"rpc,omitempty"`
	// WebUI is where Garage's web admin UI is reachable: the in-cluster URL
	// on the admin port and, when spec.admin.webUI exposes it, the external
	// URL. Not set on management handles.
	// +optional
	WebUI *WebUIEndpoints `json:"webUI,omitempty"`
}

// GarageBuildInfo contains Garage version and build information
type GarageBuildInfo struct {
	// Version is the Garage version string (e.g., "v1.0.1")
	// +optional
	Version string `json:"version,omitempty"`

	// RustVersion is the Rust compiler version used to build Garage
	// +optional
	RustVersion string `json:"rustVersion,omitempty"`

	// Features lists enabled Cargo features
	// +optional
	Features []string `json:"features,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:deprecatedversion:warning="garage.rajsingh.info/v1beta1 GarageCluster is deprecated; migrate to garage.rajsingh.info/v1beta2"
// +kubebuilder:subresource:status
// +kubebuilder:subresource:scale:specpath=.spec.replicas,statuspath=.status.scaleReplicas,selectorpath=.status.scaleSelector
// +kubebuilder:resource:shortName=gc,categories=garage,singular=garagecluster
// +kubebuilder:printcolumn:name="Replicas",type="integer",JSONPath=".spec.replicas"
// +kubebuilder:printcolumn:name="Ready",type="integer",JSONPath=".status.readyReplicas"
// +kubebuilder:printcolumn:name="Zone",type="string",JSONPath=".spec.zone"
// +kubebuilder:printcolumn:name="Phase",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GarageCluster is the Schema for the garageclusters API.
//
// Deprecated: v1beta1 is retained for read-only access via the conversion
// webhook. New CRs should use garage.rajsingh.info/v1beta2 which supports
// the storage + gateway tier-based schema.
type GarageCluster struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec GarageClusterSpec `json:"spec"`

	// +optional
	Status GarageClusterStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// GarageClusterList contains a list of GarageCluster
type GarageClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []GarageCluster `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GarageCluster{}, &GarageClusterList{})
}
