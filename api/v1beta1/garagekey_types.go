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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GarageKeySpec defines the desired state of GarageKey
// +kubebuilder:validation:XValidation:rule="self.clusterRef.name == oldSelf.clusterRef.name",message="clusterRef.name is immutable after creation"
// +kubebuilder:validation:XValidation:rule="!has(self.clusterRef.__namespace__) || !has(oldSelf.clusterRef.__namespace__) || self.clusterRef.__namespace__ == oldSelf.clusterRef.__namespace__",message="clusterRef.namespace is immutable after creation"
// +kubebuilder:validation:XValidation:rule="has(self.importKey) == has(oldSelf.importKey) && (!has(self.importKey) || self.importKey == oldSelf.importKey)",message="importKey is immutable after creation"
// +kubebuilder:validation:XValidation:rule="!(has(self.expiresAt) && has(self.neverExpires) && self.neverExpires)",message="expiresAt and neverExpires are mutually exclusive"
type GarageKeySpec struct {
	// ClusterRef references the GarageCluster this key belongs to
	// +required
	ClusterRef ClusterReference `json:"clusterRef"`

	// Name is a friendly name for this access key
	// If not set, metadata.name is used
	// +optional
	Name string `json:"name,omitempty"`

	// ImportKey imports an existing key instead of generating new credentials
	// +optional
	ImportKey *ImportKeyConfig `json:"importKey,omitempty"`

	// SecretTemplate configures how the secret is generated
	// +optional
	SecretTemplate *SecretTemplate `json:"secretTemplate,omitempty"`

	// BucketPermissions grants this key access to buckets.
	//
	// Note: Permissions can be granted from either direction:
	// - Here (GarageKey.bucketPermissions): Grant this key access to buckets
	// - On GarageBucket (GarageBucket.keyPermissions): Grant keys access to the bucket
	//
	// Both approaches are equivalent and result in the same Garage API calls.
	// Use whichever is more convenient for your workflow:
	// - Key-centric: Define all bucket access on the key
	// - Bucket-centric: Define all key access on the bucket
	//
	// If the same permission is defined in both places, they are merged (not conflicting).
	// +optional
	// +kubebuilder:validation:MaxItems=100
	BucketPermissions []BucketPermission `json:"bucketPermissions,omitempty"`

	// AllBuckets grants this key a baseline permission set on every bucket in the cluster.
	// Useful for admin tools, backup agents, or monitoring that need cluster-wide access.
	//
	// How it works: the operator calls Garage's allow/deny APIs for every bucket to
	// enforce exactly the flags set here — false actively revokes, not just leaves unset.
	// BucketPermissions entries are then applied on top, so you can grant broader access
	// via allBuckets and restrict specific buckets via bucketPermissions.
	//
	// Warning: this applies to ALL Garage buckets, including buckets not managed by the
	// operator (created directly via the S3 API). Plan accordingly.
	// +optional
	AllBuckets *AllBucketsPermission `json:"allBuckets,omitempty"`

	// Permissions configures key-level permissions
	// Note: For admin API access, use admin tokens configured in GarageCluster
	// +optional
	Permissions *KeyPermissions `json:"permissions,omitempty"`

	// ExpiresAt sets when this key expires.
	// After this time Garage will reject requests using the key. The operator reports
	// status.phase Expired once the key has expired but does NOT automatically delete
	// or rotate the key.
	// Mutually exclusive with neverExpires.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// NeverExpires explicitly marks this key as having no expiration.
	// When set, the operator clears any expiration on the Garage key. When neither
	// expiresAt nor neverExpires is set, an existing Garage expiration is left as is.
	// Mutually exclusive with expiresAt.
	// +optional
	NeverExpires bool `json:"neverExpires"`
}

// ImportKeyConfig imports an existing Garage key instead of generating new credentials.
// Use this when migrating existing keys into operator management.
//
// Specify credentials one of two ways (not both):
//
//	# Inline (store in CR — only appropriate for non-sensitive testing)
//	accessKeyId: GK0123456789abcdef01234567
//	secretAccessKey: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
//
//	# From an existing secret (recommended for production)
//	secretRef:
//	  name: my-existing-credentials
//	# optionally override key names if they differ from the defaults:
//	accessKeyIdKey: "MY_ACCESS_KEY"
//	secretAccessKeyKey: "MY_SECRET_KEY"
//
// Admission checks inline credentials against the Garage v2.3 and newer key
// grammar. Garage v2.0 to v2.2 accept only the shape Garage generates; against
// those versions Garage answers 400 and the GarageKey Ready condition reports
// it with reason ImportKeyRejected. Credentials read from secretRef are checked
// only by Garage.
// +kubebuilder:validation:XValidation:rule="has(self.secretRef) != (has(self.accessKeyId) || has(self.secretAccessKey))",message="specify either secretRef or inline credentials (accessKeyId/secretAccessKey), not both"
// +kubebuilder:validation:XValidation:rule="has(self.secretRef) || (has(self.accessKeyId) && has(self.secretAccessKey))",message="both accessKeyId and secretAccessKey are required when specifying inline credentials"
// +kubebuilder:validation:XValidation:rule="has(self.secretRef) || (!has(self.accessKeyIdKey) && !has(self.secretAccessKeyKey))",message="accessKeyIdKey and secretAccessKeyKey can only be used with secretRef"
// +kubebuilder:validation:XValidation:rule="!has(self.secretRef) || (has(self.accessKeyIdKey) ? self.accessKeyIdKey : 'access-key-id') != (has(self.secretAccessKeyKey) ? self.secretAccessKeyKey : 'secret-access-key')",message="accessKeyIdKey and secretAccessKeyKey must be different"
type ImportKeyConfig struct {
	// AccessKeyID is the existing Garage access key ID. Garage v2.3 and newer
	// accept at least 8 characters from ASCII letters, digits, '-', '_' and '.'
	// (so keys from other S3 providers can be migrated). Garage v2.0 to v2.2
	// accept only "GK" followed by 24 hex characters and reject anything else
	// with a 400 that is reported in the Ready condition.
	// Use secretRef instead to avoid storing credentials in the CR.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	AccessKeyID string `json:"accessKeyId,omitempty"`

	// SecretAccessKey is the existing secret access key. Garage v2.3 and newer
	// accept at least 16 graphic ASCII characters (U+0021 to U+007E: no spaces,
	// control characters or non-ASCII text). Garage v2.0 to v2.2 accept only 64
	// hex characters and reject anything else with a 400 that is reported in the
	// Ready condition.
	// Use secretRef instead to avoid storing credentials in the CR.
	// +kubebuilder:validation:MaxLength=512
	// +optional
	SecretAccessKey string `json:"secretAccessKey,omitempty"`

	// SecretRef references a Kubernetes secret containing the credentials.
	// Mutually exclusive with inline accessKeyId/secretAccessKey.
	// The namespace must be empty or match the GarageKey namespace.
	// +optional
	SecretRef *corev1.SecretReference `json:"secretRef,omitempty"`

	// AccessKeyIDKey is the key name within secretRef for the access key ID.
	// Defaults to "access-key-id". Only valid when secretRef is set.
	// +optional
	AccessKeyIDKey string `json:"accessKeyIdKey,omitempty"`

	// SecretAccessKeyKey is the key name within secretRef for the secret access key.
	// Defaults to "secret-access-key". Only valid when secretRef is set.
	// +optional
	SecretAccessKeyKey string `json:"secretAccessKeyKey,omitempty"`
}

// SecretTemplate configures the generated secret
type SecretTemplate struct {
	// Name is the name of the secret to create
	// Defaults to the GarageKey name
	// +optional
	Name string `json:"name,omitempty"`

	// Labels to add to the secret
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to add to the secret
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Type is the secret type
	// +kubebuilder:default="Opaque"
	// +optional
	Type corev1.SecretType `json:"type,omitempty"`

	// AccessKeyIDKey is the key name for the access key ID
	// +kubebuilder:default="access-key-id"
	// +optional
	AccessKeyIDKey string `json:"accessKeyIdKey,omitempty"`

	// SecretAccessKeyKey is the key name for the secret access key
	// +kubebuilder:default="secret-access-key"
	// +optional
	SecretAccessKeyKey string `json:"secretAccessKeyKey,omitempty"`

	// EndpointKey is the key name for the S3 endpoint (includes http:// scheme)
	// +kubebuilder:default="endpoint"
	// +optional
	EndpointKey string `json:"endpointKey,omitempty"`

	// HostKey is the key name for the S3 host (without scheme, e.g., "host:port")
	// +kubebuilder:default="host"
	// +optional
	HostKey string `json:"hostKey,omitempty"`

	// SchemeKey is the key name for the endpoint scheme (http or https)
	// +kubebuilder:default="scheme"
	// +optional
	SchemeKey string `json:"schemeKey,omitempty"`

	// RegionKey is the key name for the S3 region
	// +kubebuilder:default="region"
	// +optional
	RegionKey string `json:"regionKey,omitempty"`

	// BucketNameKey is the data key under which the bucket name is written
	// in the Secret. Defaults to "bucket". Only used when IncludeBucketName is true.
	// +kubebuilder:default="bucket"
	// +optional
	BucketNameKey string `json:"bucketNameKey,omitempty"`

	// WebsiteURLKey is the data key under which the bucket website URL is written
	// in the Secret. Defaults to "website-url". Only used when IncludeWebsiteURL
	// is true.
	// +kubebuilder:default="website-url"
	// +optional
	WebsiteURLKey string `json:"websiteUrlKey,omitempty"`

	// CredentialsFileKey is the data key under which an AWS shared credentials
	// file is written. Defaults to "credentials". Only used when
	// IncludeCredentialsFile is true.
	// +kubebuilder:default="credentials"
	// +optional
	CredentialsFileKey string `json:"credentialsFileKey,omitempty"`

	// CredentialsFileProfile is the profile name used in the AWS shared
	// credentials file. Defaults to "default". Only used when
	// IncludeCredentialsFile is true.
	// +kubebuilder:default="default"
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9_.-]*$`
	// +kubebuilder:validation:MaxLength=128
	// +optional
	CredentialsFileProfile string `json:"credentialsFileProfile,omitempty"`

	// IncludeEndpoint includes the S3 endpoint in the secret
	// Defaults to true if not specified
	// +optional
	IncludeEndpoint *bool `json:"includeEndpoint,omitempty"`

	// IncludeRegion includes the S3 region in the secret
	// Defaults to true if not specified
	// +optional
	IncludeRegion *bool `json:"includeRegion,omitempty"`

	// IncludeBucketName controls whether the bucket name is written to the Secret.
	// Defaults to false. When true, the bucket name is populated only if the key
	// references exactly one bucket (via bucketRef or globalAlias); omitted otherwise.
	// +optional
	IncludeBucketName *bool `json:"includeBucketName,omitempty"`

	// IncludeWebsiteURL controls whether the referenced bucket's observed website
	// URL is written to the Secret. Defaults to false. The value is populated only
	// when the key references exactly one GarageBucket via bucketRef and that
	// bucket has a non-empty status.websiteUrl.
	// +optional
	IncludeWebsiteURL *bool `json:"includeWebsiteUrl,omitempty"`

	// IncludeCredentialsFile controls whether an AWS shared credentials file is
	// written to the Secret. Defaults to false. The file contains only the access
	// key ID and secret access key under CredentialsFileProfile.
	// +optional
	IncludeCredentialsFile *bool `json:"includeCredentialsFile,omitempty"`

	// AdditionalData includes additional key-value pairs in the secret
	// +optional
	AdditionalData map[string]string `json:"additionalData,omitempty"`
}

// BucketRef is a reference to a GarageBucket by name and optional namespace.
//
// Upgrade note: in v1alpha1, bucketRef was a plain string (the bucket name).
// In v1beta1 it is an object with name and optional namespace.
// Resources with the old string format are accepted and normalised automatically.
type BucketRef struct {
	// Name of the GarageBucket.
	// +required
	Name string `json:"name"`

	// Namespace of the GarageBucket. Defaults to the GarageKey's namespace.
	// Cross-namespace references require a GarageReferenceGrant in the target namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// UnmarshalJSON accepts both the v1beta1 object form and the legacy v1alpha1
// plain-string form so that old resources stored in etcd do not crash the
// informer cache on LIST.
func (b *BucketRef) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, &b.Name)
	}
	type alias BucketRef
	return json.Unmarshal(data, (*alias)(b))
}

// BucketPermission grants access to a bucket.
// Exactly one of BucketRef, BucketID, or GlobalAlias must be set.
// +kubebuilder:validation:XValidation:rule="[has(self.bucketRef), has(self.bucketId), has(self.globalAlias)].filter(x, x).size() == 1",message="exactly one of bucketRef, bucketId, or globalAlias must be set"
type BucketPermission struct {
	// BucketRef references a GarageBucket by name (and optionally namespace).
	// Mutually exclusive with BucketID and GlobalAlias.
	// +optional
	BucketRef *BucketRef `json:"bucketRef,omitempty"`

	// BucketID references the bucket by its Garage-internal ID.
	// +optional
	BucketID string `json:"bucketId,omitempty"`

	// GlobalAlias references the bucket by its global alias.
	// +optional
	GlobalAlias string `json:"globalAlias,omitempty"`

	// +kubebuilder:default=false
	// Read allows reading objects from the bucket.
	// +optional
	Read bool `json:"read"`

	// +kubebuilder:default=false
	// Write allows writing objects to the bucket.
	// +optional
	Write bool `json:"write"`

	// +kubebuilder:default=false
	// Owner allows bucket owner operations (delete bucket, configure website, etc.)
	// +optional
	Owner bool `json:"owner"`
}

// AllBucketsPermission grants access to all buckets in the cluster
type AllBucketsPermission struct {
	// +kubebuilder:default=false
	// Read allows reading objects from all buckets
	// +optional
	Read bool `json:"read"`

	// +kubebuilder:default=false
	// Write allows writing objects to all buckets
	// +optional
	Write bool `json:"write"`

	// +kubebuilder:default=false
	// Owner allows bucket owner operations on all buckets
	// +optional
	Owner bool `json:"owner"`
}

// KeyPermissions configures key-level permissions in Garage
// Note: Garage's Admin API uses separate admin tokens (configured in GarageCluster),
// not S3 keys. This only controls S3-level permissions for the key.
type KeyPermissions struct {
	// +kubebuilder:default=false
	// CreateBucket allows this key to create new buckets via the S3 CreateBucket API
	// +optional
	CreateBucket bool `json:"createBucket"`
}

// GarageKeyStatus defines the observed state of GarageKey
type GarageKeyStatus struct {
	// KeyID is the Garage-assigned key ID
	// +optional
	KeyID string `json:"keyId,omitempty"`

	// AccessKeyID is the S3 access key ID
	// +optional
	AccessKeyID string `json:"accessKeyId,omitempty"`

	// Phase represents the current phase
	// +kubebuilder:validation:Enum=Pending;Creating;Ready;Deleting;Failed;Expired;Unknown
	// +optional
	Phase string `json:"phase,omitempty"`

	// CreatedAt is when the key was created in Garage
	// +optional
	CreatedAt *metav1.Time `json:"createdAt,omitempty"`

	// ExpiresAt is when this key expires (if set)
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// ClusterWide records reserved or active operator ownership of permissions
	// managed through spec.allBuckets. It is set before the first remote allow
	// and remains set until every resulting permission has been removed.
	// +optional
	ClusterWide bool `json:"clusterWide"`

	// SecretRef references the created secret
	// +optional
	SecretRef *corev1.SecretReference `json:"secretRef,omitempty"`

	// Permissions shows the current permissions for this key
	// +optional
	Permissions *KeyPermissions `json:"permissions,omitempty"`

	// Buckets lists buckets this key has access to
	// +optional
	Buckets []KeyBucketAccess `json:"buckets,omitempty"`

	// ManagedBucketGrants lists Garage bucket IDs with reserved or active
	// operator ownership from this key's spec.bucketPermissions. IDs are recorded
	// before the first remote mutation and removed only after exact convergence,
	// allowing crash-safe removal or downgrade without touching manual grants.
	// Cluster-wide spec.allBuckets ownership is represented by ClusterWide.
	// +optional
	ManagedBucketGrants []string `json:"managedBucketGrants,omitempty"`

	// EffectivePermissions is retained for API compatibility but is not currently
	// populated. Status.Buckets reports Garage's authoritative effective bucket access.
	//
	// Deprecated: never populated by the operator. It will be removed in the next API version.
	// +optional
	EffectivePermissions []EffectivePermission `json:"effectivePermissions,omitempty"`

	// ObservedGeneration is the last observed generation
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions represent the current state
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EffectivePermission shows the resolved permission for a bucket
type EffectivePermission struct {
	// BucketID is the bucket ID
	// +optional
	BucketID string `json:"bucketId,omitempty"`

	// BucketAlias is the bucket's global alias (if set)
	// +optional
	BucketAlias string `json:"bucketAlias,omitempty"`

	// +kubebuilder:default=false
	// Read permission
	// +optional
	Read bool `json:"read"`

	// +kubebuilder:default=false
	// Write permission
	// +optional
	Write bool `json:"write"`

	// +kubebuilder:default=false
	// Owner permission
	// +optional
	Owner bool `json:"owner"`

	// Source indicates where this permission was defined ("bucket", "key", or "both")
	// +optional
	Source string `json:"source,omitempty"`
}

// KeyBucketAccess shows bucket access for this key
type KeyBucketAccess struct {
	// BucketID is the bucket ID
	// +optional
	BucketID string `json:"bucketId,omitempty"`

	// GlobalAlias is the bucket's global alias
	// +optional
	GlobalAlias string `json:"globalAlias,omitempty"`

	// LocalAlias is this key's local alias for the bucket
	// +optional
	LocalAlias string `json:"localAlias,omitempty"`

	// +kubebuilder:default=false
	// Read permission
	// +optional
	Read bool `json:"read"`

	// +kubebuilder:default=false
	// Write permission
	// +optional
	Write bool `json:"write"`

	// +kubebuilder:default=false
	// Owner permission
	// +optional
	Owner bool `json:"owner"`
}

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=gk,categories=garage,singular=garagekey
// +kubebuilder:printcolumn:name="Cluster",type="string",JSONPath=".spec.clusterRef.name"
// KeyID always equals AccessKeyID in Garage v2, so it is shown only with -o wide.
// +kubebuilder:printcolumn:name="KeyID",type="string",JSONPath=".status.keyId",priority=1
// +kubebuilder:printcolumn:name="AccessKeyID",type="string",JSONPath=".status.accessKeyId"
// +kubebuilder:printcolumn:name="Phase",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="ClusterWide",type="boolean",JSONPath=".status.clusterWide"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GarageKey is the Schema for the garagekeys API
type GarageKey struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec GarageKeySpec `json:"spec"`

	// +optional
	Status GarageKeyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// GarageKeyList contains a list of GarageKey
type GarageKeyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []GarageKey `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GarageKey{}, &GarageKeyList{})
}
