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

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

// defaultAccessModes returns [ReadWriteOnce], the default PVC access mode.
func defaultAccessModes() []corev1.PersistentVolumeAccessMode {
	return []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
}

// garageBytesize renders Kubernetes storage quantities as exact integral
// bytes. Kubernetes uses a lowercase "m" suffix for milli-units, while
// Garage's bytesize parser treats suffixes case-insensitively and interprets
// "m" as megabytes. Quantity.Value applies Kubernetes' documented rounding to
// the next whole byte, so decimal, binary, and fractional inputs all preserve
// Kubernetes capacity semantics without crossing that grammar boundary.
func garageBytesize(quantity *resource.Quantity) string {
	if quantity == nil {
		return ""
	}
	return strconv.FormatInt(quantity.Value(), 10)
}

// buildBasePVC creates a PersistentVolumeClaim with common fields populated.
// accessModes defaults to [ReadWriteOnce] when nil or empty.
// Callers can further customize the returned PVC (Labels, Annotations, Selector, etc.).
func buildBasePVC(name string, size resource.Quantity, storageClassName *string, accessModes []corev1.PersistentVolumeAccessMode) corev1.PersistentVolumeClaim {
	if len(accessModes) == 0 {
		accessModes = defaultAccessModes()
	}
	return corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: accessModes,
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: size,
				},
			},
			StorageClassName: storageClassName,
		},
	}
}

// cloneStringPtr returns an independent copy of an optional string.
func cloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	return ptr.To(*s)
}

// withVolumeAttributesClass sets spec.volumeAttributesClassName on a PVC
// template or claim built from an operator volume carrier. A nil or empty
// class leaves the field unset so an object without the field serialises
// exactly as before. The class is a create-time hint on StatefulSet claim
// templates; bound claims are reconciled separately (see
// reconcileNodePVCAttributes) because volumeClaimTemplates are immutable.
func withVolumeAttributesClass(pvc corev1.PersistentVolumeClaim, className *string) corev1.PersistentVolumeClaim {
	if className != nil && *className != "" {
		pvc.Spec.VolumeAttributesClassName = ptr.To(*className)
	}
	return pvc
}

// PodSpecConfig holds resolved pod spec values used by both GarageCluster and
// GarageNode controllers. All fields are already merged/resolved before this
// struct is constructed — no further defaulting happens inside buildGaragePodSpec.
type PodSpecConfig struct {
	Image                    string
	ImagePullPolicy          corev1.PullPolicy
	ImagePullSecrets         []corev1.LocalObjectReference
	Resources                corev1.ResourceRequirements
	NodeSelector             map[string]string
	Tolerations              []corev1.Toleration
	Affinity                 *corev1.Affinity
	PriorityClassName        string
	ServiceAccountName       string
	SecurityContext          *corev1.PodSecurityContext
	ContainerSecurityContext *corev1.SecurityContext
	// HostUsers is copied to podSpec.hostUsers when set; nil keeps the
	// Kubernetes default (the host user namespace).
	HostUsers                 *bool
	TopologySpreadConstraints []corev1.TopologySpreadConstraint
	IsGateway                 bool
	// ReadinessProbe overrides the gateway tier's readiness probe (gateway only).
	// nil => the bind-only TCP default below.
	ReadinessProbe *corev1.Probe
	Logging        *garagev1beta2.LoggingConfig
	// Env is a list of user-supplied environment variables. Ordinary built-ins
	// remain overridable, but GARAGE_CONFIG_FILE is filtered and asserted last so
	// Garage cannot be redirected away from the operator-audited TOML.
	Env []corev1.EnvVar
	// EnvFrom is a list of user-supplied envFrom sources (Secrets, ConfigMaps)
	// to set on the Garage container.
	EnvFrom []corev1.EnvFromSource
	// KubernetesDiscovery is kubernetesDiscoveryEnabled(cluster). Without it
	// Garage never calls the Kubernetes API, so the pod mounts no token.
	KubernetesDiscovery bool
}

func garageEnvFromCanOverrideReserved(source corev1.EnvFromSource) bool {
	if source.Prefix == "" {
		return true
	}
	for name := range operatorReservedGarageEnv {
		if strings.HasPrefix(name, source.Prefix) {
			return true
		}
	}
	return false
}

func safeGarageEnvFrom(sources []corev1.EnvFromSource) []corev1.EnvFromSource {
	if len(sources) == 0 {
		return nil
	}
	safe := make([]corev1.EnvFromSource, 0, len(sources))
	for i := range sources {
		if !garageEnvFromCanOverrideReserved(sources[i]) {
			safe = append(safe, sources[i])
		}
	}
	return safe
}

func validateManagedGarageEnvironment(
	env []corev1.EnvVar,
	envFrom []corev1.EnvFromSource,
	field string,
) error {
	for i := range env {
		if _, reserved := operatorReservedGarageEnv[env[i].Name]; reserved {
			return fmt.Errorf("%s.env[%d].name %q is operator-reserved", field, i, env[i].Name)
		}
	}
	for i := range envFrom {
		if garageEnvFromCanOverrideReserved(envFrom[i]) {
			return fmt.Errorf("%s.envFrom[%d].prefix %q can inject an operator-reserved Garage credential or config variable; migrate the source to a non-conflicting prefix", field, i, envFrom[i].Prefix)
		}
	}
	return nil
}

func validateGarageClusterWorkloadEnvironments(cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil {
		return nil
	}
	if err := validateControllerConsulDiscovery(cluster); err != nil {
		return err
	}
	if cluster.Spec.Storage != nil {
		if err := validateManagedGarageEnvironment(
			cluster.Spec.Storage.Env, cluster.Spec.Storage.EnvFrom, "spec.storage",
		); err != nil {
			return err
		}
		for i := range cluster.Spec.Storage.NodeLocalPools {
			pool := &cluster.Spec.Storage.NodeLocalPools[i]
			if pool.PodTemplate == nil {
				continue
			}
			if err := validateManagedGarageEnvironment(
				pool.PodTemplate.Env, pool.PodTemplate.EnvFrom,
				fmt.Sprintf("spec.storage.nodeLocalPools[%q].podTemplate", pool.Name),
			); err != nil {
				return err
			}
		}
	}
	if cluster.Spec.Gateway != nil {
		if err := validateManagedGarageEnvironment(
			cluster.Spec.Gateway.Env, cluster.Spec.Gateway.EnvFrom, "spec.gateway",
		); err != nil {
			return err
		}
	}
	return nil
}

// validateGarageClusterRuntimeSafety is the controller-side backstop for
// released objects that the transition-aware webhook permits only so users can
// repair metadata, finalizers, or the invalid spec. It must run before normal
// secret, ConfigMap, workload, activation, rollout, or layout publication. A
// schema-compatible object is not necessarily safe to reconcile.
func validateGarageClusterRuntimeSafety(cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil {
		return nil
	}
	if cluster.Spec.Storage != nil && cluster.Spec.ConnectTo != nil {
		return fmt.Errorf("spec.storage and spec.connectTo declare conflicting Garage ownership models; remove one before ordinary reconciliation")
	}
	if storage := cluster.Spec.Storage; storage != nil && storage.Replicas > 0 &&
		(storage.Metadata == nil || storage.Data == nil) {
		return fmt.Errorf("spec.storage.replicas is positive but metadata and data are not both configured; add both volumes or scale the default storage group to zero")
	}
	if err := validateGarageClusterWorkloadEnvironments(cluster); err != nil {
		return fmt.Errorf("unsafe managed Garage environment: %w", err)
	}
	return nil
}

func validateGarageNodeRuntimeSafety(node *garagev1beta1.GarageNode) error {
	if node == nil || node.Spec.External != nil || isNodeLocalPoolBacked(node) {
		return nil
	}
	if err := validateManagedGarageEnvironment(node.Spec.Env, node.Spec.EnvFrom, "spec"); err != nil {
		return fmt.Errorf("unsafe managed GarageNode environment: %w", err)
	}
	return nil
}

const maxManagedTierReplicas int32 = 50

const maxManagedGarageNodeNameLength = 61

func validateManagedHeadlessServiceName(clusterName string) error {
	name := clusterName + "-headless"
	if errs := utilvalidation.IsDNS1035Label(name); len(errs) > 0 {
		return fmt.Errorf("managed headless Service name %q is invalid: %s", name, strings.Join(errs, "; "))
	}
	return nil
}

func validateManagedTierReplicas(replicas int32, field string) error {
	if replicas < 0 {
		return fmt.Errorf("%s must be non-negative", field)
	}
	if replicas > maxManagedTierReplicas {
		return fmt.Errorf("%s must be at most %d so every managed StatefulSet Pod and GarageNode name remains a valid Kubernetes label", field, maxManagedTierReplicas)
	}
	return nil
}

func validateManagedGarageNodeName(node *garagev1beta1.GarageNode) error {
	if node == nil {
		return nil
	}
	nameLimit := 63
	if node.Spec.External == nil && !isNodeLocalPoolBacked(node) {
		nameLimit = maxManagedGarageNodeNameLength
	}
	if len(node.Name) > nameLimit {
		return fmt.Errorf("metadata.name %q is too long for this GarageNode backing: maximum %d characters", node.Name, nameLimit)
	}
	return nil
}

// boundedDNS1123LabelName preserves ordinary short names and appends a digest
// when a composed identity would exceed label limits or contains DNS-subdomain
// dots. The digest covers the full unmodified identity, preventing truncation
// collisions between long cluster/pool/node names.
func boundedDNS1123LabelName(identity string) string {
	return boundedDNS1123LabelNameTo(identity, 63)
}

// boundedGarageNodeName leaves two characters for the single-replica
// StatefulSet's `-0` Pod suffix. Kubernetes writes that full Pod name into a
// label value, whose hard limit is 63 characters.
func boundedGarageNodeName(identity string) string {
	return boundedDNS1123LabelNameTo(identity, maxManagedGarageNodeNameLength)
}

func boundedDNS1123LabelNameTo(identity string, maxLength int) string {
	if len(identity) <= maxLength && len(utilvalidation.IsDNS1123Label(identity)) == 0 {
		return identity
	}
	sum := sha256.Sum256([]byte(identity))
	suffix := "-" + hex.EncodeToString(sum[:8])
	prefix := strings.ReplaceAll(strings.ToLower(identity), ".", "-")
	prefix = strings.Trim(prefix, "-")
	maxPrefix := maxLength - len(suffix)
	if len(prefix) > maxPrefix {
		prefix = strings.TrimRight(prefix[:maxPrefix], "-")
	}
	if prefix == "" {
		prefix = defaultAppName
	}
	return prefix + suffix
}

// validateControllerConsulDiscovery repeats the safety-critical admission
// contract at reconciliation time. Webhooks can be disabled or bypassed by
// persisted objects, but the controller must never publish a configuration
// whose fields have different semantics in upstream Garage.
func validateControllerConsulDiscovery(cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil || cluster.Spec.Discovery == nil || cluster.Spec.Discovery.Consul == nil ||
		cluster.Spec.Discovery.Consul.Enabled == nil || !*cluster.Spec.Discovery.Consul.Enabled {
		return nil
	}
	consul := cluster.Spec.Discovery.Consul
	if strings.TrimSpace(consul.HTTPAddr) == "" {
		return fmt.Errorf("spec.discovery.consul.httpAddr is required when Consul discovery is enabled")
	}
	if strings.TrimSpace(consul.ServiceName) == "" {
		return fmt.Errorf("spec.discovery.consul.serviceName is required when Consul discovery is enabled")
	}
	if consul.CACert != "" {
		return fmt.Errorf("spec.discovery.consul.caCert cannot embed a certificate because Garage interprets ca_cert as a file path; use caCertSecretRef")
	}
	if (consul.ClientCertSecretRef == nil) != (consul.ClientKeySecretRef == nil) {
		return fmt.Errorf("spec.discovery.consul.clientCertSecretRef and clientKeySecretRef must be configured together")
	}
	api := consul.API
	if api == "" {
		api = consulAPICatalog
	}
	if api == "agent" && consul.ClientCertSecretRef != nil {
		return fmt.Errorf("spec.discovery.consul client certificate authentication is supported only with api: catalog; Garage ignores it for api: agent")
	}
	return nil
}

func garageUsesGroupReadableCredentialFiles(cluster *garagev1beta2.GarageCluster) bool {
	if garageConfigUsesSecret(cluster) {
		return true
	}
	if cluster == nil || cluster.Spec.Discovery == nil || cluster.Spec.Discovery.Consul == nil {
		return false
	}
	consul := cluster.Spec.Discovery.Consul
	if consul.Enabled == nil || !*consul.Enabled {
		return false
	}
	return consul.CACertSecretRef != nil || consul.ClientCertSecretRef != nil ||
		consul.ClientKeySecretRef != nil
}

func garageContainerRunsAsNonRoot(podSpec corev1.PodSpec) bool {
	var containerSecurityContext *corev1.SecurityContext
	for i := range podSpec.Containers {
		if podSpec.Containers[i].Name == defaultAppName {
			containerSecurityContext = podSpec.Containers[i].SecurityContext
			break
		}
	}
	var runAsUser *int64
	var runAsNonRoot *bool
	if podSpec.SecurityContext != nil {
		runAsUser = podSpec.SecurityContext.RunAsUser
		runAsNonRoot = podSpec.SecurityContext.RunAsNonRoot
	}
	if containerSecurityContext != nil {
		if containerSecurityContext.RunAsUser != nil {
			runAsUser = containerSecurityContext.RunAsUser
		}
		if containerSecurityContext.RunAsNonRoot != nil {
			runAsNonRoot = containerSecurityContext.RunAsNonRoot
		}
	}
	return runAsUser != nil && *runAsUser != 0 || runAsNonRoot != nil && *runAsNonRoot
}

// validateGarageCredentialFileAccess keeps Consul TLS keys and token-bearing
// garage.toml files private without making a declared non-root Garage process
// unable to read them. Kubernetes projects the files root-owned with mode 0440;
// fsGroup supplies the Garage container's supplementary read group.
func validateGarageCredentialFileAccess(
	cluster *garagev1beta2.GarageCluster,
	podSpec corev1.PodSpec,
	workload string,
) error {
	if !garageUsesGroupReadableCredentialFiles(cluster) || !garageContainerRunsAsNonRoot(podSpec) {
		return nil
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.FSGroup == nil {
		return fmt.Errorf("%s declares a non-root Garage container and mounts a token-bearing Garage config or Consul TLS credential files; set its pod securityContext.fsGroup so root-owned mode 0440 files remain private and readable", workload)
	}
	return nil
}

func defaultRPCSecretName(cluster *garagev1beta2.GarageCluster) string {
	return cluster.Name + "-" + RPCSecretKey
}

func managedRPCSecretName(cluster *garagev1beta2.GarageCluster) string {
	if cluster == nil {
		return ""
	}
	if cluster.Spec.Network.RPCSecretRef != nil {
		return cluster.Name + "-rpc-secret-snapshot"
	}
	if cluster.Spec.ConnectTo != nil &&
		(cluster.Spec.ConnectTo.RPCSecretRef != nil || cluster.Spec.ConnectTo.ClusterRef != nil) {
		return cluster.Name + "-rpc-secret-snapshot"
	}
	return defaultRPCSecretName(cluster)
}

// buildGarageCredentialVolumesAndMounts is the single file-path contract used
// by every managed Garage workload. Keeping these mounts together prevents a
// valid shared garage.toml from naming a credential file that only one workload
// shape actually mounts.
func buildGarageCredentialVolumesAndMounts(
	cluster *garagev1beta2.GarageCluster,
	_ bool,
) ([]corev1.Volume, []corev1.VolumeMount) {
	volumes := []corev1.Volume{{
		Name: RPCSecretKey,
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName:  managedRPCSecretName(cluster),
			DefaultMode: ptr.To[int32](0600),
			Items:       []corev1.KeyToPath{{Key: RPCSecretKey, Path: RPCSecretKey}},
		}},
	}}
	mounts := []corev1.VolumeMount{{
		Name: RPCSecretKey, MountPath: rpcSecretMountPath, ReadOnly: true,
	}}
	appendSecret := func(name, mountPath string, ref *corev1.SecretKeySelector, defaultKey, projectedKey string, mode int32) {
		if ref == nil {
			return
		}
		key := defaultKey
		if ref.Key != "" {
			key = ref.Key
		}
		volumes = append(volumes, corev1.Volume{
			Name: name,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  ref.Name,
				DefaultMode: ptr.To(mode),
				Items:       []corev1.KeyToPath{{Key: key, Path: projectedKey}},
			}},
		})
		mounts = append(mounts, corev1.VolumeMount{Name: name, MountPath: mountPath, ReadOnly: true})
	}
	credentialRef := func(logicalKey, defaultKey string, source *corev1.SecretKeySelector) *corev1.SecretKeySelector {
		if source == nil {
			return nil
		}
		if snapshot := currentStaticCredentialsSecretName(cluster); snapshot != "" {
			return &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: snapshot},
				Key:                  logicalKey,
			}
		}
		copy := source.DeepCopy()
		if copy.Key == "" {
			copy.Key = defaultKey
		}
		return copy
	}
	if cluster.Spec.Admin != nil {
		appendSecret(DefaultAdminTokenKey, adminSecretMountPath,
			credentialRef(DefaultAdminTokenKey, DefaultAdminTokenKey, cluster.Spec.Admin.AdminTokenSecretRef),
			DefaultAdminTokenKey, DefaultAdminTokenKey, 0600)
		appendSecret(metricsTokenVolumeName, metricsSecretMountPath,
			credentialRef(metricsTokenVolumeName, metricsTokenVolumeName, cluster.Spec.Admin.MetricsTokenSecretRef),
			metricsTokenVolumeName, metricsTokenVolumeName, 0600)
	}
	if cluster.Spec.Discovery != nil && cluster.Spec.Discovery.Consul != nil &&
		cluster.Spec.Discovery.Consul.Enabled != nil && *cluster.Spec.Discovery.Consul.Enabled {
		consul := cluster.Spec.Discovery.Consul
		appendSecret(consulCACertVolume, consulCASecretMountPath,
			credentialRef(consulCACertKey, consulCACertKey, consul.CACertSecretRef), consulCACertKey, consulCACertKey, 0440)
		appendSecret(consulClientCertVolume, consulClientCertMountPath,
			credentialRef(consulClientCertKey, consulClientCertKey, consul.ClientCertSecretRef), consulClientCertKey, consulClientCertKey, 0440)
		appendSecret(consulClientKeyVolume, consulClientKeyMountPath,
			credentialRef(consulClientKeyKey, consulClientKeyKey, consul.ClientKeySecretRef), consulClientKeyKey, consulClientKeyKey, 0440)
	}
	return volumes, mounts
}

// buildGaragePodSpec constructs a corev1.PodSpec for a Garage container.
// The caller is responsible for computing pod-spec-hash from the returned spec.
func buildGaragePodSpec(
	cfg PodSpecConfig,
	volumes []corev1.Volume,
	volumeMounts []corev1.VolumeMount,
	containerPorts []corev1.ContainerPort,
) corev1.PodSpec {
	env := []corev1.EnvVar{{
		Name:      envGarageNodeHost,
		ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}},
	}}
	if l := cfg.Logging; l != nil {
		if l.Level != "" {
			env = append(env, corev1.EnvVar{Name: "RUST_LOG", Value: l.Level})
		}
		if l.Syslog {
			env = append(env, corev1.EnvVar{Name: "GARAGE_LOG_TO_SYSLOG", Value: "1"})
		}
		if l.Journald {
			env = append(env, corev1.EnvVar{Name: "GARAGE_LOG_TO_JOURNALD", Value: "1"})
		}
	}
	// Keep ordinary override behavior, but never render a user-controlled config
	// path even if admission was bypassed. Upstream reads consistency_mode and
	// rpc_timeout only from this TOML; trusting the generated config is part of
	// the storage-drain safety proof.
	for i := range cfg.Env {
		if _, reserved := operatorReservedGarageEnv[cfg.Env[i].Name]; !reserved {
			env = append(env, cfg.Env[i])
		}
	}
	appendSecretEnv := func(envName, volumeName, defaultKey string) {
		for i := range volumes {
			secret := volumes[i].Secret
			if volumes[i].Name != volumeName || secret == nil || secret.SecretName == "" {
				continue
			}
			key := defaultKey
			if len(secret.Items) == 1 && secret.Items[0].Key != "" {
				key = secret.Items[0].Key
			}
			env = append(env, corev1.EnvVar{
				Name: envName,
				ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secret.SecretName},
					Key:                  key,
				}},
			})
			return
		}
	}
	// SecretKeyRef environment values avoid upstream Garage's strict 0600 file
	// ownership trap for non-root pods. The referenced Secrets are immutable and
	// content-addressed, so this remains a restart-only credential contract.
	appendSecretEnv(envGarageRPCSecret, RPCSecretKey, RPCSecretKey)
	appendSecretEnv(envGarageAdminToken, DefaultAdminTokenKey, DefaultAdminTokenKey)
	appendSecretEnv(envGarageMetricsToken, metricsTokenVolumeName, metricsTokenVolumeName)
	env = append(env, corev1.EnvVar{Name: envGarageConfigFile, Value: garageConfigFileLocation})

	container := corev1.Container{
		Name:            defaultAppName,
		Image:           cfg.Image,
		ImagePullPolicy: cfg.ImagePullPolicy,
		Command:         []string{"/garage", "server"},
		Ports:           containerPorts,
		VolumeMounts:    volumeMounts,
		Env:             env,
		EnvFrom:         safeGarageEnvFrom(cfg.EnvFrom),
		Resources:       cfg.Resources,
	}
	if cfg.ContainerSecurityContext != nil {
		container.SecurityContext = cfg.ContainerSecurityContext
	}

	// Readiness probe on the gateway tier only: a bind-only TCP check on :3900
	// (Garage has bound the S3 listener), unless overridden by
	// spec.gateway.readinessProbe (cfg.ReadinessProbe).
	//
	// Deliberately NOT a serving-aware /health probe by default. /health is a
	// cluster-wide CONSISTENT write-quorum signal: at replication.factor=2,
	// losing a single storage node drops every partition below write-quorum, so
	// /health returns 503 on EVERY node (and during federation bootstrap before
	// remote peers join). Gating readiness on that would mark all gateways
	// NotReady and — behind a publishNotReadyAddresses=false Service like the
	// Tailscale anycast — withdraw the entire anycast, taking down READS too,
	// even though read_quorum=1 means reads still work. That is the opposite of
	// the resilience goal (keep serving reads when a region's storage is lost).
	// When a gateway truly can't reach any storage, all gateways can't (shared
	// cluster), so withdrawing them yields no failover benefit. The /health
	// signal therefore lives in MONITORING (the chart's GarageClusterUnavailable alert),
	// not readiness. A cluster that wants a custom serving-aware gate (e.g. an
	// exec probe on read-capability) can set spec.gateway.readinessProbe.
	//
	// Storage pods intentionally get no probe: their headless RPC Service sets
	// PublishNotReadyAddresses=true for federation bootstrap, so readiness is
	// ignored anyway.
	//
	// preStop is intentionally absent: the upstream `dxflrs/garage` image is
	// distroless (no `sh`, no `sleep`), so an exec preStop can't delay
	// SIGTERM. The default terminationGracePeriodSeconds of 30 is acceptable
	// for typical rollouts; in-flight requests on a terminating gateway pod
	// can still see RSTs if endpoint-slice propagation lags SIGTERM, but
	// that's a documented edge case requiring a non-distroless base image
	// to fix properly.
	if cfg.IsGateway {
		if cfg.ReadinessProbe != nil {
			container.ReadinessProbe = cfg.ReadinessProbe
		} else {
			container.ReadinessProbe = &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					TCPSocket: &corev1.TCPSocketAction{
						Port: intstr.FromString(s3PortName),
					},
				},
				InitialDelaySeconds: 2,
				PeriodSeconds:       5,
				TimeoutSeconds:      3,
				FailureThreshold:    6,
			}
		}
	}

	podSpec := corev1.PodSpec{
		Containers:         []corev1.Container{container},
		Volumes:            volumes,
		ServiceAccountName: cfg.ServiceAccountName,
		NodeSelector:       cfg.NodeSelector,
		Tolerations:        cfg.Tolerations,
		Affinity:           cfg.Affinity,
		ImagePullSecrets:   cfg.ImagePullSecrets,
	}

	// With discovery on, leave the field unset rather than true so the
	// ServiceAccount's own automountServiceAccountToken still applies.
	if !cfg.KubernetesDiscovery {
		podSpec.AutomountServiceAccountToken = ptr.To(false)
	}
	if cfg.SecurityContext != nil {
		podSpec.SecurityContext = cfg.SecurityContext
	}
	if cfg.HostUsers != nil {
		podSpec.HostUsers = ptr.To(*cfg.HostUsers)
	}
	if cfg.PriorityClassName != "" {
		podSpec.PriorityClassName = cfg.PriorityClassName
	}
	if len(cfg.TopologySpreadConstraints) > 0 {
		podSpec.TopologySpreadConstraints = cfg.TopologySpreadConstraints
	}

	return podSpec
}

// mergeLabels merges user labels with operator-managed base labels. Base labels take
// precedence so users cannot overwrite ownership labels.
func mergeLabels(base, user map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(user))
	for k, v := range user {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// applyNetworkServiceIPFamilies copies spec.network.service IP family fields
// onto desired. Unset fields stay nil/empty so reconcileService leaves the live
// Service unmanaged for those fields. Callers that also set ClusterIP=None
// (headless) keep that value; dual-stack headless Services are valid in
// Kubernetes and produce dual-stack EndpointSlices without allocating ClusterIPs.
func applyNetworkServiceIPFamilies(desired *corev1.Service, cluster *garagev1beta2.GarageCluster) {
	if desired == nil || cluster == nil || cluster.Spec.Network.Service == nil {
		return
	}
	cfg := cluster.Spec.Network.Service
	if cfg.IPFamilyPolicy != nil {
		policy := *cfg.IPFamilyPolicy
		desired.Spec.IPFamilyPolicy = &policy
	}
	if len(cfg.IPFamilies) > 0 {
		desired.Spec.IPFamilies = append([]corev1.IPFamily(nil), cfg.IPFamilies...)
	}
}

// reconcileService creates or updates a Service. On update, only mutable fields are
// written back to avoid overwriting immutable fields (ClusterIP) or Kubernetes-allocated
// values (NodePort when BasePort is not configured).
func reconcileService(ctx context.Context, c client.Client, desired *corev1.Service, owner client.Object, scheme *runtime.Scheme) error {
	if err := controllerutil.SetControllerReference(owner, desired, scheme); err != nil {
		return err
	}

	existing := &corev1.Service{}
	err := c.Get(ctx, types.NamespacedName{Name: desired.Name, Namespace: desired.Namespace}, existing)
	if errors.IsNotFound(err) {
		return c.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(existing, owner) {
		return fmt.Errorf("refusing to mutate Service %s/%s because it is not controlled by exact %T UID %s", existing.Namespace, existing.Name, owner, owner.GetUID())
	}

	existing.OwnerReferences = desired.OwnerReferences
	existing.Spec.Type = desired.Spec.Type
	existing.Spec.Selector = desired.Spec.Selector
	existing.Spec.PublishNotReadyAddresses = desired.Spec.PublishNotReadyAddresses
	existing.Spec.ExternalTrafficPolicy = desired.Spec.ExternalTrafficPolicy
	existing.Spec.LoadBalancerIP = desired.Spec.LoadBalancerIP
	existing.Spec.LoadBalancerSourceRanges = append([]string(nil), desired.Spec.LoadBalancerSourceRanges...)
	// Unset IP family fields are unmanaged: keep the live values.
	if desired.Spec.IPFamilyPolicy != nil {
		existing.Spec.IPFamilyPolicy = desired.Spec.IPFamilyPolicy
	}
	if len(desired.Spec.IPFamilies) > 0 {
		existing.Spec.IPFamilies = desired.Spec.IPFamilies
	}
	// Merge ports: preserve Kubernetes-allocated NodePort values when the desired
	// port has NodePort == 0 (i.e. caller did not request a specific port).
	existing.Spec.Ports = mergeServicePorts(existing.Spec.Ports, desired.Spec.Ports)
	if err := c.Update(ctx, existing); err != nil {
		return err
	}
	return applyOwnedMetadata(ctx, c, existing, desired)
}

// mergeServicePorts merges desired ports into existing, preserving allocated NodePort
// values where the desired port specifies NodePort == 0.
func mergeServicePorts(existing, desired []corev1.ServicePort) []corev1.ServicePort {
	existingByName := make(map[string]corev1.ServicePort, len(existing))
	for _, p := range existing {
		existingByName[p.Name] = p
	}
	merged := make([]corev1.ServicePort, 0, len(desired))
	for _, dp := range desired {
		if dp.NodePort == 0 {
			if ep, ok := existingByName[dp.Name]; ok {
				dp.NodePort = ep.NodePort
			}
		}
		merged = append(merged, dp)
	}
	return merged
}
