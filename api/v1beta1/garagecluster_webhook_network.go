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
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
	"github.com/rajsinghtech/garage-operator/internal/garageversion"
)

func (r *GarageCluster) validateNodeLocalServiceHoldAnnotations() error {
	if r == nil {
		return nil
	}
	hold, holdRequested := r.Annotations[AnnotationNodeLocalOutOfService]
	replace, replaceRequested := r.Annotations[AnnotationNodeLocalReplaceIdentity]
	if holdRequested && replaceRequested {
		return fmt.Errorf("annotations %s and %s cannot be set together; finish or remove one request before starting the other",
			AnnotationNodeLocalOutOfService, AnnotationNodeLocalReplaceIdentity)
	}
	if ack, ackRequested := r.Annotations[AnnotationNodeLocalOutOfServiceAcknowledgeUnverified]; ackRequested {
		if !holdRequested {
			return fmt.Errorf("annotation %s requires %s; set both together and remove both together",
				AnnotationNodeLocalOutOfServiceAcknowledgeUnverified, AnnotationNodeLocalOutOfService)
		}
		if !v1beta2.IsNodeLocalOutOfServiceAcknowledgeUnverifiedValue(ack) {
			return fmt.Errorf("annotation %s must be the held node's exact 64-hex Garage node ID",
				AnnotationNodeLocalOutOfServiceAcknowledgeUnverified)
		}
	}
	pools := r.declaredNodeLocalPoolNames()
	if holdRequested {
		pool, _, ok := v1beta2.ParseNodeLocalOutOfServiceAnnotation(hold)
		if !ok {
			return fmt.Errorf("annotation %s must name one selected pool and Kubernetes Node as pool/node", AnnotationNodeLocalOutOfService)
		}
		if !pools[pool] {
			return fmt.Errorf("annotation %s names pool %q, which is not declared on this GarageCluster", AnnotationNodeLocalOutOfService, pool)
		}
		if len(r.Spec.RemoteClusters) != 0 || r.Spec.ConnectTo != nil {
			return fmt.Errorf("annotation %s currently requires a single-site layout writer", AnnotationNodeLocalOutOfService)
		}
	}
	if replaceRequested {
		pool, _, _, ok := v1beta2.ParseNodeLocalReplaceIdentityAnnotation(replace)
		if !ok {
			return fmt.Errorf("annotation %s must name pool/node/old-64-hex-garage-node-id", AnnotationNodeLocalReplaceIdentity)
		}
		if !pools[pool] {
			return fmt.Errorf("annotation %s names pool %q, which is not declared on this GarageCluster", AnnotationNodeLocalReplaceIdentity, pool)
		}
		if len(r.Spec.RemoteClusters) != 0 || r.Spec.ConnectTo != nil {
			return fmt.Errorf("annotation %s currently requires a single-site layout writer", AnnotationNodeLocalReplaceIdentity)
		}
	}
	return nil
}

func (r *GarageCluster) declaredNodeLocalPoolNames() map[string]bool {
	names := map[string]bool{}
	if r == nil {
		return names
	}
	if raw := r.Annotations[v1beta2AnnotationNodeLocalPoolsData]; raw != "" {
		var pools []v1beta2.NodeLocalPoolSpec
		if err := json.Unmarshal([]byte(raw), &pools); err == nil {
			for i := range pools {
				if pools[i].Name != "" {
					names[pools[i].Name] = true
				}
			}
		}
	}
	return names
}

func validateSupportedPublicEndpoint(endpoint *PublicEndpointConfig, field string) error {
	if endpoint == nil {
		return nil
	}
	if endpoint.Type == publicEndpointTypeExternalIP || endpoint.ExternalIP != nil {
		return fmt.Errorf("%s.externalIP is not supported; use LoadBalancer, NodePort, or set spec.network.rpcPublicAddr", field)
	}
	if endpoint.Type == "Headless" {
		return fmt.Errorf("%s type Headless is not supported: managed pods do not have an externally resolvable per-node DNS address; use LoadBalancer, NodePort, or set spec.network.rpcPublicAddr", field)
	}
	switch endpoint.Type {
	case "LoadBalancer":
		if endpoint.NodePort != nil {
			return fmt.Errorf("%s.nodePort is only valid with type NodePort", field)
		}
	case "NodePort":
		if endpoint.LoadBalancer != nil {
			return fmt.Errorf("%s.loadBalancer is only valid with type LoadBalancer", field)
		}
		if endpoint.NodePort == nil || len(endpoint.NodePort.ExternalAddresses) == 0 {
			return fmt.Errorf("%s.nodePort.externalAddresses must contain at least one externally reachable address", field)
		}
	default:
		return fmt.Errorf("%s.type must be LoadBalancer or NodePort", field)
	}
	return nil
}

// ValidateSupportedPublicEndpoint applies the public endpoint contract during
// reconciliation as well as admission, so directly persisted legacy objects
// cannot silently select an unimplemented exposure mode.
func ValidateSupportedPublicEndpoint(endpoint *PublicEndpointConfig, field string) error {
	return validateSupportedPublicEndpoint(endpoint, field)
}

func validateServiceConfig(service *ServiceConfig) error {
	if service == nil {
		return nil
	}
	serviceType := service.Type
	if serviceType == "" {
		serviceType = corev1.ServiceTypeClusterIP
	}
	if (service.LoadBalancerIP != "" || len(service.LoadBalancerSourceRanges) > 0) && serviceType != corev1.ServiceTypeLoadBalancer {
		return fmt.Errorf("spec.network.service loadBalancerIP and loadBalancerSourceRanges require type: LoadBalancer")
	}
	if service.ExternalTrafficPolicy != "" {
		if service.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyCluster && service.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
			return fmt.Errorf("spec.network.service.externalTrafficPolicy must be Cluster or Local")
		}
		if serviceType != corev1.ServiceTypeLoadBalancer && serviceType != corev1.ServiceTypeNodePort {
			return fmt.Errorf("spec.network.service.externalTrafficPolicy requires type: LoadBalancer or NodePort")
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
		return fmt.Errorf("%s must be at most %d so every managed StatefulSet Pod and GarageNode name remains a valid Kubernetes label; v1beta2 storage.nodeLocalPools cardinality is selector-driven and is not subject to this limit", field, maxManagedTierReplicas)
	}
	return nil
}

// publicEndpointFieldNames lists the v2.5+ public-endpoint spec fields that
// are set on r, using their CRD paths.
func publicEndpointFieldNames(r *GarageCluster) []string {
	var fields []string
	if r.Spec.S3API != nil {
		if strings.TrimSpace(r.Spec.S3API.PublicEndpoint) != "" {
			fields = append(fields, "spec.s3Api.publicEndpoint")
		}
		if r.Spec.S3API.PublicEndpointPathStyle != nil {
			fields = append(fields, "spec.s3Api.publicEndpointPathStyle")
		}
	}
	if r.Spec.K2VAPI != nil && strings.TrimSpace(r.Spec.K2VAPI.PublicEndpoint) != "" {
		fields = append(fields, "spec.k2vApi.publicEndpoint")
	}
	return fields
}

// validatePublicEndpointURLs checks that configured public endpoints are
// complete URLs with a scheme and host, matching Garage's
// deserialize_public_endpoint (src/util/config.rs).
func validatePublicEndpointURLs(r *GarageCluster) error {
	if r.Spec.S3API != nil {
		if err := validateGaragePublicEndpointURL(r.Spec.S3API.PublicEndpoint, "spec.s3Api.publicEndpoint"); err != nil {
			return err
		}
	}
	if r.Spec.K2VAPI != nil {
		if err := validateGaragePublicEndpointURL(r.Spec.K2VAPI.PublicEndpoint, "spec.k2vApi.publicEndpoint"); err != nil {
			return err
		}
	}
	return nil
}

func validateGaragePublicEndpointURL(value, field string) error {
	return garageconfig.ValidateGaragePublicEndpointURL(value, field)
}

func publicEndpointAdmissionWarnings(r *GarageCluster) admission.Warnings {
	var warnings admission.Warnings
	if w := garageversion.PublicEndpointImageWarning(r.Spec.Image, publicEndpointFieldNames(r)); w != "" {
		warnings = append(warnings, w)
	}
	if r.Spec.S3API != nil && r.Spec.S3API.PublicEndpointPathStyle != nil && !*r.Spec.S3API.PublicEndpointPathStyle &&
		(r.Spec.S3API.RootDomain == "") {
		warnings = append(warnings, "spec.s3Api.publicEndpointPathStyle is false but spec.s3Api.rootDomain is not set; Garage v2.5.0 and newer refuse to start unless rootDomain is configured when path-style is disabled")
	}
	return warnings
}

// discoveryAdmissionWarnings warns about a Garage release that panics at start
// when discovery is configured (v2.3.0, v2.4.0) and about the RBAC that Garage's
// native Kubernetes discovery needs. The image is judged by its tag only; digest-
// only references are covered at runtime by the DiscoveryCompatible condition.
func discoveryAdmissionWarnings(r *GarageCluster) admission.Warnings {
	discovery := r.Spec.Discovery
	if discovery == nil {
		return nil
	}
	in := garageversion.DiscoverySpec{
		Namespace:          r.Namespace,
		Image:              r.Spec.Image,
		ServiceAccountName: r.Spec.ServiceAccountName,
		ConsulEnabled:      discovery.Consul != nil && discovery.Consul.Enabled != nil && *discovery.Consul.Enabled,
	}
	if k8s := discovery.Kubernetes; k8s != nil && k8s.Enabled != nil && *k8s.Enabled {
		in.KubernetesEnabled = true
		in.KubernetesNamespace = k8s.Namespace
		in.KubernetesSkipCRD = k8s.SkipCRD
	}
	return admission.Warnings(garageversion.DiscoveryWarnings(in))
}

func validateConsulDiscoveryConfig(discovery *DiscoveryConfig) (admission.Warnings, error) {
	var warnings admission.Warnings
	if discovery == nil || discovery.Consul == nil || discovery.Consul.Enabled == nil || !*discovery.Consul.Enabled {
		return warnings, nil
	}
	consul := discovery.Consul
	if strings.TrimSpace(consul.HTTPAddr) == "" {
		return warnings, fmt.Errorf("spec.discovery.consul.httpAddr is required when Consul discovery is enabled")
	}
	if strings.TrimSpace(consul.ServiceName) == "" {
		return warnings, fmt.Errorf("spec.discovery.consul.serviceName is required when Consul discovery is enabled")
	}
	if consul.CACert != "" {
		return warnings, fmt.Errorf("spec.discovery.consul.caCert cannot embed a certificate: Garage expects ca_cert to be a file path; use caCertSecretRef")
	}
	if (consul.ClientCertSecretRef == nil) != (consul.ClientKeySecretRef == nil) {
		return warnings, fmt.Errorf("spec.discovery.consul.clientCertSecretRef and clientKeySecretRef must be configured together")
	}
	api := consul.API
	if api == "" {
		api = "catalog"
	}
	if api == "agent" && consul.ClientCertSecretRef != nil {
		return warnings, fmt.Errorf("spec.discovery.consul client certificate authentication is supported only with api: catalog; Garage ignores it for api: agent")
	}
	if consul.TLSSkipVerify && consul.CACertSecretRef != nil {
		warnings = append(warnings, "spec.discovery.consul.caCertSecretRef is ignored by Garage while tlsSkipVerify is true")
	}
	if api == "catalog" && consul.TokenSecretRef != nil {
		warnings = append(warnings, "Consul catalog ACL tokens require Garage >=2.3; use api: agent when retaining compatibility with Garage 2.0-2.2")
	}
	return warnings, nil
}

const maximumGarageEnvironmentEntries = garageconfig.MaximumGarageEnvironmentEntries

func validateGarageEnvironment(env []corev1.EnvVar, envFrom []corev1.EnvFromSource, field string) error {
	return garageconfig.ValidateGarageEnvironment(env, envFrom, field)
}

func neutralizeLegacyGarageEnvironmentForValidation(
	field string,
	oldEnv, newEnv []corev1.EnvVar,
	oldEnvFrom, newEnvFrom []corev1.EnvFromSource,
) ([]corev1.EnvVar, []corev1.EnvFromSource, admission.Warnings, error) {
	safeEnv, safeEnvFrom, warnings, err := garageconfig.NeutralizeLegacyGarageEnvironmentForValidation(
		field, oldEnv, newEnv, oldEnvFrom, newEnvFrom,
	)
	return safeEnv, safeEnvFrom, admission.Warnings(warnings), err
}

// validatePreservedV1Beta2GarageEnvironments closes a conversion-webhook
// blind spot. A v1beta1 view carries v1beta2-only node-local pools and gateway
// fields in reserved annotations, so validating only the visible v1beta1
// fields would let an unsafe Garage credential override survive a legacy
// read/write or an Equivalent-version admission request.
func (r *GarageCluster) validatePreservedV1Beta2GarageEnvironments() error {
	if r == nil || r.Annotations == nil {
		return nil
	}
	if raw := r.Annotations[v1beta2AnnotationNodeLocalPoolsData]; raw != "" {
		var pools []v1beta2.NodeLocalPoolSpec
		if err := json.Unmarshal([]byte(raw), &pools); err != nil {
			return fmt.Errorf("decode %s for environment validation: %w", v1beta2AnnotationNodeLocalPoolsData, err)
		}
		for i := range pools {
			if pools[i].PodTemplate == nil {
				continue
			}
			if err := validateGarageEnvironment(
				pools[i].PodTemplate.Env,
				pools[i].PodTemplate.EnvFrom,
				fmt.Sprintf("%s[%q].podTemplate", v1beta2AnnotationNodeLocalPoolsData, pools[i].Name),
			); err != nil {
				return err
			}
		}
	}
	if raw := r.Annotations[v1beta2AnnotationGatewayTierData]; raw != "" {
		var gateway v1beta2.GatewaySpec
		if err := json.Unmarshal([]byte(raw), &gateway); err != nil {
			return fmt.Errorf("decode %s for environment validation: %w", v1beta2AnnotationGatewayTierData, err)
		}
		if err := validateGarageEnvironment(
			gateway.Env,
			gateway.EnvFrom,
			v1beta2AnnotationGatewayTierData,
		); err != nil {
			return err
		}
	}
	return nil
}

func neutralizeLegacyV1Beta1GarageClusterEnvironmentsForValidation(
	oldCluster, validationCluster *GarageCluster,
) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	safeEnv, safeEnvFrom, storageWarnings, err := neutralizeLegacyGarageEnvironmentForValidation(
		"spec.storage",
		oldCluster.Spec.Storage.Env, validationCluster.Spec.Storage.Env,
		oldCluster.Spec.Storage.EnvFrom, validationCluster.Spec.Storage.EnvFrom,
	)
	if err != nil {
		return warnings, err
	}
	validationCluster.Spec.Storage.Env = safeEnv
	validationCluster.Spec.Storage.EnvFrom = safeEnvFrom
	warnings = append(warnings, storageWarnings...)

	oldRaw := oldCluster.Annotations[v1beta2AnnotationGatewayTierData]
	newRaw := validationCluster.Annotations[v1beta2AnnotationGatewayTierData]
	if oldRaw == "" || newRaw == "" {
		return warnings, nil
	}
	var oldGateway, newGateway v1beta2.GatewaySpec
	if err := json.Unmarshal([]byte(oldRaw), &oldGateway); err != nil {
		return warnings, fmt.Errorf("decode old %s for legacy environment validation: %w", v1beta2AnnotationGatewayTierData, err)
	}
	if err := json.Unmarshal([]byte(newRaw), &newGateway); err != nil {
		return warnings, fmt.Errorf("decode new %s for legacy environment validation: %w", v1beta2AnnotationGatewayTierData, err)
	}
	safeEnv, safeEnvFrom, gatewayWarnings, err := neutralizeLegacyGarageEnvironmentForValidation(
		v1beta2AnnotationGatewayTierData,
		oldGateway.Env, newGateway.Env,
		oldGateway.EnvFrom, newGateway.EnvFrom,
	)
	if err != nil {
		return warnings, err
	}
	newGateway.Env = safeEnv
	newGateway.EnvFrom = safeEnvFrom
	sanitized, err := json.Marshal(&newGateway)
	if err != nil {
		return warnings, fmt.Errorf("encode %s after legacy environment validation: %w", v1beta2AnnotationGatewayTierData, err)
	}
	if validationCluster.Annotations == nil {
		validationCluster.Annotations = map[string]string{}
	}
	validationCluster.Annotations[v1beta2AnnotationGatewayTierData] = string(sanitized)
	warnings = append(warnings, gatewayWarnings...)
	return warnings, nil
}

func neutralizeLegacyV1Beta1GarageClusterReplicaBoundForValidation(
	oldCluster, validationCluster *GarageCluster,
) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil ||
		oldCluster.Spec.Replicas <= maxManagedTierReplicas ||
		validationCluster.Spec.Replicas <= maxManagedTierReplicas {
		return nil, nil
	}
	if validationCluster.Spec.Replicas > oldCluster.Spec.Replicas {
		return nil, fmt.Errorf(
			"spec.replicas exceeds the supported maximum %d and may only remain unchanged or decrease until it is within the bound",
			maxManagedTierReplicas,
		)
	}
	validationCluster.Spec.Replicas = maxManagedTierReplicas
	return admission.Warnings{fmt.Sprintf(
		"spec.replicas exceeds the supported maximum %d; this non-expanding update is temporarily tolerated so replicas can be retired",
		maxManagedTierReplicas,
	)}, nil
}

func (r *GarageCluster) validateRemoteClusters(allowUnchangedLegacy ...bool) error {
	allowLegacy := len(allowUnchangedLegacy) > 0 && allowUnchangedLegacy[0]
	names := make(map[string]int, len(r.Spec.RemoteClusters))
	zones := make(map[string]int, len(r.Spec.RemoteClusters))
	for i := range r.Spec.RemoteClusters {
		remote := &r.Spec.RemoteClusters[i]
		if !allowLegacy && remote.DefaultCapacity != nil {
			return fmt.Errorf("spec.remoteClusters[%d].defaultCapacity is not supported; remote role capacity is owned by the source cluster layout", i)
		}
		name := strings.TrimSpace(remote.Name)
		zone := strings.TrimSpace(remote.Zone)
		if name == "" || zone == "" {
			return fmt.Errorf("spec.remoteClusters[%d] name and zone must not be empty or whitespace", i)
		}
		if previous, duplicate := names[name]; duplicate {
			return fmt.Errorf("spec.remoteClusters[%d].name %q duplicates spec.remoteClusters[%d]; remote names must be unique", i, name, previous)
		}
		names[name] = i
		if previous, duplicate := zones[zone]; duplicate {
			return fmt.Errorf("spec.remoteClusters[%d].zone %q duplicates spec.remoteClusters[%d]; each physical Garage site must have a unique zone", i, zone, previous)
		}
		zones[zone] = i
		if !allowLegacy {
			if err := garageconfig.ValidateAdminAPIEndpoint(
				remote.Connection.AdminAPIEndpoint,
				fmt.Sprintf("spec.remoteClusters[%d].connection.adminApiEndpoint", i),
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNoOperatorReservedLayoutTags(tags []string, field string) error {
	return garageconfig.ValidateNoOperatorReservedLayoutTags(tags, field)
}

func (r *GarageCluster) effectiveStorageLayoutPolicy() string {
	if r.Spec.Storage.LayoutPolicy != "" {
		return r.Spec.Storage.LayoutPolicy
	}
	return r.Spec.LayoutPolicy
}

func (r *GarageCluster) hasPreservedNodeLocalPools() bool {
	return r != nil &&
		r.Annotations[v1beta2AnnotationNodeLocalPoolsData] != "" &&
		annotationContainsNodeLocalPools(r.Annotations[v1beta2AnnotationGatewayTierPresent])
}

func (r *GarageCluster) isMetadataEphemeral() bool {
	return r.Spec.Storage.Metadata != nil && r.Spec.Storage.Metadata.Type == VolumeTypeEmptyDir
}

func (r *GarageCluster) isDataEphemeral() bool {
	return r.Spec.Storage.Data != nil && r.Spec.Storage.Data.Type == VolumeTypeEmptyDir
}

// isManagementHandle reports whether this v1beta1 view is a connection-only
// management handle (#269): no gateway, no storage tier, connectTo set. This is
// the v1beta1 projection of a tier-less v1beta2 handle (the storage version),
// surfaced here through the conversion webhook.
func (r *GarageCluster) isManagementHandle() bool {
	return !r.Spec.Gateway &&
		r.Spec.ConnectTo != nil &&
		r.Spec.Replicas == 0 &&
		r.Spec.Storage.Metadata == nil &&
		r.Spec.Storage.Data == nil
}

func (r *GarageCluster) validateGateway(allowUnchangedLegacy ...bool) error {
	allowLegacy := len(allowUnchangedLegacy) > 0 && allowUnchangedLegacy[0]
	if r.Spec.ConnectTo != nil && r.Spec.ConnectTo.ClusterRef != nil &&
		r.Spec.ConnectTo.ClusterRef.Namespace != "" && r.Spec.ConnectTo.ClusterRef.Namespace != r.Namespace {
		return fmt.Errorf("connectTo.clusterRef.namespace must be empty or match metadata.namespace; cross-namespace credential and layout inheritance is not permitted")
	}
	if r.Spec.Gateway {
		if fields := v1Beta1IgnoredGatewayStorageFields(r); len(fields) > 0 {
			return v1Beta1IgnoredGatewayStorageError(fields[0])
		}
		if r.Spec.ConnectTo == nil {
			return fmt.Errorf("connectTo is required when gateway is true")
		}
		if r.Spec.Network.RPCSecretRef == nil && r.Spec.ConnectTo.RPCSecretRef == nil && r.Spec.ConnectTo.ClusterRef == nil {
			return fmt.Errorf("gateway connectTo requires clusterRef, connectTo.rpcSecretRef, or network.rpcSecretRef; bootstrapPeers and adminApiEndpoint do not provide the shared RPC identity")
		}
		if metadata := r.Spec.Storage.Metadata; metadata != nil {
			if len(metadata.Paths) > 0 {
				return fmt.Errorf("storage.metadata.paths: paths is only valid for storage data volumes")
			}
			if err := r.validateVolumeConfig(metadata, "metadata"); err != nil {
				return err
			}
		}
	} else {
		// connectTo without a gateway is allowed only for a management handle
		// (no storage tier either): a connection-only CR that manages an external
		// Garage's Admin-API state. This is the v1beta2 shape (#269) seen here via
		// the conversion webhook (matchPolicy: Equivalent) — the storage version
		// is v1beta2, so a handle converts to a v1beta1 view with gateway=false,
		// no storage, and connectTo set. Anything else with connectTo but no
		// gateway is still rejected.
		if r.Spec.ConnectTo != nil && !r.isManagementHandle() {
			return fmt.Errorf("connectTo can only be specified when gateway is true, or on a tier-less management handle")
		}
	}

	if r.Spec.ConnectTo != nil {
		if !allowLegacy && r.Spec.ConnectTo.ClusterRef != nil {
			if err := ValidateClusterReference(*r.Spec.ConnectTo.ClusterRef, "spec.connectTo.clusterRef"); err != nil {
				return err
			}
		}
		if !allowLegacy {
			if err := garageconfig.ValidateAdminAPIEndpoint(r.Spec.ConnectTo.AdminAPIEndpoint, "spec.connectTo.adminApiEndpoint"); err != nil {
				return err
			}
		}
		// A management handle needs an Admin-API path; a gateway needs an RPC path.
		// adminApiEndpoint is a valid handle path (the common Helm-adoption case).
		if r.Spec.ConnectTo.ClusterRef == nil &&
			r.Spec.ConnectTo.RPCSecretRef == nil &&
			len(r.Spec.ConnectTo.BootstrapPeers) == 0 &&
			r.Spec.ConnectTo.AdminAPIEndpoint == "" {
			return fmt.Errorf("connectTo must specify clusterRef, rpcSecretRef, bootstrapPeers, or adminApiEndpoint")
		}
	}

	return nil
}

func (r *GarageCluster) validateAPIs() error {
	if r.isManagementHandle() {
		return nil
	}
	listeners := make([]garageconfig.ListenerPort, 0, 5)
	add := func(address string, configuredPort, defaultPort int32, field string) error {
		port, err := garageconfig.ManagedBindPort(address, configuredPort, defaultPort, field)
		if err != nil {
			return err
		}
		listeners = append(listeners, garageconfig.ListenerPort{Field: field, Port: port})
		return nil
	}
	if err := add(r.Spec.Network.RPCBindAddress, r.Spec.Network.RPCBindPort, 3901, "spec.network.rpcBindAddress"); err != nil {
		return err
	}
	if r.Spec.S3API == nil {
		listeners = append(listeners, garageconfig.ListenerPort{Field: "spec.s3Api.bindAddress", Port: 3900})
	} else if err := add(r.Spec.S3API.BindAddress, r.Spec.S3API.BindPort, 3900, "spec.s3Api.bindAddress"); err != nil {
		return err
	}
	if r.Spec.K2VAPI != nil {
		if err := add(r.Spec.K2VAPI.BindAddress, r.Spec.K2VAPI.BindPort, 3904, "spec.k2vApi.bindAddress"); err != nil {
			return err
		}
	}
	if r.Spec.WebAPI == nil {
		listeners = append(listeners, garageconfig.ListenerPort{Field: "spec.webApi.bindAddress", Port: 3902})
	} else if r.Spec.WebAPI.Enabled == nil || *r.Spec.WebAPI.Enabled {
		if err := add(r.Spec.WebAPI.BindAddress, r.Spec.WebAPI.BindPort, 3902, "spec.webApi.bindAddress"); err != nil {
			return err
		}
	}
	if r.Spec.Admin == nil {
		listeners = append(listeners, garageconfig.ListenerPort{Field: "spec.admin.bindAddress", Port: 3903})
	} else if err := add(r.Spec.Admin.BindAddress, r.Spec.Admin.BindPort, 3903, "spec.admin.bindAddress"); err != nil {
		return err
	}
	return garageconfig.ValidateDistinctListenerPorts(listeners)
}

func (r *GarageCluster) validateGarageConfigValues() error {
	if r.Spec.Network.RPCPingTimeout != nil {
		if err := garageconfig.ValidateRPCDuration(r.Spec.Network.RPCPingTimeout.Duration, "spec.network.rpcPingTimeout"); err != nil {
			return err
		}
	}
	if r.Spec.Network.RPCTimeout != nil {
		if err := garageconfig.ValidateRPCDuration(r.Spec.Network.RPCTimeout.Duration, "spec.network.rpcTimeout"); err != nil {
			return err
		}
	}
	if err := garageconfig.ValidateMetadataSnapshotInterval(
		r.Spec.Storage.MetadataAutoSnapshotInterval,
		"spec.storage.metadataAutoSnapshotInterval",
	); err != nil {
		return err
	}
	if r.Spec.Database != nil {
		if err := validatePositiveQuantity(r.Spec.Database.LMDBMapSize, "spec.database.lmdbMapSize"); err != nil {
			return err
		}
		if err := validatePositiveQuantity(r.Spec.Database.FjallBlockCacheSize, "spec.database.fjallBlockCacheSize"); err != nil {
			return err
		}
	}
	if r.Spec.Blocks != nil {
		if err := validatePositiveQuantity(r.Spec.Blocks.Size, "spec.blocks.size"); err != nil {
			return err
		}
		if err := validatePositiveQuantity(r.Spec.Blocks.RAMBufferMax, "spec.blocks.ramBufferMax"); err != nil {
			return err
		}
		if r.Spec.Blocks.CompressionLevel != nil {
			if err := garageconfig.ValidateCompressionLevel(*r.Spec.Blocks.CompressionLevel, "spec.blocks.compressionLevel"); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateBindAddress is retained for focused package tests and delegates to
// the shared managed-listener contract used by every API endpoint.
func validateBindAddress(addr, field string) error {
	if addr == "" {
		return fmt.Errorf("%s.bindAddress must not be empty", field)
	}
	_, err := garageconfig.ManagedBindPort(addr, 0, 3900, field+".bindAddress")
	return err
}

func validatePositiveQuantity(value *resource.Quantity, field string) error {
	return garageconfig.ValidatePositiveQuantity(value, field)
}

func (r *GarageCluster) validateLayoutManagement() error {
	lm := r.Spec.LayoutManagement
	if lm == nil {
		return nil
	}

	if lm.MinNodesHealthy < 0 { //nolint:staticcheck
		return fmt.Errorf("layoutManagement.minNodesHealthy: must be non-negative, got %d", lm.MinNodesHealthy) //nolint:staticcheck
	}

	// The CRD's enum and CEL rules enforce these at the API server; checking here
	// as well keeps direct webhook callers and unit tests honest.
	switch lm.SiteRole {
	case "", LayoutSiteRoleWriter:
	case LayoutSiteRoleFollower:
		if len(r.Spec.RemoteClusters) == 0 {
			return fmt.Errorf("layoutManagement.siteRole: Follower requires at least one remoteClusters entry (a Follower with nothing to follow is a cluster nobody can assign roles to)")
		}
		if r.Spec.ConnectTo != nil {
			return fmt.Errorf("layoutManagement.siteRole: Follower is not supported with connectTo; edge gateways and management handles act on their layout owner")
		}
	default:
		return fmt.Errorf("layoutManagement.siteRole: unsupported value %q (must be %s or %s)", lm.SiteRole, LayoutSiteRoleWriter, LayoutSiteRoleFollower)
	}

	// A v1beta2 object with storage.nodeLocalPools is admitted through this equivalent
	// v1beta1 webhook after conversion. Pool cardinality comes from selected
	// Kubernetes Nodes, so the projected spec.replicas is not a sound upper bound.
	if lm.MinNodesHealthy > 0 && !r.hasPreservedNodeLocalPools() { //nolint:staticcheck
		replicas := int(r.Spec.Replicas)
		if lm.MinNodesHealthy > replicas { //nolint:staticcheck
			return fmt.Errorf("layoutManagement.minNodesHealthy (%d) cannot exceed replicas (%d) — layout changes would never be applied", lm.MinNodesHealthy, replicas) //nolint:staticcheck
		}
	}

	return nil
}
