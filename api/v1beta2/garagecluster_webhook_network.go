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
	"net"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
	"github.com/rajsinghtech/garage-operator/internal/garageversion"
)

func validateSupportedPublicEndpoint(endpoint *PublicEndpointConfig, field string) error {
	if endpoint == nil {
		return nil
	}
	if endpoint.Type == "ExternalIP" || endpoint.ExternalIP != nil {
		return fmt.Errorf("%s.externalIP is not supported; use LoadBalancer, NodePort, or set spec.network.rpcPublicAddr", field)
	}
	if endpoint.Type == "Headless" {
		return fmt.Errorf("%s type Headless is not supported: managed pods do not have an externally resolvable per-node DNS address; use LoadBalancer, NodePort, or set spec.network.rpcPublicAddr", field)
	}
	switch endpoint.Type {
	case string(corev1.ServiceTypeLoadBalancer):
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

// ValidateSupportedPublicEndpoint applies the same fail-closed endpoint
// contract to reconciliation of objects that bypassed current admission.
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

func neutralizeLegacyGarageClusterEnvironmentsForValidation(
	oldCluster, validationCluster *GarageCluster,
) (admission.Warnings, error) {
	if oldCluster == nil || validationCluster == nil {
		return nil, nil
	}
	var warnings admission.Warnings
	if oldCluster.Spec.Storage != nil && validationCluster.Spec.Storage != nil {
		safeEnv, safeEnvFrom, fieldWarnings, err := neutralizeLegacyGarageEnvironmentForValidation(
			"spec.storage",
			oldCluster.Spec.Storage.Env, validationCluster.Spec.Storage.Env,
			oldCluster.Spec.Storage.EnvFrom, validationCluster.Spec.Storage.EnvFrom,
		)
		if err != nil {
			return warnings, err
		}
		validationCluster.Spec.Storage.Env = safeEnv
		validationCluster.Spec.Storage.EnvFrom = safeEnvFrom
		warnings = append(warnings, fieldWarnings...)
	}
	if oldCluster.Spec.Gateway != nil && validationCluster.Spec.Gateway != nil {
		safeEnv, safeEnvFrom, fieldWarnings, err := neutralizeLegacyGarageEnvironmentForValidation(
			"spec.gateway",
			oldCluster.Spec.Gateway.Env, validationCluster.Spec.Gateway.Env,
			oldCluster.Spec.Gateway.EnvFrom, validationCluster.Spec.Gateway.EnvFrom,
		)
		if err != nil {
			return warnings, err
		}
		validationCluster.Spec.Gateway.Env = safeEnv
		validationCluster.Spec.Gateway.EnvFrom = safeEnvFrom
		warnings = append(warnings, fieldWarnings...)
	}
	return warnings, nil
}

func (r *GarageCluster) validateRemoteClusters() error {
	return r.validateRemoteClustersWithOptions(false)
}

func (r *GarageCluster) validateRemoteClustersWithOptions(allowUnchangedLegacy bool) error {
	names := make(map[string]int, len(r.Spec.RemoteClusters))
	zones := make(map[string]int, len(r.Spec.RemoteClusters))
	for i := range r.Spec.RemoteClusters {
		remote := &r.Spec.RemoteClusters[i]
		if !allowUnchangedLegacy && remote.DefaultCapacity != nil {
			return fmt.Errorf("spec.remoteClusters[%d].defaultCapacity is not supported; remote role capacity is owned by the source cluster layout", i)
		}
		name := strings.TrimSpace(remote.Name)
		zone := strings.TrimSpace(remote.Zone)
		if name == "" {
			return fmt.Errorf("spec.remoteClusters[%d].name must not be empty or whitespace", i)
		}
		if previous, duplicate := names[name]; duplicate {
			return fmt.Errorf("spec.remoteClusters[%d].name %q duplicates spec.remoteClusters[%d]; remote names are cleanup ownership tags and must be unique", i, name, previous)
		}
		names[name] = i
		if zone == "" {
			return fmt.Errorf("spec.remoteClusters[%d].zone must not be empty or whitespace", i)
		}
		if previous, duplicate := zones[zone]; duplicate {
			return fmt.Errorf("spec.remoteClusters[%d].zone %q duplicates spec.remoteClusters[%d]; each physical Garage site must have a unique zone", i, zone, previous)
		}
		zones[zone] = i
		if !allowUnchangedLegacy {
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

func (r *GarageCluster) validateConnectTo() error {
	return r.validateConnectToWithOptions(false)
}

func (r *GarageCluster) validateConnectToWithOptions(allowUnchangedLegacy bool) error {
	if r.Spec.ConnectTo == nil {
		return nil
	}
	c := r.Spec.ConnectTo
	if !allowUnchangedLegacy {
		if c.ClusterRef != nil && c.ClusterRef.KubeConfigSecretRef != nil {
			return fmt.Errorf("spec.connectTo.clusterRef.kubeConfigSecretRef is not supported; the operator can reference GarageClusters only through its configured Kubernetes client")
		}
		if c.ClusterRef != nil {
			if err := garageconfig.ValidateNamespacedObjectReference(c.ClusterRef.Name, c.ClusterRef.Namespace, "spec.connectTo.clusterRef"); err != nil {
				return err
			}
		}
		if err := garageconfig.ValidateAdminAPIEndpoint(c.AdminAPIEndpoint, "spec.connectTo.adminApiEndpoint"); err != nil {
			return err
		}
	}
	if c.ClusterRef != nil && c.ClusterRef.Namespace != "" && c.ClusterRef.Namespace != r.Namespace {
		return fmt.Errorf("connectTo.clusterRef.namespace must be empty or match metadata.namespace; cross-namespace credential and layout inheritance is not permitted")
	}
	if c.ClusterRef == nil && c.RPCSecretRef == nil && len(c.BootstrapPeers) == 0 && c.AdminAPIEndpoint == "" {
		return fmt.Errorf("connectTo must specify clusterRef, rpcSecretRef, bootstrapPeers, or adminApiEndpoint")
	}
	if r.HasGatewayTier() && r.Spec.Network.RPCSecretRef == nil && c.RPCSecretRef == nil && c.ClusterRef == nil {
		return fmt.Errorf("gateway connectTo requires clusterRef, connectTo.rpcSecretRef, or network.rpcSecretRef; bootstrapPeers and adminApiEndpoint do not provide the shared RPC identity")
	}
	// A management handle (connectTo only, no tiers) must carry an Admin-API path
	// so the operator has something to dial: an external endpoint + token, or a
	// clusterRef to a sibling GarageCluster. rpcSecretRef/bootstrapPeers alone
	// only wire RPC and give no Admin API to manage buckets/keys/layout (#269).
	if r.IsManagementHandle() {
		hasEndpoint := c.AdminAPIEndpoint != "" && c.AdminTokenSecretRef != nil
		if !hasEndpoint && c.ClusterRef == nil {
			return fmt.Errorf("management handle (spec.connectTo without storage/gateway) requires clusterRef, or adminApiEndpoint together with adminTokenSecretRef")
		}
	}
	return nil
}

func (r *GarageCluster) validateAPIs() error {
	if r.Spec.Network.RPCPublicAddrSubnet != "" {
		if _, _, err := net.ParseCIDR(r.Spec.Network.RPCPublicAddrSubnet); err != nil {
			return fmt.Errorf("network.rpcPublicAddrSubnet: must be a valid CIDR: %w", err)
		}
	}
	if r.IsManagementHandle() {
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
	if r.Spec.Storage != nil {
		if err := garageconfig.ValidateMetadataSnapshotInterval(
			r.Spec.Storage.MetadataAutoSnapshotInterval,
			"spec.storage.metadataAutoSnapshotInterval",
		); err != nil {
			return err
		}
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
	// Node-local pool cardinality is selected dynamically from Kubernetes
	// Nodes, so static replica fields cannot provide a sound admission-time
	// upper bound for mixed storage.
	if lm.MinNodesHealthy > 0 && !r.HasNodeLocalPools() { //nolint:staticcheck
		replicas := int(r.TotalReplicas())
		if lm.MinNodesHealthy > replicas { //nolint:staticcheck
			return fmt.Errorf("layoutManagement.minNodesHealthy (%d) cannot exceed total replicas (%d) — layout changes would never be applied", lm.MinNodesHealthy, replicas) //nolint:staticcheck
		}
	}
	return nil
}
