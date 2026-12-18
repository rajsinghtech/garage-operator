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
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

func (r *GarageClusterReconciler) reconcileHeadlessService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	serviceName := cluster.Name + "-headless"
	if err := validateManagedHeadlessServiceName(cluster.Name); err != nil {
		return fmt.Errorf("refusing to publish an invalid managed discovery Service: %w", err)
	}

	rpcPort := getRPCPort(cluster)

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      serviceName,
			Namespace: cluster.Namespace,
			Labels:    r.labelsForCluster(cluster),
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "None",
			Selector:  r.selectorLabelsForCluster(cluster),
			Ports: []corev1.ServicePort{
				{
					Name:       rpcPortName,
					Port:       rpcPort,
					TargetPort: intstr.FromInt32(rpcPort),
					Protocol:   corev1.ProtocolTCP,
				},
			},
			PublishNotReadyAddresses: true,
		},
	}
	applyNetworkServiceIPFamilies(svc, cluster)

	log.Info("Reconciling headless Service", "name", serviceName)
	return reconcileService(ctx, r.Client, svc, cluster, r.Scheme)
}

// apiServicePorts returns the S3 / Admin / K2V / Web ServicePort set shared by
// both the primary (<cr>) and gateway (<cr>-gateway) in-cluster API Services.
// The port set is identical across tiers — only the selector differs.
func apiServicePorts(cluster *garagev1beta2.GarageCluster) []corev1.ServicePort {
	ports := make([]corev1.ServicePort, 0, 4)

	// S3 API port (always enabled - Garage requires the [s3_api] section)
	s3Port := getS3Port(cluster)
	ports = append(ports, corev1.ServicePort{
		Name:       s3PortName,
		Port:       s3Port,
		TargetPort: intstr.FromInt32(s3Port),
		Protocol:   corev1.ProtocolTCP,
	})

	// Admin API port
	adminPort := getAdminPort(cluster)
	ports = append(ports, corev1.ServicePort{
		Name:       adminPortName,
		Port:       adminPort,
		TargetPort: intstr.FromInt32(adminPort),
		Protocol:   corev1.ProtocolTCP,
	})

	// K2V API port (only when enabled)
	if cluster.Spec.K2VAPI != nil {
		k2vPort := getK2VPort(cluster)
		ports = append(ports, corev1.ServicePort{
			Name:       k2vPortName,
			Port:       k2vPort,
			TargetPort: intstr.FromInt32(k2vPort),
			Protocol:   corev1.ProtocolTCP,
		})
	}

	// Web API port (when not explicitly disabled)
	if w := effectiveWebAPI(cluster); w != nil {
		webPort := getWebPort(cluster)
		ports = append(ports, corev1.ServicePort{
			Name:       webPortName,
			Port:       webPort,
			TargetPort: intstr.FromInt32(webPort),
			Protocol:   corev1.ProtocolTCP,
		})
	}

	return ports
}

// apiServiceSelector returns the pod-selector used by the in-cluster API
// Service for the given cluster shape.
//
//   - Storage tier: pods are owned by per-node GarageNode StatefulSets in both
//     Manual and Auto modes (post-#190). They carry {labelCluster, labelTier}
//     but not the unified {name=garage, instance=<cluster>} labels, so the
//     selector must be cluster+tier scoped.
//   - Gateway tier: unified per-node and edge cluster-level StatefulSets both
//     carry the tier labels, so the same tier-scoped selector covers them.
func (r *GarageClusterReconciler) apiServiceSelector(cluster *garagev1beta2.GarageCluster, tier string) map[string]string {
	if tier == tierStorage {
		return map[string]string{
			labelCluster:    cluster.Name,
			labelTier:       tierStorage,
			labelAPIServing: annotationTrue,
		}
	}
	return r.selectorLabelsForTier(cluster, tier)
}

// reconcileAPIService reconciles the primary in-cluster API Service (<cr>).
//
// Selector targets the storage tier when one is declared, otherwise the gateway
// tier (edge-gateway clusters). The gateway-tier workloads get their own
// dedicated Service via reconcileGatewayAPIService.
func (r *GarageClusterReconciler) reconcileAPIService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	serviceName := cluster.Name

	// Primary Service prefers the storage tier; falls back to gateway for
	// edge-gateway clusters (no local storage).
	primaryTier := tierStorage
	if !cluster.HasStorageTier() {
		primaryTier = tierGateway
	}

	serviceType := corev1.ServiceTypeClusterIP
	if cluster.Spec.Network.Service != nil && cluster.Spec.Network.Service.Type != "" {
		serviceType = cluster.Spec.Network.Service.Type
	}

	var svcMeta garagev1beta2.ServiceMeta
	var loadBalancerIP string
	var loadBalancerSourceRanges []string
	var externalTrafficPolicy corev1.ServiceExternalTrafficPolicy
	if cluster.Spec.Network.Service != nil {
		svcMeta = cluster.Spec.Network.Service.ServiceMeta
		loadBalancerIP = cluster.Spec.Network.Service.LoadBalancerIP
		loadBalancerSourceRanges = append([]string(nil), cluster.Spec.Network.Service.LoadBalancerSourceRanges...)
		externalTrafficPolicy = cluster.Spec.Network.Service.ExternalTrafficPolicy
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        serviceName,
			Namespace:   cluster.Namespace,
			Labels:      mergeLabels(r.labelsForCluster(cluster), svcMeta.Labels),
			Annotations: svcMeta.Annotations,
		},
		Spec: corev1.ServiceSpec{
			Type:                     serviceType,
			Selector:                 r.apiServiceSelector(cluster, primaryTier),
			Ports:                    apiServicePorts(cluster),
			LoadBalancerIP:           loadBalancerIP,
			LoadBalancerSourceRanges: loadBalancerSourceRanges,
			ExternalTrafficPolicy:    externalTrafficPolicy,
			// Enable routing to pods even when not ready, essential for multi-cluster
			// federation during bootstrap when pods are waiting for the cluster to be healthy
			PublishNotReadyAddresses: true,
		},
	}
	applyNetworkServiceIPFamilies(svc, cluster)

	// Seed or clear api-serving on live storage Pods before tightening the
	// Service selector so an upgrade does not briefly match zero endpoints (#535).
	if primaryTier == tierStorage {
		if err := r.syncStoragePodsAPIServingLabels(ctx, cluster); err != nil {
			return err
		}
	}

	log.Info("Reconciling API Service", "name", serviceName, "tier", primaryTier)
	return reconcileService(ctx, r.Client, svc, cluster, r.Scheme)
}

// syncStoragePodsAPIServingLabels ensures every cluster storage Pod carries
// labelAPIServing when it should receive S3/Admin traffic, and clears it when
// the owning GarageNode is drain-excluded. Node-local-pool Pods keep
// tier=storage so DaemonSet selectors stay matched (#535).
func (r *GarageClusterReconciler) syncStoragePodsAPIServingLabels(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	if cluster == nil {
		return nil
	}
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(map[string]string{
			labelCluster: cluster.Name,
			labelTier:    tierStorage,
		}),
	); err != nil {
		return fmt.Errorf("listing storage Pods before API Service api-serving sync: %w", err)
	}
	nodes := &garagev1beta1.GarageNodeList{}
	if err := r.List(ctx, nodes,
		client.InNamespace(cluster.Namespace),
		client.MatchingLabels(map[string]string{labelCluster: cluster.Name}),
	); err != nil {
		return fmt.Errorf("listing GarageNodes before API Service api-serving sync: %w", err)
	}
	excludedByName := map[string]bool{}
	excludedByPoolNode := map[string]bool{}
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !garageNodeExcludedFromAPIService(n) {
			continue
		}
		excludedByName[n.Name] = true
		if isNodeLocalPoolBacked(n) && n.Spec.NodeLocalPoolName != "" && n.Spec.KubernetesNodeName != "" {
			excludedByPoolNode[n.Spec.NodeLocalPoolName+"/"+n.Spec.KubernetesNodeName] = true
		}
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		excluded := false
		if ownerNode := pod.Labels[labelGarageNode]; ownerNode != "" {
			excluded = excludedByName[ownerNode]
		} else if pool := pod.Labels[labelNodeLocalPool]; pool != "" && pod.Spec.NodeName != "" {
			excluded = excludedByPoolNode[pool+"/"+pod.Spec.NodeName]
		}
		wantServing := annotationTrue
		if excluded {
			wantServing = ""
		}
		current := ""
		if pod.Labels != nil {
			current = pod.Labels[labelAPIServing]
		}
		if wantServing == "" {
			if current == "" {
				continue
			}
		} else if current == wantServing {
			continue
		}
		before := pod.DeepCopy()
		if pod.Labels == nil {
			pod.Labels = map[string]string{}
		}
		if wantServing == "" {
			delete(pod.Labels, labelAPIServing)
		} else {
			pod.Labels[labelAPIServing] = wantServing
		}
		if err := r.Patch(ctx, pod, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("patching Pod %s/%s api-serving label: %w", pod.Namespace, pod.Name, err)
		}
	}
	return nil
}

// reconcileTierPodDisruptionBudget creates/updates a PDB covering one tier of
// the cluster (storage or gateway) when spec.<tier>.podDisruptionBudget.enabled
// is true. Deletes the PDB if it exists but is no longer wanted (tier dropped,
// scaled to zero, or enabled flipped to false).
//
// Storage tier regression context (#196): the previous storage-tier reconcile
// was deleted in #192 along with the legacy cluster-level StatefulSet, but the
// spec field and its CRD validation stayed in place, silently no-op'ing user
// PDB configs.
//
// Storage selector matches pre-#192 ({labelAppName, labelAppInstance,
// labelTier}) so existing PDBs upgrade in place without hitting the
// spec.selector immutability error. Gateway tier has no legacy shape — the
// gateway PDB is named "<cluster>-gateway" so it can coexist with the storage
// PDB and so a foreign PDB squatting on "<cluster>" doesn't block both.
func (r *GarageClusterReconciler) reconcileTierPodDisruptionBudget(ctx context.Context, cluster *garagev1beta2.GarageCluster, tier string) error {
	log := logf.FromContext(ctx)

	var (
		pdbName           string
		pdbCfg            *garagev1beta2.PodDisruptionBudgetConfig
		replicas          int32
		wantPDB           bool
		dynamicMembership bool
	)
	switch tier {
	case tierStorage:
		pdbName = cluster.Name
		if cluster.HasStorageTier() {
			pdbCfg = cluster.Spec.Storage.PodDisruptionBudget
			replicas = cluster.StorageReplicas()
			dynamicMembership = hasNodeLocalPools(cluster) || cluster.EffectiveStorageLayoutPolicy() == LayoutPolicyManual
		}
		wantPDB = cluster.HasStorageTier() && pdbCfg != nil && pdbCfg.Enabled
	case tierGateway:
		pdbName = cluster.Name + "-gateway"
		if cluster.HasGatewayTier() {
			pdbCfg = cluster.Spec.Gateway.PodDisruptionBudget
			replicas = cluster.Spec.Gateway.Replicas
			dynamicMembership = cluster.Spec.LayoutPolicy == LayoutPolicyManual
		}
		// Auto gateway replicas=0 is paused. Manual replicas are ignored and the
		// requested PDB protects dynamically declared gateway GarageNodes.
		wantPDB = cluster.HasGatewayTier() && pdbCfg != nil && pdbCfg.Enabled && (replicas > 0 || dynamicMembership)
	default:
		return fmt.Errorf("unknown tier for PDB reconcile: %q", tier)
	}

	pdbKey := types.NamespacedName{Name: pdbName, Namespace: cluster.Namespace}

	if !wantPDB {
		existing := &policyv1.PodDisruptionBudget{}
		err := r.Get(ctx, pdbKey, existing)
		if errors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		// Don't touch a PDB we don't own — could be user- or policy-engine-managed.
		if !metav1.IsControlledBy(existing, cluster) {
			return nil
		}
		log.Info("Deleting PDB (no longer requested)", "name", pdbName, "tier", tier)
		if err := r.Delete(ctx, existing); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("deleting PDB: %w", err)
		}
		return nil
	}

	spec := policyv1.PodDisruptionBudgetSpec{
		Selector: &metav1.LabelSelector{MatchLabels: r.selectorLabelsForTier(cluster, tier)},
	}
	switch {
	case pdbCfg.MinAvailable != nil:
		spec.MinAvailable = pdbCfg.MinAvailable
	case pdbCfg.MaxUnavailable != nil:
		spec.MaxUnavailable = pdbCfg.MaxUnavailable
	case dynamicMembership:
		// Manual GarageNodes and node-local selectors have dynamic cardinality;
		// ignored replica fields cannot supply an honest minAvailable default.
		// Protect voluntary drains one pod at a time across the whole tier.
		maxUnavail := intstr.FromInt(1)
		spec.MaxUnavailable = &maxUnavail
	case replicas <= 1:
		// A single-replica tier (a lone stateless gateway, or a 1-node storage
		// tier) cannot use minAvailable=1: that permits zero voluntary
		// disruptions and makes the only pod undrainable, wedging node drains
		// and cluster-autoscaler scale-downs. maxUnavailable=1 still records
		// the PDB intent while letting the pod be evicted and rescheduled.
		maxUnavail := intstr.FromInt(1)
		spec.MaxUnavailable = &maxUnavail
	default:
		// Default to (replicas-1). For storage this preserves quorum on drain
		// for 3+ replica clusters and matches the pre-#192 default and the
		// warning emitted by the v1beta1/v1beta2 validating webhooks. For
		// gateway it pins at least one pod available, which is what users want
		// during node drains.
		minAvail := intstr.FromInt(int(replicas - 1))
		spec.MinAvailable = &minAvail
	}

	desired := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pdbName,
			Namespace: cluster.Namespace,
			Labels:    r.labelsForTier(cluster, tier),
		},
		Spec: spec,
	}
	if err := controllerutil.SetControllerReference(cluster, desired, r.Scheme); err != nil {
		return err
	}

	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, pdbKey, existing)
	if errors.IsNotFound(err) {
		log.Info("Creating PDB", "name", pdbName, "tier", tier)
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	// If a foreign PDB already squats on our name, leave it alone rather than
	// fight a policy engine. The operator surfaces this via the reconcile log;
	// users can rename the foreign PDB or disable the tier's podDisruptionBudget.
	if !metav1.IsControlledBy(existing, cluster) {
		return fmt.Errorf("refusing to mutate PodDisruptionBudget %s/%s because it is not controlled by GarageCluster UID %s", existing.Namespace, existing.Name, cluster.UID)
	}
	if !equality.Semantic.DeepEqual(existing.Spec, desired.Spec) ||
		!equality.Semantic.DeepEqual(existing.OwnerReferences, desired.OwnerReferences) {
		existing.OwnerReferences = desired.OwnerReferences
		existing.Spec = desired.Spec
		log.Info("Updating PDB", "name", pdbName, "tier", tier)
		if err := r.Update(ctx, existing); err != nil {
			// PDB selector is immutable post-creation. If an upgrade-from-old-shape
			// PDB has a different selector, recreate it so the new selector lands.
			if errors.IsInvalid(err) {
				log.Info("PDB update rejected (likely selector immutable); recreating", "name", pdbName, "tier", tier)
				if delErr := r.Delete(ctx, existing); delErr != nil && !errors.IsNotFound(delErr) {
					return fmt.Errorf("deleting PDB for recreate: %w", delErr)
				}
				return r.Create(ctx, desired)
			}
			return err
		}
	}
	return applyOwnedMetadata(ctx, r.Client, existing, desired)
}

// reconcileGatewayAPIService reconciles a tier-scoped <cr>-gateway Service so
// in-cluster clients (operator's bucket/key controllers, WebUI, …) can target
// either tier explicitly. Created only when the cluster has both a storage tier
// AND a gateway tier — i.e. a unified cluster. For storage-only and
// edge-gateway shapes the primary <cr> Service already points at the correct
// (only) tier and a sibling gateway Service would be redundant.
func (r *GarageClusterReconciler) reconcileGatewayAPIService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	serviceName := cluster.Name + "-gateway"

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      serviceName,
			Namespace: cluster.Namespace,
			Labels:    r.labelsForTier(cluster, tierGateway),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: r.selectorLabelsForTier(cluster, tierGateway),
			Ports:    apiServicePorts(cluster),
			// Gateway pods carry a bind-only TCP readiness probe (see
			// buildGaragePodSpec; overridable via spec.gateway.readinessProbe).
			// PublishNotReadyAddresses: false makes kube-proxy honor it — surge
			// pods during a rollout don't receive S3 traffic until Garage has
			// bound :3900, and terminating pods drop out of the endpoint slice.
			PublishNotReadyAddresses: false,
		},
	}
	applyNetworkServiceIPFamilies(svc, cluster)

	log.Info("Reconciling gateway API Service", "name", serviceName)
	return reconcileService(ctx, r.Client, svc, cluster, r.Scheme)
}

func readyAPIServiceName(cluster *garagev1beta2.GarageCluster) string {
	return cluster.Name + "-ready"
}

// reconcileReadyAPIService reconciles <cr>-ready, a ClusterIP Service with the
// same selector and ports as <cr> but PublishNotReadyAddresses=false, so S3
// clients stop reaching a pod once it is NotReady (dead node, terminating).
func (r *GarageClusterReconciler) reconcileReadyAPIService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	serviceName := readyAPIServiceName(cluster)

	primaryTier := tierStorage
	if !cluster.HasStorageTier() {
		primaryTier = tierGateway
	}

	labels := r.labelsForCluster(cluster)
	labels[labelServiceRole] = serviceRoleReadyAPI

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      serviceName,
			Namespace: cluster.Namespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			Selector:                 r.apiServiceSelector(cluster, primaryTier),
			Ports:                    apiServicePorts(cluster),
			PublishNotReadyAddresses: false,
		},
	}
	applyNetworkServiceIPFamilies(svc, cluster)

	log.Info("Reconciling ready API Service", "name", serviceName, "tier", primaryTier)
	return reconcileService(ctx, r.Client, svc, cluster, r.Scheme)
}

// deleteGatewayAPIService removes the <cr>-gateway Service when the gateway
// tier is no longer declared (e.g. user removed spec.gateway from a unified
// CR, or the cluster never had a gateway tier).
func (r *GarageClusterReconciler) deleteGatewayAPIService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	name := cluster.Name + "-gateway"
	existing := &corev1.Service{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: cluster.Namespace}, existing); err != nil {
		if errors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if !metav1.IsControlledBy(existing, cluster) {
		log.Info("Leaving foreign same-name gateway Service untouched", "name", name)
		return nil
	}
	log.Info("Removing gateway API Service (gateway tier no longer declared)", "name", name)
	return r.Delete(ctx, existing)
}

// reconcileClusterServices reconciles the headless RPC Service, the
// publicEndpoint RPC Service(s), the primary API Service and the ready API
// Service, in that order.
//
// publicEndpoint.nodePort pins user-chosen nodePorts (basePort, basePort+i),
// while a NodePort/LoadBalancer API Service gets its nodePorts from the
// apiserver's random allocator. Creating the API Service first let the
// allocator hand the user's static port to this cluster's own API Service, so
// the RPC Service then failed with "provided port is already allocated" on
// every reconcile (External Gateway E2E run 37509963663). Reserving the static
// ports first makes the random allocator avoid them.
func (r *GarageClusterReconciler) reconcileClusterServices(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	if err := r.reconcileHeadlessService(ctx, cluster); err != nil {
		return err
	}
	if err := r.reconcilePublicEndpointService(ctx, cluster); err != nil {
		return err
	}
	// Primary <cr> API Service, scoped to the storage tier when present, else
	// to the gateway tier for edge-gateway clusters.
	if err := r.reconcileAPIService(ctx, cluster); err != nil {
		return err
	}
	return r.reconcileReadyAPIService(ctx, cluster)
}

// reconcilePublicEndpointService manages a dedicated RPC service (<name>-rpc) used to expose
// the Garage RPC port externally for multi-cluster federation via publicEndpoint.
// The service is created/updated when publicEndpoint is set and deleted when it is removed.
func (r *GarageClusterReconciler) reconcilePublicEndpointService(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	log := logf.FromContext(ctx)
	svcName := cluster.Name + "-rpc"

	if cluster.Spec.PublicEndpoint == nil {
		return r.deletePublicEndpointServices(ctx, cluster)
	}

	ep := cluster.Spec.PublicEndpoint
	rpcPort := getRPCPort(cluster)

	var svcType corev1.ServiceType
	var svcMeta garagev1beta2.ServiceMeta
	var nodePort int32

	switch ep.Type {
	case publicEndpointTypeLoadBalancer:
		if ep.LoadBalancer != nil && ep.LoadBalancer.PerNode {
			if cluster.EffectiveStorageLayoutPolicy() == LayoutPolicyManual {
				if err := r.deletePublicEndpointServices(ctx, cluster); err != nil {
					return err
				}
				meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
					Type:               garagev1beta1.ConditionPublicEndpointReady,
					Status:             metav1.ConditionFalse,
					Reason:             garagev1beta1.ReasonPerNodeNotImplemented,
					Message:            "GarageCluster publicEndpoint.loadBalancer.perNode is not supported in Manual layout mode; set spec.publicEndpoint on each GarageNode instead",
					ObservedGeneration: cluster.Generation,
				})
				return nil
			}
			if err := r.reconcilePerNodeLoadBalancerServices(ctx, cluster, rpcPort, ep.LoadBalancer.ServiceMeta); err != nil {
				return err
			}
			meta.SetStatusCondition(&cluster.Status.Conditions, metav1.Condition{
				Type:               garagev1beta1.ConditionPublicEndpointReady,
				Status:             metav1.ConditionTrue,
				Reason:             garagev1beta1.ReasonReconcileSuccess,
				Message:            "Per-node LoadBalancer RPC services are reconciled",
				ObservedGeneration: cluster.Generation,
			})
			return nil
		}
		svcType = corev1.ServiceTypeLoadBalancer
		if ep.LoadBalancer != nil {
			svcMeta = ep.LoadBalancer.ServiceMeta
		}
	case publicEndpointTypeNodePort:
		svcType = corev1.ServiceTypeNodePort
		if ep.NodePort != nil {
			svcMeta = ep.NodePort.ServiceMeta
			if ep.NodePort.BasePort != 0 {
				nodePort = ep.NodePort.BasePort
			}
		}
	default:
		log.Info("publicEndpoint type is not yet implemented; use network.rpcPublicAddr", "type", ep.Type)
		return nil
	}

	port := corev1.ServicePort{
		Name:       rpcPortName,
		Port:       rpcPort,
		TargetPort: intstr.FromInt32(rpcPort),
		Protocol:   corev1.ProtocolTCP,
	}
	if nodePort != 0 {
		port.NodePort = nodePort
	}

	publicSelector := map[string]string{
		labelCluster: cluster.Name,
	}
	if cluster.HasStorageTier() {
		// A node-local-pool identity needs a Service that selects its exact Kubernetes
		// Node. Keep the cluster publicEndpoint scoped to the default PVC/manual
		// storage group in mixed clusters.
		publicSelector[labelTier] = tierStorage
		publicSelector[labelStorageGroup] = storageGroupDefault
	} else {
		publicSelector[labelTier] = tierGateway
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        svcName,
			Namespace:   cluster.Namespace,
			Labels:      mergeLabels(r.labelsForCluster(cluster), svcMeta.Labels),
			Annotations: svcMeta.Annotations,
		},
		Spec: corev1.ServiceSpec{
			Type:                     svcType,
			Selector:                 publicSelector,
			Ports:                    []corev1.ServicePort{port},
			PublishNotReadyAddresses: true,
		},
	}
	applyNetworkServiceIPFamilies(svc, cluster)

	log.Info("Reconciling public endpoint RPC service", "name", svcName, "type", svcType)
	return reconcileService(ctx, r.Client, svc, cluster, r.Scheme)
}

func (r *GarageClusterReconciler) reconcilePerNodeLoadBalancerServices(ctx context.Context, cluster *garagev1beta2.GarageCluster, rpcPort int32, svcMeta garagev1beta2.ServiceMeta) error {
	log := logf.FromContext(ctx)

	if err := r.deletePublicEndpointService(ctx, cluster, cluster.Name+"-rpc"); err != nil {
		return err
	}

	// Determine replicas and pod selectors based on which tier is present.
	// Storage clusters use the GarageNode-controller-written label; edge-gateway
	// clusters (no storage tier) use the Kubernetes-added pod-name label on the
	// cluster-level gateway StatefulSet.
	type perNodeEntry struct {
		svcName  string
		podLabel string // value for the per-pod selector key
		selector map[string]string
	}
	var entries []perNodeEntry

	if cluster.HasStorageTier() {
		// Per-#190, storage pods live behind per-GarageNode StatefulSets named
		// `<cluster>-storage-<i>`. Select via the stable `garage.rajsingh.info/node`
		// label written by the GarageNode controller.
		existing, err := r.listAutoModeStorageNodes(ctx, cluster)
		if err != nil {
			return fmt.Errorf("listing Auto storage GarageNodes for per-node RPC Services: %w", err)
		}
		replicas := cluster.StorageReplicas()
		for i := int32(0); i < replicas; i++ {
			canonicalName := autoModeGarageNodeName(cluster.Name, i)
			nodeName := canonicalName
			_, current, err := resolveAutoModeCycleSlotForCluster(existing, canonicalName, cluster, tierStorage)
			if err != nil {
				return fmt.Errorf("resolving Auto storage ordinal %d for per-node RPC Service: %w", i, err)
			}
			if current != nil && hasExactGarageClusterControllerReference(current, cluster) {
				nodeName = current.Name
			} else if current != nil && current.Name == canonicalName {
				return fmt.Errorf(
					"canonical Auto storage GarageNode %s is not controlled by the exact GarageCluster UID; refusing an untrusted RPC Service selector",
					canonicalName,
				)
			}
			entries = append(entries, perNodeEntry{
				svcName:  perNodeRPCServiceName(cluster.Name, i),
				podLabel: nodeName,
				selector: map[string]string{
					labelCluster:    cluster.Name,
					labelGarageNode: nodeName,
				},
			})
		}
	} else if cluster.HasGatewayTier() {
		// Edge-gateway (gateway-only) cluster: the gateway StatefulSet pods carry
		// the Kubernetes-added `statefulset.kubernetes.io/pod-name` label, which
		// is the only stable per-pod handle available without per-GarageNode CRs.
		replicas := cluster.GatewayReplicas()
		stsName := gatewayWorkloadName(cluster)
		for i := int32(0); i < replicas; i++ {
			podName := fmt.Sprintf("%s-%d", stsName, i)
			entries = append(entries, perNodeEntry{
				svcName:  perNodeRPCServiceName(cluster.Name, i),
				podLabel: podName,
				selector: map[string]string{
					labelCluster:                         cluster.Name,
					"statefulset.kubernetes.io/pod-name": podName,
				},
			})
		}
	}

	desired := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		desired[e.svcName] = struct{}{}
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:        e.svcName,
				Namespace:   cluster.Namespace,
				Labels:      mergeLabels(r.labelsForCluster(cluster), svcMeta.Labels),
				Annotations: svcMeta.Annotations,
			},
			Spec: corev1.ServiceSpec{
				Type:                     corev1.ServiceTypeLoadBalancer,
				Selector:                 e.selector,
				Ports:                    []corev1.ServicePort{rpcServicePort(rpcPort, 0)},
				PublishNotReadyAddresses: true,
			},
		}
		applyNetworkServiceIPFamilies(svc, cluster)
		log.Info("Reconciling per-node public endpoint RPC service", "name", e.svcName, "pod", e.podLabel, "type", corev1.ServiceTypeLoadBalancer)
		if err := reconcileService(ctx, r.Client, svc, cluster, r.Scheme); err != nil {
			return err
		}
	}

	services, err := r.listPerNodeRPCServices(ctx, cluster)
	if err != nil {
		return err
	}
	for _, svc := range services {
		if !isClusterPerNodeRPCServiceName(cluster.Name, svc.Name) {
			continue
		}
		if _, ok := desired[svc.Name]; ok {
			continue
		}
		if !metav1.IsControlledBy(svc, cluster) {
			log.Info("Leaving foreign stale per-node RPC Service untouched", "name", svc.Name)
			continue
		}
		log.Info("Deleting stale per-node public endpoint RPC service", "name", svc.Name)
		if err := r.Delete(ctx, svc); err != nil && !errors.IsNotFound(err) {
			return err
		}
	}

	return nil
}

func (r *GarageClusterReconciler) deletePublicEndpointServices(ctx context.Context, cluster *garagev1beta2.GarageCluster) error {
	if err := r.deletePublicEndpointService(ctx, cluster, cluster.Name+"-rpc"); err != nil {
		return err
	}

	services, err := r.listPerNodeRPCServices(ctx, cluster)
	if err != nil {
		return err
	}
	for _, svc := range services {
		if !isClusterPerNodeRPCServiceName(cluster.Name, svc.Name) {
			continue
		}
		if !metav1.IsControlledBy(svc, cluster) {
			logf.FromContext(ctx).Info("Leaving foreign per-node RPC Service untouched", "name", svc.Name)
			continue
		}
		if err := r.Delete(ctx, svc); err != nil && !errors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// listPerNodeRPCServices keeps the label selector as the fast path while also
// inspecting convention-named Services whose labels have drifted. The latter
// is necessary because a stale Service hidden by label filtering would survive
// forever when the desired ordinal set shrinks.
func (r *GarageClusterReconciler) listPerNodeRPCServices(ctx context.Context, cluster *garagev1beta2.GarageCluster) ([]*corev1.Service, error) {
	byName := make(map[string]*corev1.Service)
	add := func(list *corev1.ServiceList) {
		for i := range list.Items {
			svc := &list.Items[i]
			byName[svc.Name] = svc
		}
	}

	labelled := &corev1.ServiceList{}
	if err := r.List(ctx, labelled, client.InNamespace(cluster.Namespace), client.MatchingLabels(r.labelsForCluster(cluster))); err != nil {
		return nil, err
	}
	add(labelled)

	all := &corev1.ServiceList{}
	if err := r.List(ctx, all, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, err
	}
	add(all)

	services := make([]*corev1.Service, 0, len(byName))
	for _, svc := range byName {
		services = append(services, svc)
	}
	return services, nil
}

func (r *GarageClusterReconciler) deletePublicEndpointService(ctx context.Context, cluster *garagev1beta2.GarageCluster, name string) error {
	existing := &corev1.Service{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: cluster.Namespace}, existing); err == nil {
		if !metav1.IsControlledBy(existing, cluster) {
			logf.FromContext(ctx).Info("Leaving foreign same-name public endpoint Service untouched", "name", name)
			return nil
		}
		return r.Delete(ctx, existing)
	} else if !errors.IsNotFound(err) {
		return err
	}
	return nil
}

func rpcServicePort(rpcPort, nodePort int32) corev1.ServicePort {
	port := corev1.ServicePort{
		Name:       rpcPortName,
		Port:       rpcPort,
		TargetPort: intstr.FromInt32(rpcPort),
		Protocol:   corev1.ProtocolTCP,
	}
	if nodePort != 0 {
		port.NodePort = nodePort
	}
	return port
}

// perNodeRPCServiceName is the canonical name for the per-pod LoadBalancer RPC
// Service that fronts a single storage pod. The format `<cluster>-<i>-rpc` is
// kept stable across the #190 migration so external systems (DNS, federation)
// don't need to chase a rename — the underlying pod selector changed but the
// Service name did not. Decoded by isClusterPerNodeRPCServiceName.
func perNodeRPCServiceName(clusterName string, ordinal int32) string {
	return fmt.Sprintf("%s-%d-rpc", clusterName, ordinal)
}

func isClusterPerNodeRPCServiceName(clusterName, serviceName string) bool {
	prefix := clusterName + "-"
	suffix := "-rpc"
	if !strings.HasPrefix(serviceName, prefix) || !strings.HasSuffix(serviceName, suffix) {
		return false
	}
	ordinal := strings.TrimSuffix(strings.TrimPrefix(serviceName, prefix), suffix)
	if ordinal == "" {
		return false
	}
	_, err := strconv.Atoi(ordinal)
	return err == nil
}

// resolveGarageImage determines the container image from image/imageRepository fields.
// Priority: image > imageRepository + default tag > operatorDefault > hardcoded default.
func resolveGarageImage(image, imageRepository, operatorDefault string) string {
	if image != "" {
		return image
	}
	if imageRepository != "" {
		return imageRepository + ":" + defaultGarageTag
	}
	if operatorDefault != "" {
		return operatorDefault
	}
	return defaultGarageImage
}

// mergeNodeImage merges cluster and node image fields, then resolves the final image.
// If a node sets imageRepository without image, it clears any inherited cluster image
// so the repo override takes effect.
func mergeNodeImage(clusterImage, clusterRepo, nodeImage, nodeRepo, operatorDefault string) string {
	img, repo := clusterImage, clusterRepo
	if nodeImage != "" {
		img = nodeImage
	}
	if nodeRepo != "" {
		repo = nodeRepo
		if nodeImage == "" {
			img = ""
		}
	}
	return resolveGarageImage(img, repo, operatorDefault)
}

// buildContainerPorts returns the container ports for the Garage StatefulSet
func buildContainerPorts(cluster *garagev1beta2.GarageCluster) []corev1.ContainerPort {
	ports := []corev1.ContainerPort{}

	rpcPort := getRPCPort(cluster)
	ports = append(ports, corev1.ContainerPort{Name: rpcPortName, ContainerPort: rpcPort})

	// S3 API port (always enabled - Garage requires the [s3_api] section)
	s3Port := getS3Port(cluster)
	ports = append(ports, corev1.ContainerPort{Name: s3PortName, ContainerPort: s3Port})

	ports = append(ports, corev1.ContainerPort{Name: adminPortName, ContainerPort: getAdminPort(cluster)})

	// K2V API port
	if cluster.Spec.K2VAPI != nil {
		k2vPort := getK2VPort(cluster)
		ports = append(ports, corev1.ContainerPort{Name: "k2v", ContainerPort: k2vPort})
	}

	// Web API port
	if w := effectiveWebAPI(cluster); w != nil {
		webPort := getWebPort(cluster)
		ports = append(ports, corev1.ContainerPort{Name: "web", ContainerPort: webPort})
	}

	return ports
}

// gatewayVolumeClaimTemplatesChanged compares every gateway PVC-template field
// the public API supports. Kubernetes treats the template as immutable, so a
// zero-replica edge gateway must recreate its StatefulSet to publish any of
// these changes. VolumeMode and other full-template fields are intentionally
// ignored because gateway.metadata.volumeClaimTemplateSpec is rejected.
func gatewayVolumeClaimTemplatesChanged(existing, desired []corev1.PersistentVolumeClaim) bool {
	if len(existing) != len(desired) {
		return true
	}
	existingByName := make(map[string]*corev1.PersistentVolumeClaim, len(existing))
	for i := range existing {
		existingByName[existing[i].Name] = &existing[i]
	}
	for i := range desired {
		current, ok := existingByName[desired[i].Name]
		if !ok {
			return true
		}
		candidate := &desired[i]
		if !equality.Semantic.DeepEqual(current.Spec.StorageClassName, candidate.Spec.StorageClassName) ||
			!equality.Semantic.DeepEqual(current.Spec.AccessModes, candidate.Spec.AccessModes) ||
			!equality.Semantic.DeepEqual(current.Spec.Selector, candidate.Spec.Selector) ||
			!equality.Semantic.DeepEqual(current.Spec.DataSourceRef, candidate.Spec.DataSourceRef) ||
			!equality.Semantic.DeepEqual(current.Spec.Resources, candidate.Spec.Resources) ||
			!equality.Semantic.DeepEqual(current.Labels, candidate.Labels) ||
			!equality.Semantic.DeepEqual(current.Annotations, candidate.Annotations) {
			return true
		}
	}
	return false
}
