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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/workloadidentity"
)

// reconcileStatefulSet creates/updates the StatefulSet for a managed GarageNode.
// Each GarageNode creates its own StatefulSet with replica 1.
func (r *GarageNodeReconciler) reconcileStatefulSet(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) error {
	return r.reconcileStatefulSetWithRecoveryFence(ctx, node, cluster, false)
}

// reconcileStatefulSetWithRecoveryFence creates an out-of-band deleted rollout
// actor at zero replicas. The parent first CAS-adopts the new StatefulSet UID in
// status.storageRollout, then ordinary reconcileStatefulSet restores replica 1.
// No unrecorded workload incarnation can start an identity-bearing Pod.
func (r *GarageNodeReconciler) reconcileStatefulSetWithRecoveryFence(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	recoveryFence bool,
) error {
	log := logf.FromContext(ctx)
	stsName := node.Name

	// Build merged pod config (cluster defaults + node overrides)
	image := mergeNodeImage(cluster.Spec.Image, cluster.Spec.ImageRepository, node.Spec.Image, node.Spec.ImageRepository, r.DefaultImage)

	// Cluster-level fallback scheduling values come from the tier this node
	// belongs to. A gateway GarageNode (node.Spec.Gateway) inherits the gateway
	// tier's PodTemplate; a storage GarageNode inherits the storage tier's. This
	// matters in a unified cluster where BOTH tiers are declared — without the
	// gateway branch, gateway pods would wrongly inherit storage-tier scheduling
	// (resources, nodeSelector, affinity). Fallbacks cover single-tier clusters.
	var tierTemplate *garagev1beta2.PodTemplate
	switch {
	case node.Spec.Gateway && cluster.HasGatewayTier():
		tierTemplate = &cluster.Spec.Gateway.PodTemplate
	case !node.Spec.Gateway && cluster.HasStorageTier():
		tierTemplate = &cluster.Spec.Storage.PodTemplate
	case cluster.HasStorageTier():
		tierTemplate = &cluster.Spec.Storage.PodTemplate
	case cluster.HasGatewayTier():
		tierTemplate = &cluster.Spec.Gateway.PodTemplate
	}

	var (
		clusterResources                 corev1.ResourceRequirements
		clusterNodeSelector              map[string]string
		clusterTolerations               []corev1.Toleration
		clusterAffinity                  *corev1.Affinity
		clusterPriorityClassName         string
		clusterSecurityContext           *corev1.PodSecurityContext
		clusterContainerSecurityContext  *corev1.SecurityContext
		clusterTopologySpreadConstraints []corev1.TopologySpreadConstraint
		clusterPodLabels                 map[string]string
		clusterPodAnnotations            map[string]string
		clusterEnv                       []corev1.EnvVar
		clusterEnvFrom                   []corev1.EnvFromSource
	)
	if tierTemplate != nil {
		clusterResources = tierTemplate.Resources
		clusterNodeSelector = tierTemplate.NodeSelector
		clusterTolerations = tierTemplate.Tolerations
		clusterAffinity = tierTemplate.Affinity
		clusterPriorityClassName = tierTemplate.PriorityClassName
		clusterSecurityContext = tierTemplate.SecurityContext
		clusterContainerSecurityContext = tierTemplate.ContainerSecurityContext
		clusterTopologySpreadConstraints = tierTemplate.TopologySpreadConstraints
		clusterPodLabels = tierTemplate.PodLabels
		clusterPodAnnotations = tierTemplate.PodAnnotations
		clusterEnv = tierTemplate.Env
		clusterEnvFrom = tierTemplate.EnvFrom
	}

	resources := clusterResources
	if node.Spec.Resources != nil {
		resources = *node.Spec.Resources
	}

	nodeSelector := clusterNodeSelector
	if node.Spec.NodeSelector != nil {
		nodeSelector = node.Spec.NodeSelector
	}

	tolerations := clusterTolerations
	if node.Spec.Tolerations != nil {
		tolerations = node.Spec.Tolerations
	}

	affinity := clusterAffinity
	if node.Spec.Affinity != nil {
		affinity = node.Spec.Affinity
	}

	priorityClassName := clusterPriorityClassName
	if node.Spec.PriorityClassName != "" {
		priorityClassName = node.Spec.PriorityClassName
	}

	// Build container ports (same as cluster)
	containerPorts := buildContainerPorts(cluster)

	var configBody string
	configBaseName := cluster.Name + "-config"
	if nodeHasConfigOverrides(node) {
		if err := r.reconcileNodeConfigMap(ctx, node, cluster); err != nil {
			return fmt.Errorf("publishing exact GarageNode config revision: %w", err)
		}
		var err error
		configBody, err = r.renderNodeGarageConfig(ctx, node, cluster)
		if err != nil {
			return err
		}
		configBaseName = garageNodeConfigBaseName(cluster, node)
	} else {
		cfgCtx, err := buildConfigContext(ctx, r.Client, cluster)
		if err != nil {
			return fmt.Errorf("building shared Garage config context: %w", err)
		}
		configBody = generateGarageConfig(cluster, cfgCtx)
	}
	configRevision, err := garageConfigRevision(ctx, r.nodeLocalPoolReader(), cluster, configBody)
	if err != nil {
		return fmt.Errorf("deriving exact Garage config revision: %w", err)
	}
	configName := garageConfigRevisionName(configBaseName, configRevision)
	publishedConfig, configObject, err := readGarageConfigResource(
		ctx, r.nodeLocalPoolReader(), cluster.Namespace, configName, garageConfigUsesSecret(cluster),
	)
	if err != nil {
		return fmt.Errorf("reading exact immutable Garage config revision %s/%s: %w", cluster.Namespace, configName, err)
	}
	if publishedConfig != configBody {
		return fmt.Errorf("immutable Garage config revision %s/%s does not match the current rendered input", cluster.Namespace, configName)
	}
	if nodeHasConfigOverrides(node) {
		if !metav1.IsControlledBy(configObject, node) {
			return fmt.Errorf("garageNode config revision %s/%s is not controlled by GarageNode %s", cluster.Namespace, configName, node.Name)
		}
	} else if !metav1.IsControlledBy(configObject, cluster) {
		return fmt.Errorf("shared Garage config revision %s/%s is not controlled by GarageCluster %s", cluster.Namespace, configName, cluster.Name)
	}

	// Build volumes and mounts for this node
	volumes, volumeMounts := r.buildNodeVolumesAndMountsForConfig(node, cluster, configName)
	volumeClaimTemplates := r.buildNodeVolumeClaimTemplates(node, cluster)

	// Node-level pod config overrides (node takes precedence over cluster)
	imagePullPolicy := cluster.Spec.ImagePullPolicy
	if node.Spec.ImagePullPolicy != "" {
		imagePullPolicy = node.Spec.ImagePullPolicy
	}

	imagePullSecrets := cluster.Spec.ImagePullSecrets
	if node.Spec.ImagePullSecrets != nil {
		imagePullSecrets = node.Spec.ImagePullSecrets
	}

	serviceAccountName := cluster.Spec.ServiceAccountName
	if node.Spec.ServiceAccountName != "" {
		serviceAccountName = node.Spec.ServiceAccountName
	}

	containerSecurityContext := clusterContainerSecurityContext
	if node.Spec.ContainerSecurityContext != nil {
		containerSecurityContext = node.Spec.ContainerSecurityContext
	}

	securityContext := clusterSecurityContext
	if node.Spec.SecurityContext != nil {
		securityContext = node.Spec.SecurityContext
	}

	topologySpreadConstraints := clusterTopologySpreadConstraints
	if node.Spec.TopologySpreadConstraints != nil {
		topologySpreadConstraints = node.Spec.TopologySpreadConstraints
	}

	// Merge cluster-level env with per-node env. Node entries take precedence on
	// key collision; we drop the cluster entry and replace it with the node one.
	mergedEnv := mergeNodeEnv(clusterEnv, node.Spec.Env)
	// EnvFrom is replaced wholesale when the node sets it; otherwise inherit cluster.
	mergedEnvFrom := clusterEnvFrom
	if node.Spec.EnvFrom != nil {
		mergedEnvFrom = node.Spec.EnvFrom
	}

	// Per-node logging override beats cluster-level Logging.
	effectiveLogging := effectiveNodeLogging(cluster.Spec.Logging, node.Spec.Logging)

	// Gateway nodes may carry a spec.gateway.readinessProbe override; storage
	// nodes get no probe (nil), so this is only consulted for gateway nodes.
	var gatewayReadinessProbe *corev1.Probe
	if node.Spec.Gateway && cluster.Spec.Gateway != nil {
		gatewayReadinessProbe = cluster.Spec.Gateway.ReadinessProbe
	}

	podSpec := buildGaragePodSpec(PodSpecConfig{
		Image:                     image,
		ImagePullPolicy:           imagePullPolicy,
		ImagePullSecrets:          imagePullSecrets,
		Resources:                 resources,
		NodeSelector:              nodeSelector,
		Tolerations:               tolerations,
		Affinity:                  affinity,
		PriorityClassName:         priorityClassName,
		ServiceAccountName:        serviceAccountName,
		SecurityContext:           securityContext,
		ContainerSecurityContext:  containerSecurityContext,
		HostUsers:                 cluster.Spec.HostUsers,
		TopologySpreadConstraints: topologySpreadConstraints,
		IsGateway:                 node.Spec.Gateway,
		ReadinessProbe:            gatewayReadinessProbe,
		Logging:                   effectiveLogging,
		Env:                       mergedEnv,
		EnvFrom:                   mergedEnvFrom,
		KubernetesDiscovery:       kubernetesDiscoveryEnabled(cluster),
	}, volumes, volumeMounts, containerPorts)
	extrasInput := node.EffectivePodExtras(cluster.PodTemplateForNode(node.Spec.Gateway))
	extrasInput.ListenerPorts = cluster.GarageListenerPorts()
	if err := buildAndApplyPodExtras(ctx, r.nodeLocalPoolReader(), cluster.Namespace, extrasInput, &podSpec); err != nil {
		return err
	}
	if err := validateGarageCredentialFileAccess(cluster, podSpec, "GarageNode "+node.Name); err != nil {
		return err
	}

	// Merge only user-owned labels first. Operator selector/identity labels are
	// overlaid last so even a grandfathered or admission-bypassed value cannot
	// invalidate the StatefulSet selector, Service routing, or Scale projection.
	userLabels := make(map[string]string)
	for k, v := range clusterPodLabels {
		userLabels[k] = v
	}
	for k, v := range node.Spec.PodLabels {
		userLabels[k] = v
	}
	userLabels = workloadidentity.UserPodLabels(userLabels)
	podLabels := maps.Clone(userLabels)
	if podLabels == nil {
		podLabels = make(map[string]string)
	}
	maps.Copy(podLabels, r.labelsForNode(node, cluster))

	// Build annotations: merge cluster annotations + node-specific annotations.
	// We assemble the user-provided portion first so it can feed the pod-spec-hash;
	// the internal hash annotations are appended below.
	userAnnotations := make(map[string]string)
	for k, v := range clusterPodAnnotations {
		userAnnotations[k] = v
	}
	for k, v := range node.Spec.PodAnnotations {
		userAnnotations[k] = v
	}
	// Compute pod-spec-hash from the pod spec plus user-provided podAnnotations/podLabels so
	// changes to those trigger a StatefulSet update.
	podSpecHashStr := computePodSpecHash(podSpec, userAnnotations, userLabels)

	podAnnotations := make(map[string]string)
	for k, v := range userAnnotations {
		podAnnotations[k] = v
	}
	if node.Spec.Gateway {
		// Match the empty marker written by released gateway workloads so an
		// adopted or restarted metadata PVC remains byte-compatible.
		podAnnotations[annotationGatewayDataMarker] = gatewayDataMarkerLegacyContent
	}
	podAnnotations[annotationPodSpecHash] = podSpecHashStr

	// Include the mounted config resource's content hash so pods restart when config changes.
	// Per-node override resource when present (must match buildNodeVolumesAndMounts),
	// otherwise the shared cluster resource — without this, changes to cluster.spec.* never
	// roll the per-node pods.
	configAnnotationRevision, err := garageConfigAnnotationRevision(ctx, r.nodeLocalPoolReader(), cluster, configBody)
	if err != nil {
		return fmt.Errorf("deriving Garage config annotation revision: %w", err)
	}
	podAnnotations[annotationConfigHash] = configAnnotationRevision

	replicas := int32(1)
	if recoveryFence {
		replicas = 0
	}
	// Every GarageNode StatefulSet represents one durable Garage identity,
	// regardless of whether its data comes from PVC, SMB, or another mounted
	// volume. Keep it OnDelete unconditionally so a shared image/config edit
	// cannot make independent StatefulSet controllers restart every identity at
	// once. The GarageCluster StorageRollout sequencer owns each pod handoff.
	updateStrategy := appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      stsName,
			Namespace: cluster.Namespace,
			Labels:    r.labelsForNode(node, cluster),
			Annotations: map[string]string{
				annotationStorageRolloutInput: storageRolloutInputToken(
					cluster, node, podSpecHashStr, podAnnotations[annotationConfigHash],
				),
			},
		},
		Spec: appsv1.StatefulSetSpec{
			ServiceName: cluster.Name + "-headless",
			Replicas:    &replicas,
			Selector:    &metav1.LabelSelector{MatchLabels: r.selectorLabelsForNode(node)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: podLabels, Annotations: podAnnotations},
				Spec:       podSpec,
			},
			VolumeClaimTemplates:                 volumeClaimTemplates,
			PodManagementPolicy:                  appsv1.ParallelPodManagement,
			UpdateStrategy:                       updateStrategy,
			PersistentVolumeClaimRetentionPolicy: stsPVCRetentionPolicy(cluster, node),
		},
	}

	if err := controllerutil.SetControllerReference(node, sts, r.Scheme); err != nil {
		return err
	}

	existing := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Name: stsName, Namespace: cluster.Namespace}, existing)
	if errors.IsNotFound(err) {
		if err := r.validateConventionNamedNodePVCs(ctx, node, cluster, volumeClaimTemplates); err != nil {
			return err
		}
		if nameErr := validateManagedGarageNodeName(node); nameErr != nil {
			return fmt.Errorf("refusing to create a GarageNode StatefulSet with an unsafe derived Pod label: %w", nameErr)
		}
		log.Info("Creating StatefulSet for GarageNode", "name", stsName)
		return r.Create(ctx, sts)
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(existing, node) {
		return fmt.Errorf("refusing to mutate or delete StatefulSet %s/%s because it is not controlled by GarageNode %s/%s UID %s", existing.Namespace, existing.Name, node.Namespace, node.Name, node.UID)
	}
	if err := r.validateConventionNamedNodePVCs(ctx, node, cluster, volumeClaimTemplates); err != nil {
		return err
	}

	// The StatefulSet selector is immutable. An STS created by an older operator
	// with a different selector label scheme can never be Updated in place — every
	// reconcile fails with "selector does not match template labels", wedging the
	// STS (config-hash never converges, the pod can't be rolled for config
	// changes). Heal it by orphan-deleting (PropagationPolicy: Orphan keeps the
	// running pod and its RWO metadata/data PVCs) and recreating with the current
	// spec. The new STS adopts the still-running pod in place — the pod's labels
	// are a superset of the new selector — so node_key identity and data are
	// preserved with no downtime and no PVC rebind.
	if existing.Spec.Selector != nil && existing.Spec.Selector.MatchLabels != nil &&
		!equality.Semantic.DeepEqual(existing.Spec.Selector.MatchLabels, sts.Spec.Selector.MatchLabels) {
		if nameErr := validateManagedGarageNodeName(node); nameErr != nil {
			return fmt.Errorf("refusing to recreate a GarageNode StatefulSet with an unsafe derived Pod label: %w", nameErr)
		}
		if !existing.DeletionTimestamp.IsZero() {
			// Already orphan-deleting from a prior reconcile; wait for it to clear,
			// then the create branch above (IsNotFound) recreates it.
			return nil
		}
		log.Info("StatefulSet selector scheme changed (immutable) — orphan-recreating to heal",
			"name", stsName, "oldSelector", existing.Spec.Selector.MatchLabels, "newSelector", sts.Spec.Selector.MatchLabels)
		orphan := metav1.DeletePropagationOrphan
		if err := r.Delete(ctx, existing, &client.DeleteOptions{PropagationPolicy: &orphan}); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("orphan-deleting selector-mismatched StatefulSet %s: %w", stsName, err)
		}
		// Recreated on the next reconcile (the StatefulSet delete event re-triggers
		// this controller); the orphaned pod keeps serving until then.
		return nil
	}

	// Check if update is needed
	needsUpdate := false
	existingPodSpecHash := existing.Spec.Template.Annotations[annotationPodSpecHash]
	if existingPodSpecHash != podSpecHashStr {
		log.Info("Pod spec hash changed, updating StatefulSet", "old", existingPodSpecHash, "new", podSpecHashStr)
		needsUpdate = true
	}
	// Also detect config-only changes (e.g. LB IP assigned, fsync override toggled)
	if !needsUpdate {
		existingConfigHash := existing.Spec.Template.Annotations[annotationConfigHash]
		newConfigHash := sts.Spec.Template.Annotations[annotationConfigHash]
		if existingConfigHash != newConfigHash {
			log.Info("Config hash changed, updating StatefulSet", "old", existingConfigHash, "new", newConfigHash)
			needsUpdate = true
		}
	}
	if !needsUpdate && !equality.Semantic.DeepEqual(existing.Spec.UpdateStrategy, sts.Spec.UpdateStrategy) {
		log.Info("StatefulSet update strategy changed", "old", existing.Spec.UpdateStrategy.Type, "new", sts.Spec.UpdateStrategy.Type)
		needsUpdate = true
	}
	if !needsUpdate && (!equality.Semantic.DeepEqual(existing.Spec.Template.Labels, sts.Spec.Template.Labels) ||
		!equality.Semantic.DeepEqual(existing.Spec.Template.Annotations, sts.Spec.Template.Annotations)) {
		log.Info("StatefulSet template metadata drifted, updating")
		needsUpdate = true
	}
	if !needsUpdate && !equality.Semantic.DeepEqual(
		existing.Spec.PersistentVolumeClaimRetentionPolicy,
		sts.Spec.PersistentVolumeClaimRetentionPolicy,
	) {
		log.Info("StatefulSet PVC retention policy changed")
		needsUpdate = true
	}
	// Restore replicas if the STS was scaled to 0 externally (e.g. during maintenance).
	if existing.Spec.Replicas == nil || *existing.Spec.Replicas != replicas {
		log.Info("StatefulSet replicas diverged, restoring", "current", existing.Spec.Replicas, "desired", replicas)
		needsUpdate = true
	}

	if !needsUpdate {
		return applyOwnedMetadata(ctx, r.Client, existing, sts)
	}

	existing.Spec.Template = sts.Spec.Template
	existing.Spec.Replicas = &replicas
	existing.Spec.UpdateStrategy = sts.Spec.UpdateStrategy
	existing.Spec.PersistentVolumeClaimRetentionPolicy = sts.Spec.PersistentVolumeClaimRetentionPolicy
	existing.OwnerReferences = sts.OwnerReferences
	log.Info("Updating StatefulSet for GarageNode", "name", stsName)
	if err := r.Update(ctx, existing); err != nil {
		return err
	}
	return applyOwnedMetadata(ctx, r.Client, existing, sts)
}

// validateConventionNamedNodePVCs reserves convention-named claims before a
// StatefulSet can race another namespace actor to those predictable names.
// Exact API-server UIDs are persisted in GarageNode status before workload
// creation and are the ownership authority on every later reconcile.
func (r *GarageNodeReconciler) validateConventionNamedNodePVCs(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	templates []corev1.PersistentVolumeClaim,
) error {
	if len(templates) > 0 && r.ManagedPVCAdmissionDisabled {
		return errors.NewBadRequest("managed persistent volume claims require enabled admission webhooks to protect exact PVC identity reservations")
	}
	reader := r.nodeLocalPoolReader()
	for i := range templates {
		pvc := &corev1.PersistentVolumeClaim{}
		name := fmt.Sprintf("%s-%s-0", templates[i].Name, node.Name)
		if err := reader.Get(ctx, types.NamespacedName{Name: name, Namespace: cluster.Namespace}, pvc); err != nil {
			if errors.IsNotFound(err) {
				record, recorded, recordErr := managedNodePVCReservation(node, name)
				if recordErr != nil {
					return recordErr
				} else if recorded && record.UID != "" {
					return fmt.Errorf("refusing to replace missing managed PVC %s/%s with recorded UID %s", cluster.Namespace, name, record.UID)
				}
				if err := r.reserveManagedNodePVC(ctx, node, cluster, &templates[i], name); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("checking convention-named PVC %s/%s: %w", cluster.Namespace, name, err)
		}
		if err := r.ensureManagedNodePVCProvenance(ctx, pvc, node, cluster); err != nil {
			return err
		}
	}
	return nil
}

func managedNodePVCReservation(
	node *garagev1beta1.GarageNode, name string,
) (garagev1beta1.ManagedNodePVCStatus, bool, error) {
	var found *garagev1beta1.ManagedNodePVCStatus
	for i := range node.Status.ManagedPVCs {
		record := node.Status.ManagedPVCs[i]
		if record.Name != name {
			continue
		}
		if (record.UID == "") == (record.PendingReservationHash == "") {
			return garagev1beta1.ManagedNodePVCStatus{}, false, fmt.Errorf(
				"GarageNode status must set exactly one of UID or pendingReservationHash for managed PVC %q", name,
			)
		}
		if found != nil {
			return garagev1beta1.ManagedNodePVCStatus{}, false, fmt.Errorf(
				"GarageNode status has duplicate reservations for managed PVC %q", name,
			)
		}
		copy := record
		found = &copy
	}
	if found == nil {
		return garagev1beta1.ManagedNodePVCStatus{}, false, nil
	}
	return *found, true, nil
}

func newManagedNodePVCNonce() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generating managed PVC reservation nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(nonce))
	return nonce, hex.EncodeToString(digest[:]), nil
}

func managedNodePVCNonceMatches(pvc *corev1.PersistentVolumeClaim, hash string) bool {
	nonce := pvc.Annotations[managedPVCNonceAnnotation]
	if nonce == "" || hash == "" {
		return false
	}
	digest := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(digest[:]) == hash
}

func (r *GarageNodeReconciler) reserveManagedNodePVC(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	template *corev1.PersistentVolumeClaim,
	name string,
) error {
	if node.UID == "" {
		return fmt.Errorf("cannot reserve managed PVC %s/%s for a GarageNode without a UID", cluster.Namespace, name)
	}
	nonce, reservationHash, err := newManagedNodePVCNonce()
	if err != nil {
		return err
	}
	// Persist the one-way commitment before creating the predictable PVC name.
	// If the process stops after Create, the next reconcile can authenticate the
	// nonce on that exact claim and bind its API-server UID.
	if err := r.persistManagedNodePVCPendingReservation(ctx, node, name, reservationHash); err != nil {
		return err
	}
	claim := template.DeepCopy()
	claim.Name = name
	claim.Namespace = cluster.Namespace
	claim.ResourceVersion = ""
	claim.UID = ""
	claim.Status = corev1.PersistentVolumeClaimStatus{}
	if claim.Annotations == nil {
		claim.Annotations = map[string]string{}
	}
	claim.Annotations[managedPVCNodeUIDAnnotation] = string(node.UID)
	claim.Annotations[managedPVCNonceAnnotation] = nonce
	controllerutil.AddFinalizer(claim, managedPVCFinalizer)
	if err := r.Create(ctx, claim); err != nil {
		if errors.IsAlreadyExists(err) {
			return fmt.Errorf("refusing convention-named PVC %s/%s that appeared before this controller persisted its UID reservation", claim.Namespace, claim.Name)
		}
		return fmt.Errorf("reserving managed PVC %s/%s before StatefulSet creation: %w", claim.Namespace, claim.Name, err)
	}
	if claim.UID == "" {
		return fmt.Errorf("API server returned an empty UID for reserved PVC %s/%s", claim.Namespace, claim.Name)
	}
	if err := r.persistManagedNodePVCUID(ctx, node, claim); err != nil {
		// Leave the claim and its nonce in place. The durable pending hash lets a
		// later reconcile finish binding it; deleting on an ambiguous status-write
		// error could instead leave a bound UID pointing at an absent claim.
		return err
	}
	return nil
}

func (r *GarageNodeReconciler) persistManagedNodePVCPendingReservation(
	ctx context.Context, node *garagev1beta1.GarageNode, pvcName, reservationHash string,
) error {
	if node.UID == "" || reservationHash == "" {
		return fmt.Errorf("cannot persist a pending managed PVC reservation without GarageNode UID and nonce hash")
	}
	desiredConditions := slices.Clone(node.Status.Conditions)
	for attempt := 0; attempt < StatusUpdateMaxRetries; attempt++ {
		current := &garagev1beta1.GarageNode{}
		if err := r.nodeLocalPoolReader().Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
			return fmt.Errorf("reading GarageNode before reserving managed PVC %s: %w", pvcName, err)
		}
		if current.UID != node.UID {
			return fmt.Errorf("refusing to reserve managed PVC across GarageNode recreation: expected %s, got %s", node.UID, current.UID)
		}
		record, recorded, err := managedNodePVCReservation(current, pvcName)
		if err != nil {
			return err
		}
		if recorded && record.UID != "" {
			return fmt.Errorf("refusing to replace bound managed PVC %s with recorded UID %s", pvcName, record.UID)
		}
		current.Status.Conditions = slices.Clone(desiredConditions)
		updated := garagev1beta1.ManagedNodePVCStatus{Name: pvcName, PendingReservationHash: reservationHash}
		if recorded {
			for i := range current.Status.ManagedPVCs {
				if current.Status.ManagedPVCs[i].Name == pvcName {
					current.Status.ManagedPVCs[i] = updated
				}
			}
		} else {
			current.Status.ManagedPVCs = append(current.Status.ManagedPVCs, updated)
		}
		slices.SortFunc(current.Status.ManagedPVCs, func(a, b garagev1beta1.ManagedNodePVCStatus) int {
			return strings.Compare(a.Name, b.Name)
		})
		if err := r.Status().Update(ctx, current); err != nil {
			if errors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("persisting pending managed PVC %s reservation: %w", pvcName, err)
		}
		*node = *current.DeepCopy()
		return nil
	}
	return fmt.Errorf("persisting pending managed PVC %s reservation exhausted conflict retries", pvcName)
}

func (r *GarageNodeReconciler) persistManagedNodePVCUID(
	ctx context.Context, node *garagev1beta1.GarageNode, pvc *corev1.PersistentVolumeClaim,
) error {
	if node.UID == "" || pvc.UID == "" {
		return fmt.Errorf("cannot persist managed PVC identity without GarageNode and PVC UIDs")
	}
	// Reconciliation may have already changed conditions in memory (for example,
	// clearing Suspended immediately before workload creation). Preserve those
	// desired condition changes while fetching the latest object for the PVC UID
	// reservation; otherwise assigning the fetched object back to node resurrects
	// stale conditions and the later status update never sees their removal.
	desiredConditions := slices.Clone(node.Status.Conditions)
	for attempt := 0; attempt < StatusUpdateMaxRetries; attempt++ {
		current := &garagev1beta1.GarageNode{}
		if err := r.nodeLocalPoolReader().Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
			return fmt.Errorf("reading GarageNode before persisting managed PVC %s/%s UID: %w", pvc.Namespace, pvc.Name, err)
		}
		if current.UID != node.UID {
			return fmt.Errorf("refusing to persist managed PVC UID across GarageNode recreation: expected %s, got %s", node.UID, current.UID)
		}
		record, recorded, err := managedNodePVCReservation(current, pvc.Name)
		if err != nil {
			return err
		}
		if recorded && record.UID != "" {
			if record.UID != pvc.UID {
				return fmt.Errorf("managed PVC %s/%s UID %s does not match recorded UID %s", pvc.Namespace, pvc.Name, pvc.UID, record.UID)
			}
			current.Status.Conditions = slices.Clone(desiredConditions)
			*node = *current.DeepCopy()
			return nil
		}
		if recorded {
			if pvc.Annotations[managedPVCNodeUIDAnnotation] != string(current.UID) ||
				!managedNodePVCNonceMatches(pvc, record.PendingReservationHash) {
				return fmt.Errorf("refusing to bind managed PVC %s/%s because its nonce does not match the pending GarageNode reservation", pvc.Namespace, pvc.Name)
			}
		}
		current.Status.Conditions = slices.Clone(desiredConditions)
		bound := garagev1beta1.ManagedNodePVCStatus{Name: pvc.Name, UID: pvc.UID}
		if recorded {
			for i := range current.Status.ManagedPVCs {
				if current.Status.ManagedPVCs[i].Name == pvc.Name {
					current.Status.ManagedPVCs[i] = bound
				}
			}
		} else {
			current.Status.ManagedPVCs = append(current.Status.ManagedPVCs, bound)
		}
		slices.SortFunc(current.Status.ManagedPVCs, func(a, b garagev1beta1.ManagedNodePVCStatus) int {
			return strings.Compare(a.Name, b.Name)
		})
		if err := r.Status().Update(ctx, current); err != nil {
			if errors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("persisting managed PVC %s/%s UID %s: %w", pvc.Namespace, pvc.Name, pvc.UID, err)
		}
		*node = *current.DeepCopy()
		return nil
	}
	return fmt.Errorf("persisting managed PVC %s/%s UID exhausted conflict retries", pvc.Namespace, pvc.Name)
}

func validateManagedNodePVCProvenance(
	pvc *corev1.PersistentVolumeClaim,
	node *garagev1beta1.GarageNode,
	statefulSet *appsv1.StatefulSet,
) error {
	controller := metav1.GetControllerOf(pvc)
	if controller != nil {
		if statefulSet != nil && metav1.IsControlledBy(statefulSet, node) &&
			statefulSet.DeletionTimestamp.IsZero() && metav1.IsControlledBy(pvc, statefulSet) {
			return nil
		}
		return fmt.Errorf("refusing to adopt or mutate convention-named PVC %s/%s because its controller owner is not the exact GarageNode StatefulSet", pvc.Namespace, pvc.Name)
	}
	if pinnedUID, present := pvc.Annotations[managedPVCNodeUIDAnnotation]; present {
		if node.UID == "" || pinnedUID != string(node.UID) {
			return fmt.Errorf("refusing to adopt or mutate convention-named PVC %s/%s because its GarageNode UID correlation %q does not match %q", pvc.Namespace, pvc.Name, pinnedUID, node.UID)
		}
		return fmt.Errorf("refusing to adopt or mutate controllerless convention-named PVC %s/%s based only on its user-writable GarageNode UID annotation; exact live StatefulSet/Pod evidence is required", pvc.Namespace, pvc.Name)
	}
	return fmt.Errorf("refusing to adopt or mutate convention-named PVC %s/%s without strong evidence from the live exact-owned StatefulSet; labels and annotations alone are not ownership", pvc.Namespace, pvc.Name)
}

func statefulSetDeclaresPVC(statefulSet *appsv1.StatefulSet, pvcName string) bool {
	if statefulSet == nil {
		return false
	}
	for i := range statefulSet.Spec.VolumeClaimTemplates {
		if fmt.Sprintf("%s-%s-0", statefulSet.Spec.VolumeClaimTemplates[i].Name, statefulSet.Name) == pvcName {
			return true
		}
	}
	return false
}

func (r *GarageNodeReconciler) ensureManagedNodePVCProvenance(
	ctx context.Context,
	pvc *corev1.PersistentVolumeClaim,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	if !pvc.DeletionTimestamp.IsZero() {
		return fmt.Errorf("refusing terminating convention-named PVC %s/%s UID %s", pvc.Namespace, pvc.Name, pvc.UID)
	}
	record, recorded, err := managedNodePVCReservation(node, pvc.Name)
	if err != nil {
		return err
	}
	handoff, handoffErr := retainedAutoModePVCHandoff(cluster, node, pvc)
	if handoffErr != nil {
		return handoffErr
	}
	if handoff != nil {
		if recorded && record.UID != "" && record.UID != pvc.UID {
			return fmt.Errorf("refusing retained Auto-mode PVC %s/%s UID %s because replacement GarageNode status records UID %s", pvc.Namespace, pvc.Name, pvc.UID, record.UID)
		}
		if err := r.ensureManagedNodePVCReplacementBarrier(ctx, pvc, node); err != nil {
			return err
		}
		if !recorded || record.UID == "" {
			if err := r.persistManagedNodePVCUID(ctx, node, pvc); err != nil {
				return err
			}
		}
		if pvc.Annotations[managedPVCNodeUIDAnnotation] != string(node.UID) {
			patch := client.MergeFrom(pvc.DeepCopy())
			if pvc.Annotations == nil {
				pvc.Annotations = map[string]string{}
			}
			pvc.Annotations[managedPVCNodeUIDAnnotation] = string(node.UID)
			if err := r.Patch(ctx, pvc, patch); err != nil {
				return fmt.Errorf("transferring retained Auto-mode PVC %s/%s to GarageNode UID %s: %w", pvc.Namespace, pvc.Name, node.UID, err)
			}
		}
		return nil
	}
	if recorded && record.UID != "" {
		if pvc.UID == "" || pvc.UID != record.UID {
			return fmt.Errorf("refusing managed PVC %s/%s UID %s because GarageNode status records UID %s", pvc.Namespace, pvc.Name, pvc.UID, record.UID)
		}
		return r.ensureManagedNodePVCReplacementBarrier(ctx, pvc, node)
	}
	if recorded {
		if node.UID == "" || pvc.Annotations[managedPVCNodeUIDAnnotation] != string(node.UID) ||
			!managedNodePVCNonceMatches(pvc, record.PendingReservationHash) {
			return fmt.Errorf("refusing convention-named PVC %s/%s because its nonce does not match the pending GarageNode reservation", pvc.Namespace, pvc.Name)
		}
		if err := r.ensureManagedNodePVCReplacementBarrier(ctx, pvc, node); err != nil {
			return err
		}
		return r.persistManagedNodePVCUID(ctx, node, pvc)
	}
	// Legacy migration is an identity decision too. Re-read the exact
	// StatefulSet authoritatively so a deleted/replaced workload lingering in the
	// cache cannot authorize adoption of a same-name claim.
	statefulSet := &appsv1.StatefulSet{}
	if err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{
		Name: node.Name, Namespace: cluster.Namespace,
	}, statefulSet); err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("reading authoritative GarageNode StatefulSet before legacy PVC migration: %w", err)
		}
		statefulSet = nil
	}
	labels := pvc.GetLabels()
	correlatedUID := pvc.Annotations[managedPVCNodeUIDAnnotation]
	legacyShape := metav1.GetControllerOf(pvc) == nil && (correlatedUID == "" || correlatedUID == string(node.UID)) &&
		labels[labelAppManagedBy] == operatorName && labels[labelAppComponent] == nodeValue &&
		labels[labelGarageNode] == node.Name && labels[labelCluster] == cluster.Name
	if legacyShape {
		if err := r.validateLegacyManagedNodePVCLivePod(ctx, pvc, node, statefulSet); err != nil {
			return err
		}
	} else if err := validateManagedNodePVCProvenance(pvc, node, statefulSet); err != nil {
		return err
	}
	// Fence deletion and same-name recreation before persisting the legacy
	// claim's UID. Otherwise a crash after the status write could leave a short
	// window in which the live-Pod proof disappears and the authenticated claim
	// is replaced before the next reconcile establishes the barrier.
	if err := r.ensureManagedNodePVCReplacementBarrier(ctx, pvc, node); err != nil {
		return err
	}
	if err := r.persistManagedNodePVCUID(ctx, node, pvc); err != nil {
		return err
	}
	if node.UID == "" || pvc.Annotations[managedPVCNodeUIDAnnotation] != "" {
		return nil
	}
	patch := client.MergeFrom(pvc.DeepCopy())
	if pvc.Annotations == nil {
		pvc.Annotations = map[string]string{}
	}
	pvc.Annotations[managedPVCNodeUIDAnnotation] = string(node.UID)
	if err := r.Patch(ctx, pvc, patch); err != nil {
		return fmt.Errorf("pinning convention-named PVC %s/%s to GarageNode UID %s: %w", pvc.Namespace, pvc.Name, node.UID, err)
	}
	return nil
}

func (r *GarageNodeReconciler) ensureManagedNodePVCReplacementBarrier(
	ctx context.Context, pvc *corev1.PersistentVolumeClaim, node *garagev1beta1.GarageNode,
) error {
	statefulSet := &appsv1.StatefulSet{}
	exactStatefulSetControl := false
	if err := r.nodeLocalPoolReader().Get(ctx, types.NamespacedName{
		Name: node.Name, Namespace: pvc.Namespace,
	}, statefulSet); err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("reading authoritative StatefulSet before updating managed PVC replacement barrier: %w", err)
		}
	} else {
		controller := metav1.GetControllerOf(pvc)
		exactStatefulSetControl = node.UID != "" && statefulSet.DeletionTimestamp.IsZero() &&
			metav1.IsControlledBy(statefulSet, node) && controller != nil &&
			controller.UID == statefulSet.UID && controller.Kind == "StatefulSet" &&
			controller.APIVersion == appsv1.SchemeGroupVersion.String()
	}

	hasBarrier := controllerutil.ContainsFinalizer(pvc, managedPVCFinalizer)
	if exactStatefulSetControl == !hasBarrier {
		return nil
	}
	if exactStatefulSetControl {
		controllerutil.RemoveFinalizer(pvc, managedPVCFinalizer)
	} else {
		controllerutil.AddFinalizer(pvc, managedPVCFinalizer)
	}
	if err := r.Update(ctx, pvc); err != nil {
		return fmt.Errorf("updating managed PVC %s/%s replacement barrier: %w", pvc.Namespace, pvc.Name, err)
	}
	if !exactStatefulSetControl {
		current := &corev1.PersistentVolumeClaim{}
		if err := r.nodeLocalPoolReader().Get(ctx, client.ObjectKeyFromObject(pvc), current); err != nil {
			return fmt.Errorf("verifying managed PVC replacement barrier: %w", err)
		}
		if current.UID != pvc.UID || !current.DeletionTimestamp.IsZero() ||
			!controllerutil.ContainsFinalizer(current, managedPVCFinalizer) {
			return fmt.Errorf("managed PVC %s/%s changed identity or began terminating while establishing its replacement barrier", pvc.Namespace, pvc.Name)
		}
		*pvc = *current
	}
	return nil
}

func (r *GarageNodeReconciler) validateLegacyManagedNodePVCLivePod(
	ctx context.Context,
	pvc *corev1.PersistentVolumeClaim,
	node *garagev1beta1.GarageNode,
	statefulSet *appsv1.StatefulSet,
) error {
	if statefulSet == nil || !metav1.IsControlledBy(statefulSet, node) ||
		!statefulSet.DeletionTimestamp.IsZero() || !statefulSetDeclaresPVC(statefulSet, pvc.Name) {
		return fmt.Errorf("refusing legacy convention-named PVC %s/%s without an exact live GarageNode-controlled StatefulSet declaration; labels alone are not ownership", pvc.Namespace, pvc.Name)
	}
	pod := &corev1.Pod{}
	podKey := types.NamespacedName{Name: statefulSet.Name + "-0", Namespace: statefulSet.Namespace}
	if err := r.nodeLocalPoolReader().Get(ctx, podKey, pod); err != nil {
		if errors.IsNotFound(err) {
			return fmt.Errorf("refusing legacy convention-named PVC %s/%s because exact StatefulSet Pod %s is absent", pvc.Namespace, pvc.Name, podKey)
		}
		return fmt.Errorf("reading exact StatefulSet Pod %s before legacy PVC adoption: %w", podKey, err)
	}
	if !pod.DeletionTimestamp.IsZero() || !metav1.IsControlledBy(pod, statefulSet) {
		return fmt.Errorf("refusing legacy convention-named PVC %s/%s because Pod %s is deleting or is not controlled by the exact StatefulSet UID %s", pvc.Namespace, pvc.Name, podKey, statefulSet.UID)
	}
	for i := range pod.Spec.Volumes {
		claim := pod.Spec.Volumes[i].PersistentVolumeClaim
		if claim != nil && claim.ClaimName == pvc.Name {
			return nil
		}
	}
	return fmt.Errorf("refusing legacy convention-named PVC %s/%s because exact live Pod %s does not reference it", pvc.Namespace, pvc.Name, podKey)
}

// stsPVCRetentionPolicy translates the owning tier's explicit PVC policy into
// the per-GarageNode StatefulSet policy. Nil leaves Kubernetes' Retain/Retain
// default, which is the established default for both storage and unified
// per-GarageNode gateway identities.
// pvcRetentionDelete is the API string for "delete PVCs when the STS is
// deleted/scaled" — matches the enum value in the v1beta2 CRD.
const pvcRetentionDelete = "Delete"

// stsPVCRetentionPolicy returns the desired retention policy, spelling out the
// API server's own default when the user set none.
//
// Returning nil here would be silently corrosive: the API server defaults the
// stored StatefulSet to Retain/Retain, so the reconcile-time
// DeepEqual(existing, desired) compared a defaulted struct against nil, decided
// the policy had "changed", and rewrote the StatefulSet on every single pass.
// Nearly no cluster sets pvcRetentionPolicy, so that hot loop ran for nearly
// every GarageNode — burning API writes and slowing every other reconcile.
// Retain/Retain is exactly what the API server was already storing, so this is
// the same behaviour, just stated explicitly enough to compare equal.
func stsPVCRetentionPolicy(cluster *garagev1beta2.GarageCluster, node *garagev1beta1.GarageNode) *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
	apiServerDefault := func() *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
		return &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
			WhenDeleted: appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
			WhenScaled:  appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
		}
	}
	if node.Spec.Gateway {
		if cluster.Spec.Gateway == nil || cluster.Spec.Gateway.PVCRetentionPolicy == nil {
			return apiServerDefault()
		}
		return translatePVCRetentionPolicy(cluster.Spec.Gateway.PVCRetentionPolicy)
	}
	if !cluster.HasStorageTier() || cluster.Spec.Storage.PVCRetentionPolicy == nil {
		return apiServerDefault()
	}
	return translatePVCRetentionPolicy(cluster.Spec.Storage.PVCRetentionPolicy)
}

func translatePVCRetentionPolicy(rp *garagev1beta2.PVCRetentionPolicy) *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
	out := &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
		WhenDeleted: appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
		WhenScaled:  appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
	}
	if rp.WhenDeleted == pvcRetentionDelete {
		out.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
	}
	if rp.WhenScaled == pvcRetentionDelete {
		out.WhenScaled = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
	}
	return out
}

// prepareAutoModePVCHandoffBeforeFinalization records the exact retained PVC
// identities of an operator-owned Auto-mode node before its GarageNode UID is
// allowed to disappear. Normal Auto scale-down prepares this status from the
// parent controller before issuing DELETE, but a user-approved lost-source
// deletion reaches this finalizer directly. Without the second boundary, the
// replacement Auto slot sees a retained claim pinned to the old GarageNode UID
// without the parent status authorization required to transfer it.
//
// A deleting parent has no replacement slot to recreate, so its cleanup path is
// deliberately excluded. Manual nodes and any object without the exact
// controller reference are likewise left to their existing PVC policy.
func (r *GarageNodeReconciler) prepareAutoModePVCHandoffBeforeFinalization(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	if node == nil || cluster == nil || !cluster.DeletionTimestamp.IsZero() ||
		node.Spec.ClusterRef.Name != cluster.Name ||
		!hasExactGarageClusterControllerReference(node, cluster) ||
		node.Labels[labelAppManagedBy] != managedByOperatorValue ||
		node.Labels[labelAutoNodeSlot] == "" ||
		(node.Labels[labelTier] != tierStorage && node.Labels[labelTier] != tierGateway) {
		return nil
	}
	// A completed (or still-draining) cycle already provisioned fresh storage for
	// the promoted sibling. Publishing a retained-PVC handoff here would force
	// that sibling — which has no reservation nonce — to bind claims it never
	// requested and fail the GarageCluster forever (#541).
	if node.Status.CyclePhase != "" || node.Status.CycleSiblingName != "" {
		return nil
	}

	liveCluster := cluster
	if reader := r.nodeLocalPoolReader(); reader != nil {
		fresh := &garagev1beta2.GarageCluster{}
		if err := reader.Get(ctx, client.ObjectKeyFromObject(cluster), fresh); err != nil {
			if errors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("reading GarageCluster before publishing retained Auto-mode PVC handoff: %w", err)
		}
		if !fresh.DeletionTimestamp.IsZero() {
			return nil
		}
		liveCluster = fresh
	}

	clusterReconciler := &GarageClusterReconciler{
		Client: r.Client, APIReader: r.APIReader, Scheme: r.Scheme,
	}
	if err := clusterReconciler.prepareRetainedAutoModePVCHandoffs(ctx, liveCluster, node); err != nil {
		return fmt.Errorf("preparing retained Auto-mode PVC handoff for GarageNode %s: %w", node.Name, err)
	}
	return nil
}

// cleanupOwnerlessManagedNodePVCs closes the gap between reserving an exact
// PVC identity and creating its StatefulSet. Kubernetes' StatefulSet retention
// policy cannot delete a claim that the StatefulSet never came to control, so
// Delete policy handles those exact controller reservations here. Retain policy
// deliberately leaves every claim untouched.
func (r *GarageNodeReconciler) cleanupOwnerlessManagedNodePVCs(
	ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster,
) error {
	policy := stsPVCRetentionPolicy(cluster, node)
	deleteOwnerless := policy != nil && policy.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType

	statefulSet := &appsv1.StatefulSet{}
	statefulSetExists := false
	reader := r.nodeLocalPoolReader()
	if err := reader.Get(ctx, types.NamespacedName{Name: node.Name, Namespace: cluster.Namespace}, statefulSet); err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("reading GarageNode StatefulSet before managed PVC finalization: %w", err)
		}
	} else {
		statefulSetExists = metav1.IsControlledBy(statefulSet, node)
	}

	for i := range node.Status.ManagedPVCs {
		record, found, err := managedNodePVCReservation(node, node.Status.ManagedPVCs[i].Name)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		pvc := &corev1.PersistentVolumeClaim{}
		key := types.NamespacedName{Name: record.Name, Namespace: cluster.Namespace}
		if err := reader.Get(ctx, key, pvc); err != nil {
			if errors.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("reading managed PVC %s before GarageNode finalization: %w", key, err)
		}

		exactReservation := record.UID != "" && pvc.UID == record.UID
		if record.PendingReservationHash != "" {
			exactReservation = pvc.Annotations[managedPVCNodeUIDAnnotation] == string(node.UID) &&
				managedNodePVCNonceMatches(pvc, record.PendingReservationHash)
		}
		if !exactReservation || pvc.UID == "" {
			// A same-name replacement or an unforgeable pending-reservation
			// mismatch is not ours to delete.
			continue
		}
		if controllerutil.ContainsFinalizer(pvc, managedPVCFinalizer) {
			controllerutil.RemoveFinalizer(pvc, managedPVCFinalizer)
			if err := r.Update(ctx, pvc); err != nil {
				return fmt.Errorf("releasing managed PVC %s replacement barrier during GarageNode finalization: %w", key, err)
			}
		}
		if !deleteOwnerless {
			continue
		}

		controller := metav1.GetControllerOf(pvc)
		controlledByExactStatefulSet := statefulSetExists && controller != nil &&
			controller.UID == statefulSet.UID && controller.Kind == "StatefulSet" &&
			controller.APIVersion == appsv1.SchemeGroupVersion.String()
		if controlledByExactStatefulSet {
			continue
		}

		uid := pvc.UID
		if err := r.Delete(ctx, pvc, &client.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid},
		}); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("deleting ownerless managed PVC %s UID %s: %w", key, uid, err)
		}
	}
	return nil
}

// expandNodePVCs resizes bound PVCs in-place when spec.storage.{metadata,data}.size
// grows. Required because StatefulSet.volumeClaimTemplates is immutable: a
// fresh template with a larger size won't propagate to existing PVCs without
// an explicit Update. Shrink is not supported and silently skipped — the
// underlying StorageClass would reject it anyway.
//
// #196 follow-up: PVC expansion was deleted in #192 with the legacy
// reconcileStatefulSet and never reimplemented; bumping size silently no-op'd.
func (r *GarageNodeReconciler) expandNodePVCs(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) error {
	if node.Spec.Storage == nil {
		return nil
	}
	log := logf.FromContext(ctx)
	stsName := node.Name

	// Build a list of (PVC-name-prefix, desired size). PVCs created from
	// volumeClaimTemplates follow the convention <template-name>-<sts>-<ord>;
	// for our 1-replica per-node STS that's <template>-<stsName>-0. Skip any
	// volume backed by existingClaim (migration adoption) — those PVCs are
	// user-managed; we don't own their size policy.
	type want struct {
		name string
		size resource.Quantity
	}
	var wants []want
	if m := node.Spec.Storage.Metadata; m != nil && m.ExistingClaim == "" && m.Type != garagev1beta1.VolumeTypeEmptyDir && m.Size != nil {
		wants = append(wants, want{name: fmt.Sprintf("%s-%s-0", metadataVolName, stsName), size: *m.Size})
	}
	if !node.Spec.Gateway {
		switch {
		case nodeHasMultiHDD(node):
			for i, dp := range node.Spec.Storage.DataPaths {
				if dp.ExistingClaim != "" || dp.Type == garagev1beta1.VolumeTypeEmptyDir || dp.Size == nil {
					continue
				}
				wants = append(wants, want{name: fmt.Sprintf("%s-%s-0", nodeMultiHDDDataVolName(i), stsName), size: *dp.Size})
			}
		default:
			if d := node.Spec.Storage.Data; d != nil && d.ExistingClaim == "" && d.Type != garagev1beta1.VolumeTypeEmptyDir && d.Size != nil {
				wants = append(wants, want{name: fmt.Sprintf("%s-%s-0", dataVolName, stsName), size: *d.Size})
			}
		}
	}

	reader := r.nodeLocalPoolReader()
	existingStatefulSet := &appsv1.StatefulSet{}
	if err := reader.Get(ctx, types.NamespacedName{Name: stsName, Namespace: cluster.Namespace}, existingStatefulSet); err == nil {
		if !metav1.IsControlledBy(existingStatefulSet, node) {
			return fmt.Errorf("refusing PVC expansion because StatefulSet %s/%s is not controlled by GarageNode %s/%s UID %s", existingStatefulSet.Namespace, existingStatefulSet.Name, node.Namespace, node.Name, node.UID)
		}
	} else if !errors.IsNotFound(err) {
		return fmt.Errorf("get StatefulSet %s before PVC expansion: %w", stsName, err)
	}

	var rejected []string
	for _, w := range wants {
		pvc := &corev1.PersistentVolumeClaim{}
		if err := reader.Get(ctx, types.NamespacedName{Name: w.name, Namespace: cluster.Namespace}, pvc); err != nil {
			if errors.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("get PVC %s: %w", w.name, err)
		}
		if err := r.ensureManagedNodePVCProvenance(ctx, pvc, node, cluster); err != nil {
			return err
		}
		current, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
		if !ok || current.Cmp(w.size) >= 0 {
			continue
		}
		log.Info("Expanding PVC", "pvc", w.name, "from", current.String(), "to", w.size.String())
		if pvc.Spec.Resources.Requests == nil {
			pvc.Spec.Resources.Requests = corev1.ResourceList{}
		}
		pvc.Spec.Resources.Requests[corev1.ResourceStorage] = w.size
		if err := r.Update(ctx, pvc); err != nil {
			// Surface on status but don't fatal — likely the StorageClass
			// disallows expansion; admin can resolve out-of-band (#537).
			log.Error(err, "PVC expand rejected", "pvc", w.name)
			rejected = append(rejected, fmt.Sprintf("%s: %v", w.name, err))
		}
	}
	return r.setPVCExpansionCondition(ctx, node, rejected)
}

// setPVCExpansionCondition records (or removes) ConditionPVCExpansionFailed.
// A rejected expansion never gates layout, rollout, drain, or Ready; it only
// makes the StorageClass/API refusal visible on the GarageNode (#537).
func (r *GarageNodeReconciler) setPVCExpansionCondition(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	rejected []string,
) error {
	existing := meta.FindStatusCondition(node.Status.Conditions, garagev1beta1.ConditionPVCExpansionFailed)
	if len(rejected) == 0 {
		if existing == nil {
			return nil
		}
		apply := func() {
			meta.RemoveStatusCondition(&node.Status.Conditions, garagev1beta1.ConditionPVCExpansionFailed)
		}
		apply()
		return UpdateStatusWithRetry(ctx, r.Client, node, apply)
	}
	message := limitStatusConditionMessage(strings.Join(rejected, "; "))
	desired := metav1.Condition{
		Type:               garagev1beta1.ConditionPVCExpansionFailed,
		Status:             metav1.ConditionTrue,
		Reason:             garagev1beta1.ReasonPVCExpansionRejected,
		Message:            message,
		ObservedGeneration: node.Generation,
	}
	if existing != nil &&
		existing.Status == desired.Status &&
		existing.Reason == desired.Reason &&
		existing.Message == desired.Message &&
		existing.ObservedGeneration == desired.ObservedGeneration {
		return nil
	}
	apply := func() { meta.SetStatusCondition(&node.Status.Conditions, desired) }
	apply()
	return UpdateStatusWithRetry(ctx, r.Client, node, apply)
}

// nodeMultiHDDDataPath returns the default mount path for the i-th data volume
// on a multi-HDD GarageNode when the spec carries no explicit Path. Single-HDD
// nodes continue to use the legacy `/data/data` (see helpers.go `dataPath`).
// Multi-HDD mount paths are sibling directories under /data so they match the
// cluster-tier multi-HDD layout.
func nodeMultiHDDDataPath(i int) string {
	return fmt.Sprintf("/data/data-%d", i)
}

// effectiveDataPathMount returns the in-container mount path for the i-th
// multi-HDD data volume: the user-provided dp.Path when set, otherwise the
// default `/data/data-<i>`. Used by both the StatefulSet volumeMounts and the
// per-node ConfigMap renderer so the K8s mount path and Garage's
// `data_dir = [{ path = ... }]` always agree.
func effectiveDataPathMount(dp garagev1beta1.NodeVolumeConfig, i int) string {
	if dp.Path != "" {
		return dp.Path
	}
	return nodeMultiHDDDataPath(i)
}

// nodeMultiHDDDataVolName returns the volume/PVC-template name for the i-th
// data volume on a multi-HDD GarageNode.
func nodeMultiHDDDataVolName(i int) string {
	return fmt.Sprintf("%s-%d", dataVolName, i)
}

// nodeHasMultiHDD reports whether the GarageNode uses the multi-HDD layout
// (storage.dataPaths). False for gateways, single-Data, or unset storage.
func nodeHasMultiHDD(node *garagev1beta1.GarageNode) bool {
	if node.Spec.Gateway || node.Spec.Storage == nil {
		return false
	}
	return len(node.Spec.Storage.DataPaths) > 0
}

// lookupPVCCapacity returns a TOML-ready exact byte count for
// the named PVC, preferring its spec.resources.requests.storage and falling
// back to status.capacity.storage. Returns "" if neither is set or the PVC
// is not found. Used by the per-node ConfigMap renderer to heal multi-HDD
// GarageNodes whose `spec.storage.dataPaths[].size` is unset — a state the
// pre-#205 legacy-STS migration would leave behind, causing Garage to
// reject `data_dir` (no capacity) and the storage pod to crashloop.
func (r *GarageNodeReconciler) lookupPVCCapacity(ctx context.Context, ns, name string) string {
	pvc := &corev1.PersistentVolumeClaim{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, pvc); err != nil {
		return ""
	}
	if req, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; ok && !req.IsZero() {
		return garageBytesize(&req)
	}
	if cap, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok && !cap.IsZero() {
		return garageBytesize(&cap)
	}
	return ""
}

// emptyDirSource builds an EmptyDir volume source, honoring an optional size as
// the medium's sizeLimit. A sized EmptyDir bounds ephemeral scratch so a runaway
// pod can't exhaust the node's ephemeral storage (#283) — this is what
// `type: EmptyDir` + `size: 10Gi` (the garage-ephemeral-limited sample) means.
// Without a size the volume is unbounded (limited only by node capacity),
// preserving prior behavior for sizeless ephemeral clusters.
func emptyDirSource(size *resource.Quantity) *corev1.EmptyDirVolumeSource {
	src := &corev1.EmptyDirVolumeSource{}
	if size != nil && !size.IsZero() {
		s := size.DeepCopy()
		src.SizeLimit = &s
	}
	return src
}

// buildNodeVolumesAndMounts returns volumes and volume mounts for a GarageNode's StatefulSet.
func (r *GarageNodeReconciler) buildNodeVolumesAndMounts(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) ([]corev1.Volume, []corev1.VolumeMount) {
	configName := cluster.Name + "-config"
	if nodeHasConfigOverrides(node) {
		configName = garageNodeConfigBaseName(cluster, node)
	}
	return r.buildNodeVolumesAndMountsForConfig(node, cluster, configName)
}

func (r *GarageNodeReconciler) buildNodeVolumesAndMountsForConfig(
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	configName string,
) ([]corev1.Volume, []corev1.VolumeMount) {
	volumeMounts := []corev1.VolumeMount{
		{Name: configVolumeName, MountPath: configMountPath, ReadOnly: true},
		{Name: metadataVolName, MountPath: metadataPath},
	}
	if nodeHasMultiHDD(node) {
		for i, dp := range node.Spec.Storage.DataPaths {
			volumeMounts = append(volumeMounts, corev1.VolumeMount{
				Name:      nodeMultiHDDDataVolName(i),
				MountPath: effectiveDataPathMount(dp, i),
			})
		}
	} else {
		volumeMounts = append(volumeMounts, corev1.VolumeMount{Name: dataVolName, MountPath: dataPath})
	}

	volumes := []corev1.Volume{
		{
			Name:         configVolumeName,
			VolumeSource: garageConfigVolumeSource(cluster, configName),
		},
	}

	// Handle data volume(s):
	//  * multi-HDD: one entry per dataPaths[] — EmptyDir, existingClaim, or PVC template
	//  * single-HDD: gateway or EmptyDir type → EmptyDir; existingClaim → PVC inline; else → PVC template
	switch {
	case nodeHasMultiHDD(node):
		for i, dp := range node.Spec.Storage.DataPaths {
			vol := corev1.Volume{Name: nodeMultiHDDDataVolName(i)}
			switch {
			case dp.Type == garagev1beta1.VolumeTypeEmptyDir:
				vol.VolumeSource = corev1.VolumeSource{EmptyDir: emptyDirSource(dp.Size)}
				volumes = append(volumes, vol)
			case dp.ExistingClaim != "":
				vol.VolumeSource = corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: dp.ExistingClaim},
				}
				volumes = append(volumes, vol)
			}
			// else: dynamically provisioned via VolumeClaimTemplate (no Volume entry needed)
		}
	case node.Spec.Gateway || (node.Spec.Storage != nil && node.Spec.Storage.Data != nil && node.Spec.Storage.Data.Type == garagev1beta1.VolumeTypeEmptyDir):
		// Gateway data is always EmptyDir (no size field); an EmptyDir storage
		// data volume carries its size through as the sizeLimit (#283).
		var dataSize *resource.Quantity
		if node.Spec.Storage != nil && node.Spec.Storage.Data != nil {
			dataSize = node.Spec.Storage.Data.Size
		}
		volumes = append(volumes, corev1.Volume{
			Name:         dataVolName,
			VolumeSource: corev1.VolumeSource{EmptyDir: emptyDirSource(dataSize)},
		})
		if node.Spec.Gateway {
			volumes = append(volumes, gatewayDataMarkerVolume())
			volumeMounts = append(volumeMounts, gatewayDataMarkerMount())
		}
	case node.Spec.Storage != nil && node.Spec.Storage.Data != nil && node.Spec.Storage.Data.ExistingClaim != "":
		volumes = append(volumes, corev1.Volume{
			Name: dataVolName,
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: node.Spec.Storage.Data.ExistingClaim},
			},
		})
	}
	// else: data comes from VolumeClaimTemplate

	// Handle metadata volume: EmptyDir type → EmptyDir; existingClaim → PVC inline; else → VolumeClaimTemplate
	if node.Spec.Storage != nil && node.Spec.Storage.Metadata != nil {
		switch {
		case node.Spec.Storage.Metadata.Type == garagev1beta1.VolumeTypeEmptyDir:
			volumes = append(volumes, corev1.Volume{
				Name:         metadataVolName,
				VolumeSource: corev1.VolumeSource{EmptyDir: emptyDirSource(node.Spec.Storage.Metadata.Size)},
			})
		case node.Spec.Storage.Metadata.ExistingClaim != "":
			volumes = append(volumes, corev1.Volume{
				Name: metadataVolName,
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: node.Spec.Storage.Metadata.ExistingClaim},
				},
			})
		}
	}
	// else: metadata comes from VolumeClaimTemplate

	credentialVolumes, credentialMounts := buildGarageCredentialVolumesAndMounts(cluster, node.Spec.Gateway)
	volumes = append(volumes, credentialVolumes...)
	volumeMounts = append(volumeMounts, credentialMounts...)

	volumes = applyNodeStorageSubPaths(node, volumes, volumeMounts)

	return volumes, volumeMounts
}

// nodeStorageVolumeBinding is the existingClaim and subPath one rendered
// storage volume name resolves to.
type nodeStorageVolumeBinding struct {
	claim   string
	subPath string
}

// nodeStorageVolumeBindings maps each rendered storage volume name (metadata,
// data, data-<i>) to its existingClaim and subPath. Gateway data is always an
// EmptyDir, and operator-created PVCs and EmptyDir volumes never carry a
// subPath (admission requires existingClaim), so they map to an empty binding.
func nodeStorageVolumeBindings(node *garagev1beta1.GarageNode) map[string]nodeStorageVolumeBinding {
	out := map[string]nodeStorageVolumeBinding{}
	if node == nil || node.Spec.Storage == nil {
		return out
	}
	bind := func(name string, volume *garagev1beta1.NodeVolumeConfig) {
		if volume == nil || volume.ExistingClaim == "" {
			return
		}
		out[name] = nodeStorageVolumeBinding{claim: volume.ExistingClaim, subPath: volume.SubPath}
	}
	bind(metadataVolName, node.Spec.Storage.Metadata)
	if node.Spec.Gateway {
		return out
	}
	if nodeHasMultiHDD(node) {
		for i := range node.Spec.Storage.DataPaths {
			bind(nodeMultiHDDDataVolName(i), &node.Spec.Storage.DataPaths[i])
		}
		return out
	}
	bind(dataVolName, node.Spec.Storage.Data)
	return out
}

// applyNodeStorageSubPaths renders spec.storage.*.subPath onto the Garage
// container mounts and declares a shared existingClaim only once. The first
// storage volume that binds a claim keeps its volume name (metadata wins
// when it binds the claim); later volumes bound to the same claim are dropped and
// their mounts are rewritten to the kept volume with their own subPath.
// Kubernetes accepts one Pod volume per name, and a claim declared twice
// would be mounted twice for no benefit.
func applyNodeStorageSubPaths(node *garagev1beta1.GarageNode, volumes []corev1.Volume, mounts []corev1.VolumeMount) []corev1.Volume {
	bindings := nodeStorageVolumeBindings(node)
	if len(bindings) == 0 {
		return volumes
	}
	// Visit metadata before data so a claim shared with metadata keeps the
	// metadata volume name, which the factor-migration purge init container
	// mounts by name.
	order := make([]int, 0, len(volumes))
	for i := range volumes {
		if volumes[i].Name == metadataVolName {
			order = append(order, i)
		}
	}
	for i := range volumes {
		if volumes[i].Name != metadataVolName {
			order = append(order, i)
		}
	}
	claimVolume := map[string]string{}
	rename := map[string]string{}
	dropped := map[int]struct{}{}
	for _, i := range order {
		volume := volumes[i]
		binding, isStorage := bindings[volume.Name]
		if isStorage && volume.PersistentVolumeClaim != nil && binding.claim != "" {
			if existing, seen := claimVolume[binding.claim]; seen {
				rename[volume.Name] = existing
				dropped[i] = struct{}{}
				continue
			}
			claimVolume[binding.claim] = volume.Name
		}
	}
	kept := make([]corev1.Volume, 0, len(volumes)-len(dropped))
	for i := range volumes {
		if _, drop := dropped[i]; !drop {
			kept = append(kept, volumes[i])
		}
	}
	for i := range mounts {
		binding, isStorage := bindings[mounts[i].Name]
		if !isStorage {
			continue
		}
		mounts[i].SubPath = binding.subPath
		if target, renamed := rename[mounts[i].Name]; renamed {
			mounts[i].Name = target
		}
	}
	return kept
}

// nodeStorageMountSubPath returns the subPath rendered on the Garage
// container mount at mountPath, so operator init containers that mount the
// same directory see the same subdirectory.
func nodeStorageMountSubPath(podSpec corev1.PodSpec, mountPath string) (string, string, bool) {
	for i := range podSpec.Containers {
		if podSpec.Containers[i].Name != defaultAppName {
			continue
		}
		for j := range podSpec.Containers[i].VolumeMounts {
			mount := podSpec.Containers[i].VolumeMounts[j]
			if mount.MountPath == mountPath {
				return mount.Name, mount.SubPath, true
			}
		}
	}
	return "", "", false
}

// buildNodeVolumeClaimTemplates returns PVC templates for a GarageNode's StatefulSet.
// PVCs inherit the per-node labels so e2e selectors and observability tooling can
// filter "all PVCs of cluster X" via garage.rajsingh.info/cluster=<name>.
func (r *GarageNodeReconciler) buildNodeVolumeClaimTemplates(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) []corev1.PersistentVolumeClaim {
	var templates []corev1.PersistentVolumeClaim
	labels := r.labelsForNode(node, cluster)

	addMetadata := func(pvc corev1.PersistentVolumeClaim, volume *garagev1beta1.NodeVolumeConfig) corev1.PersistentVolumeClaim {
		if pvc.Labels == nil {
			pvc.Labels = map[string]string{}
		}
		if volume != nil {
			for k, v := range volume.Labels {
				pvc.Labels[k] = v
			}
			if len(volume.Annotations) > 0 {
				pvc.Annotations = maps.Clone(volume.Annotations)
			}
		}
		for k, v := range labels {
			pvc.Labels[k] = v
		}
		if node.UID != "" {
			if pvc.Annotations == nil {
				pvc.Annotations = map[string]string{}
			}
			pvc.Annotations[managedPVCNodeUIDAnnotation] = string(node.UID)
		}
		return applyNodeVolumeDataSource(pvc, volume)
	}
	applySelector := func(pvc corev1.PersistentVolumeClaim, volume *garagev1beta1.NodeVolumeConfig, volumeName string, dataPathIndex int) corev1.PersistentVolumeClaim {
		var selector *metav1.LabelSelector
		if volume != nil {
			selector = volume.Selector
		}
		if selector == nil {
			selector = inheritedManagedPVCSelector(node, cluster, volumeName, dataPathIndex)
		}
		if selector != nil {
			pvc.Spec.Selector = selector.DeepCopy()
		}
		return pvc
	}

	if node.Spec.Storage == nil {
		return templates
	}

	// Metadata PVC (if not using existingClaim and not EmptyDir)
	if meta := node.Spec.Storage.Metadata; meta != nil {
		if meta.ExistingClaim == "" && meta.Type != garagev1beta1.VolumeTypeEmptyDir && meta.Size != nil {
			pvc := addMetadata(withVolumeAttributesClass(buildBasePVC(metadataVolName, *meta.Size, meta.StorageClassName, meta.AccessModes), meta.VolumeAttributesClassName), meta)
			templates = append(templates, applySelector(pvc, meta, metadataVolName, -1))
		}
	} else {
		// Default metadata PVC when storage is specified but metadata config is omitted
		pvc := addMetadata(buildBasePVC(metadataVolName, resource.MustParse("10Gi"), nil, nil), nil)
		templates = append(templates, pvc)
	}

	// Data PVC(s)
	if !node.Spec.Gateway {
		switch {
		case nodeHasMultiHDD(node):
			for i, dp := range node.Spec.Storage.DataPaths {
				if dp.ExistingClaim != "" || dp.Type == garagev1beta1.VolumeTypeEmptyDir || dp.Size == nil {
					continue
				}
				pvc := addMetadata(withVolumeAttributesClass(buildBasePVC(nodeMultiHDDDataVolName(i), *dp.Size, dp.StorageClassName, dp.AccessModes), dp.VolumeAttributesClassName), &dp)
				templates = append(templates, applySelector(pvc, &dp, dataVolName, i))
			}
		default:
			if data := node.Spec.Storage.Data; data != nil && data.ExistingClaim == "" && data.Type != garagev1beta1.VolumeTypeEmptyDir && data.Size != nil {
				pvc := addMetadata(withVolumeAttributesClass(buildBasePVC(dataVolName, *data.Size, data.StorageClassName, data.AccessModes), data.VolumeAttributesClassName), data)
				templates = append(templates, applySelector(pvc, data, dataVolName, -1))
			}
		}
	}

	return templates
}

func applyNodeVolumeDataSource(pvc corev1.PersistentVolumeClaim, volume *garagev1beta1.NodeVolumeConfig) corev1.PersistentVolumeClaim {
	if volume == nil || volume.DataSourceRef == nil || volume.ExistingClaim != "" || volume.Type == garagev1beta1.VolumeTypeEmptyDir {
		return pvc
	}
	pvc.Spec.DataSourceRef = volume.DataSourceRef.DeepCopy()
	return pvc
}

// inheritedManagedPVCSelector is a compatibility fallback for an old
// operator-generated child that predates NodeVolumeConfig.selector. It only
// affects a newly created/missing StatefulSet claim template; reconciliation
// never rewrites an existing StatefulSet or already-created PVC. Explicit
// GarageNode selectors always win, including on ordinary Manual nodes.
func inheritedManagedPVCSelector(
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	volumeName string,
	dataPathIndex int,
) *metav1.LabelSelector {
	if !garageNodeUsesManagedPVCProfile(node, cluster) {
		return nil
	}
	if node.Spec.Gateway {
		if cluster.Spec.Gateway != nil && cluster.Spec.Gateway.Metadata != nil {
			return cluster.Spec.Gateway.Metadata.Selector
		}
		return nil
	}
	if cluster.Spec.Storage == nil {
		return nil
	}
	switch volumeName {
	case metadataVolName:
		if cluster.Spec.Storage.Metadata != nil {
			return cluster.Spec.Storage.Metadata.Selector
		}
	case dataVolName:
		data := cluster.Spec.Storage.Data
		if data == nil {
			return nil
		}
		if dataPathIndex >= 0 && dataPathIndex < len(data.Paths) &&
			data.Paths[dataPathIndex].Volume != nil && data.Paths[dataPathIndex].Volume.Selector != nil {
			return data.Paths[dataPathIndex].Volume.Selector
		}
		return data.Selector
	}
	return nil
}

func garageNodeUsesManagedPVCProfile(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) bool {
	if node == nil || cluster == nil ||
		node.Spec.External != nil || isNodeLocalPoolBacked(node) ||
		node.Spec.ClusterRef.Name != cluster.Name {
		return false
	}
	refNamespace := node.Spec.ClusterRef.Namespace
	if refNamespace == "" {
		refNamespace = node.Namespace
	}
	if refNamespace != cluster.Namespace {
		return false
	}
	if node.Labels[labelAppManagedBy] != managedByOperatorValue ||
		!hasExactGarageClusterControllerReference(node, cluster) {
		return false
	}
	if node.Spec.Gateway {
		_, canonical := parseAutoModeGatewayOrdinal(autoNodeSlotForCycle(node), cluster.Name)
		return canonical && cluster.Spec.LayoutPolicy != LayoutPolicyManual &&
			cluster.HasStorageTier() && cluster.HasGatewayTier()
	}
	_, canonical := parseAutoModeOrdinal(autoNodeSlotForCycle(node), cluster.Name)
	return canonical && cluster.EffectiveStorageLayoutPolicy() != LayoutPolicyManual
}

// applyInheritedManagedPVCSelectors snapshots the parent profile into a cycle
// replacement before it stops being a direct GarageCluster child. This keeps
// old pre-selector generated nodes repairable without trusting spoofable labels
// on the sibling or mutating the original live PVC topology.
func applyInheritedManagedPVCSelectors(
	spec *garagev1beta1.GarageNodeSpec,
	source *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) {
	if spec == nil || spec.Storage == nil || !garageNodeUsesManagedPVCProfile(source, cluster) {
		return
	}
	if metadata := spec.Storage.Metadata; metadata != nil && metadata.Selector == nil {
		if selector := inheritedManagedPVCSelector(source, cluster, metadataVolName, -1); selector != nil {
			metadata.Selector = selector.DeepCopy()
		}
	}
	if data := spec.Storage.Data; data != nil && data.Selector == nil {
		if selector := inheritedManagedPVCSelector(source, cluster, dataVolName, -1); selector != nil {
			data.Selector = selector.DeepCopy()
		}
	}
	for i := range spec.Storage.DataPaths {
		if spec.Storage.DataPaths[i].Selector == nil {
			if selector := inheritedManagedPVCSelector(source, cluster, dataVolName, i); selector != nil {
				spec.Storage.DataPaths[i].Selector = selector.DeepCopy()
			}
		}
	}
}

// labelsForNode returns labels for a GarageNode's resources.
//
// The tier label is critical: post-#190 the cluster-level API Service selects
// storage pods via {labelCluster, labelTier=storage}. Without it, the Service
// has no endpoints and admin/S3 traffic to <cluster>.<ns>.svc fails.
//
// Storage pods carry the cluster-level {labelAppName=garage, labelAppInstance=<cluster>}
// pair so externally-defined Services (Tailscale LBs, etc.) selecting on the
// pre-#190 convention {name=garage, instance=<cluster>, tier=storage} keep
// matching after the per-node refactor. The unique-per-STS identity comes from
// labelGarageNode, not from labelAppName/Instance.
func (r *GarageNodeReconciler) labelsForNode(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) map[string]string {
	tier := tierStorage
	if node.Spec.Gateway {
		tier = tierGateway
	}
	excluded := garageNodeExcludedFromAPIService(node)
	// StatefulSet-backed storage can leave the API Service via tier=draining.
	// Node-local-pool DaemonSets select MatchLabels tier=storage (immutable),
	// and daemonSetPodForNode lists that same tier — never flip NLP pods off
	// storage. They leave the API Service by clearing labelAPIServing instead (#535).
	if excluded && !isNodeLocalPoolBacked(node) {
		tier = tierDraining
	}
	labels := map[string]string{
		labelAppName:      defaultAppName,
		labelAppInstance:  cluster.Name,
		labelAppComponent: nodeValue,
		labelAppManagedBy: operatorName,
		labelCluster:      cluster.Name,
		labelTier:         tier,
		labelGarageNode:   node.Name,
	}
	if tier == tierStorage && !excluded {
		labels[labelAPIServing] = annotationTrue
	}
	if (tier == tierStorage || tier == tierDraining) && !isNodeLocalPoolBacked(node) {
		labels[labelStorageGroup] = storageGroupDefault
	}
	return labels
}

// garageNodeExcludedFromAPIService reports whether a storage GarageNode's Pod
// must leave the cluster API Service selector. While an annotated drain is in
// progress the Pod can lose its full-replication tables before the GarageNode
// is deleted; S3/Admin requests routed to it then fail with 403. StatefulSet
// Pods flip tier=draining; node-local-pool Pods clear labelAPIServing so the
// DaemonSet selector and daemonSetPodForNode keep working. The headless RPC
// Service selects only on labelCluster (#535).
func garageNodeExcludedFromAPIService(node *garagev1beta1.GarageNode) bool {
	if node == nil || node.Spec.Gateway || node.Spec.External != nil {
		return false
	}
	return node.Annotations[garagev1beta1.AnnotationDrain] == annotationTrue
}

// reconcileDrainAPIServiceExclusion patches the live managed Pod's API Service
// eligibility labels to match labelsForNode. StatefulSet reconcile is frozen
// during an active storage drain, and DaemonSet templates always want
// tier=storage, so the live Pod must be patched directly (#535).
func (r *GarageNodeReconciler) reconcileDrainAPIServiceExclusion(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	if node == nil || cluster == nil || node.Spec.External != nil {
		return nil
	}
	desired := r.labelsForNode(node, cluster)
	desiredTier := desired[labelTier]
	_, wantServing := desired[labelAPIServing]
	pod, err := r.managedPodForNode(ctx, node, cluster)
	if err != nil {
		// A missing Pod is a normal gap during create/delete; nothing to exclude.
		if stderrors.Is(err, errManagedPodAbsent) || errors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("reading managed Pod before API Service drain exclusion: %w", err)
	}
	currentServing := pod.Labels[labelAPIServing] == annotationTrue
	if pod.Labels[labelTier] == desiredTier && currentServing == wantServing {
		return nil
	}
	before := pod.DeepCopy()
	if pod.Labels == nil {
		pod.Labels = make(map[string]string)
	}
	pod.Labels[labelTier] = desiredTier
	if wantServing {
		pod.Labels[labelAPIServing] = annotationTrue
	} else {
		delete(pod.Labels, labelAPIServing)
	}
	if err := r.Patch(ctx, pod, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("patching Pod %s/%s API Service eligibility labels: %w", pod.Namespace, pod.Name, err)
	}
	logf.FromContext(ctx).Info("Updated Pod API Service eligibility labels",
		"pod", pod.Name, "tier", desiredTier, "apiServing", wantServing)
	return nil
}

// selectorLabelsForNode returns the per-STS selector. It must be unique per
// GarageNode (so each per-node STS owns exactly its own pod) and immutable for
// the lifetime of the STS. labelGarageNode is unique per node by construction;
// labelAppManagedBy is added as a defense-in-depth scope so the selector never
// matches a pod from an unrelated workload that happens to reuse the same node
// name. labelAppName/Instance are deliberately omitted — they carry
// cluster-shared values for external Service compatibility (see labelsForNode).
func (r *GarageNodeReconciler) selectorLabelsForNode(node *garagev1beta1.GarageNode) map[string]string {
	return map[string]string{
		labelAppManagedBy: operatorName,
		labelGarageNode:   node.Name,
	}
}

// reconcileNodeService creates or updates a per-node LoadBalancer/NodePort service for
// exposing the RPC port externally. Only called when spec.publicEndpoint is set.
//
// When this GarageNode is operator-owned in Auto mode (the cluster controller
// stamped publicEndpoint onto us as part of buildAutoModeStorageNode), the
// cluster controller already provisions the per-pod LoadBalancer Service at
// `<cluster>-<ord>-rpc` via reconcilePerNodeLoadBalancerServices. Creating a
// second Service from here would race with that one and split traffic across
// two different LB IPs. Skip the create in that case — reconcileNodeConfigMap
// still derives rpc_public_addr from the cluster-owned Service via
// effectiveNodeRPCServiceName.
func (r *GarageNodeReconciler) reconcileNodeService(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) error {
	if clusterOwnsAutoModePerNodeService(node) {
		return nil
	}
	ep := node.Spec.PublicEndpoint
	svcName := boundedDNS1123LabelName(node.Name + "-rpc")

	rpcPort := getRPCPort(cluster)

	var svcType corev1.ServiceType
	var svcMeta garagev1beta1.ServiceMeta
	var nodePort int32

	switch ep.Type {
	case publicEndpointTypeLoadBalancer:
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

	baseLabels := map[string]string{
		labelAppName:      defaultAppName,
		labelAppInstance:  cluster.Name,
		labelAppComponent: node.Name,
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        svcName,
			Namespace:   cluster.Namespace,
			Labels:      mergeLabels(baseLabels, svcMeta.Labels),
			Annotations: svcMeta.Annotations,
		},
		Spec: corev1.ServiceSpec{
			Type:                     svcType,
			Selector:                 r.selectorLabelsForNode(node),
			Ports:                    []corev1.ServicePort{port},
			PublishNotReadyAddresses: true,
		},
	}
	return reconcileService(ctx, r.Client, svc, node, r.Scheme)
}

// effectiveNodeRPCPublicAddr resolves the same address written to garage.toml
// and published in the node's replicated layout tags. An empty result means the
// node has no node-specific endpoint and may inherit cluster-level bootstrap
// configuration; shared cluster addresses are deliberately not advertised as
// identity-specific endpoints.
func (r *GarageNodeReconciler) effectiveNodeRPCPublicAddr(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) (string, error) {
	if node.Spec.Network != nil && strings.TrimSpace(node.Spec.Network.RPCPublicAddr) != "" {
		return strings.TrimSpace(node.Spec.Network.RPCPublicAddr), nil
	}
	if node.Spec.External != nil && strings.TrimSpace(node.Spec.External.Address) != "" {
		port := node.Spec.External.Port
		if port == 0 {
			port = DefaultRPCPort
		}
		return rpcAddr(strings.TrimSpace(node.Spec.External.Address), port), nil
	}
	if node.Spec.PublicEndpoint == nil {
		return "", nil
	}

	rpcPort := getRPCPort(cluster)
	switch node.Spec.PublicEndpoint.Type {
	case publicEndpointTypeLoadBalancer:
		svc := &corev1.Service{}
		svcName := effectiveNodeRPCServiceName(node, cluster)
		if err := r.Get(ctx, types.NamespacedName{Name: svcName, Namespace: cluster.Namespace}, svc); err != nil {
			if errors.IsNotFound(err) {
				return "", nil
			}
			return "", err
		}
		for _, ing := range svc.Status.LoadBalancer.Ingress {
			addr := ing.IP
			if addr == "" {
				addr = ing.Hostname
			}
			if addr != "" {
				return rpcAddr(addr, rpcPort), nil
			}
		}
	case publicEndpointTypeNodePort:
		if ep := node.Spec.PublicEndpoint.NodePort; ep != nil && len(ep.ExternalAddresses) > 0 {
			port := ep.BasePort
			if port == 0 {
				port = 30901
			}
			return rpcAddr(ep.ExternalAddresses[0], port), nil
		}
	}
	return "", nil
}

// reconcileNodeConfigMap generates a per-node garage.toml resource by building
// a configContext with node-specific overrides and calling the shared generator.
func (r *GarageNodeReconciler) reconcileNodeConfigMap(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) error {
	nodeConfig, err := r.renderNodeGarageConfig(ctx, node, cluster)
	if err != nil {
		return err
	}
	baseName := garageNodeConfigBaseName(cluster, node)
	revision, err := garageConfigRevision(ctx, r.nodeLocalPoolReader(), cluster, nodeConfig)
	if err != nil {
		return err
	}
	name := garageConfigRevisionName(baseName, revision)
	annotations := garageConfigRevisionAnnotations(baseName, nil)
	labels := r.labelsForNode(node, cluster)
	if garageConfigUsesSecret(cluster) {
		_, err = reconcileGarageConfigSecret(
			ctx, r.Client, r.Scheme, node, cluster.Namespace, name,
			nodeConfig, revision, labels, annotations, true,
		)
		return err
	}
	_, err = reconcileGarageConfigMap(
		ctx, r.Client, r.Scheme, node, cluster.Namespace, name,
		nodeConfig, revision, labels, annotations, true,
	)
	return err
}

func (r *GarageNodeReconciler) renderNodeGarageConfig(ctx context.Context, node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) (string, error) {
	// Start with a base context (resolves Consul token, cluster-level publicEndpoint, etc.)
	// buildConfigContext only hard-errors when a configured secret (Consul token) is
	// missing/incomplete. Do NOT render on that error: an empty context drops the
	// resolved rpc_public_addr/Consul token and would roll the pod onto a degraded
	// config (re-opening the v0.5.3-class peering break) with no signal. Fail loudly
	// so the node goes PhaseFailed and requeues until the secret is present.
	cfgCtx, err := buildConfigContext(ctx, r.Client, cluster)
	if err != nil {
		return "", fmt.Errorf("building node config context (config not ready): %w", err)
	}

	// A gateway node must never inherit the storage tier's rpc_public_addr from
	// the shared cluster config (the v0.5.3 outage). Its own address, if any,
	// still flows through NodeRPCPublicAddr below.
	if node.Spec.Gateway {
		cfgCtx.OmitClusterRPCPublicAddr = true
		cfgCtx.ForceSingleDataDir = true
	}

	// Apply node-level rpc_public_addr via NodeRPCPublicAddr — this takes highest priority
	// in writeRPCConfig, overriding even cluster.Spec.Network.RPCPublicAddr.
	rpcPublicAddr, err := r.effectiveNodeRPCPublicAddr(ctx, node, cluster)
	if err != nil {
		return "", fmt.Errorf("resolving node RPC public address: %w", err)
	}
	cfgCtx.NodeRPCPublicAddr = rpcPublicAddr

	// Apply node-level fsync + snapshot overrides.
	if node.Spec.Storage != nil {
		cfgCtx.MetadataFsync = node.Spec.Storage.MetadataFsync
		cfgCtx.DataFsync = node.Spec.Storage.DataFsync
		cfgCtx.NodeMetadataSnapshotsDir = node.Spec.Storage.MetadataSnapshotsDir
		cfgCtx.NodeMetadataAutoSnapshotInterval = node.Spec.Storage.MetadataAutoSnapshotInterval

		// Multi-HDD data_dir: one TOML entry per mounted disk. Capacity is taken
		// from the PVC Size when present (the disk size). When Size is unset
		// and the entry is pinned to an existing PVC (the legacy-STS migration
		// path before #205 left Size empty), fall back to the PVC's requested
		// storage so Garage's parser accepts the data_dir block — upstream
		// `make_data_dirs` rejects entries with no capacity unless read_only
		// is set (../garage src/block/layout.rs).
		if len(node.Spec.Storage.DataPaths) > 0 {
			paths := make([]NodeDataDirPath, 0, len(node.Spec.Storage.DataPaths))
			for i, dp := range node.Spec.Storage.DataPaths {
				p := NodeDataDirPath{Path: effectiveDataPathMount(dp, i), ReadOnly: dp.ReadOnly}
				if !dp.ReadOnly {
					switch {
					case dp.Size != nil && !dp.Size.IsZero():
						p.Capacity = garageBytesize(dp.Size)
					case dp.ExistingClaim != "":
						if cap := r.lookupPVCCapacity(ctx, cluster.Namespace, dp.ExistingClaim); cap != "" {
							p.Capacity = cap
						}
					}
					// Upstream make_data_dirs (../garage src/block/layout.rs)
					// rejects any data_dir entry that is neither read_only nor
					// capacity-bearing, so Garage refuses to start and the pod
					// crashloops. Refuse to render an invalid data_dir: fail the
					// reconcile so the node goes PhaseFailed and requeues. When
					// the entry is pinned to a still-Pending PVC (no requested or
					// status capacity yet) the requeue lets capacity resolve once
					// the claim binds; when no capacity is configurable at all the
					// message tells the operator exactly which disk to fix.
					if p.Capacity == "" {
						return "", fmt.Errorf("data_dir entry %d (path %q) has no capacity: set spec.storage.dataPaths[%d].size, mark it readOnly, or wait for its existingClaim PVC to bind with a requested size", i, p.Path, i)
					}
				}
				paths = append(paths, p)
			}
			cfgCtx.NodeDataDirPaths = paths
		}
	}

	return generateGarageConfig(cluster, cfgCtx), nil
}

// mergeNodeEnv merges cluster-level env with per-node env. Entries from `node`
// override entries from `cluster` with the same Name. The resulting slice
// preserves the cluster order for retained cluster entries, followed by node
// entries in their declared order. Both inputs may be nil/empty.
func mergeNodeEnv(cluster, node []corev1.EnvVar) []corev1.EnvVar {
	if len(node) == 0 {
		return cluster
	}
	overrides := make(map[string]bool, len(node))
	for _, e := range node {
		overrides[e.Name] = true
	}
	out := make([]corev1.EnvVar, 0, len(cluster)+len(node))
	for _, e := range cluster {
		if overrides[e.Name] {
			continue
		}
		out = append(out, e)
	}
	out = append(out, node...)
	return out
}

// effectiveNodeLogging computes the LoggingConfig actually applied to a
// GarageNode pod by overlaying NodeLoggingConfig (per-node) over the cluster's
// LoggingConfig. A nil node override returns the cluster value unchanged. A
// non-nil node override wins per-field; nil pointer fields fall through to
// cluster values, while empty string fields explicitly clear the cluster value
// (the user opted into "no level set").
func effectiveNodeLogging(cluster *garagev1beta2.LoggingConfig, override *garagev1beta1.NodeLoggingConfig) *garagev1beta2.LoggingConfig {
	if override == nil {
		return cluster
	}
	eff := garagev1beta2.LoggingConfig{}
	if cluster != nil {
		eff = *cluster
	}
	if override.Level != "" {
		eff.Level = override.Level
	}
	if override.Syslog != nil {
		eff.Syslog = *override.Syslog
	}
	if override.Journald != nil {
		eff.Journald = *override.Journald
	}
	return &eff
}
