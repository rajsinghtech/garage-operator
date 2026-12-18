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
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garageversion"
)

type resolvedRPCSecretSource struct {
	namespace string
	name      string
	key       string
}

func (s resolvedRPCSecretSource) descriptor() string {
	return s.namespace + "/" + s.name + ":" + s.key
}

func canonicalRPCIdentity(raw []byte) ([]byte, string, error) {
	value := strings.TrimRight(string(raw), " \t\r\n")
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		if err == nil {
			err = fmt.Errorf("decoded length is %d bytes, want 32", len(decoded))
		}
		return nil, "", fmt.Errorf("RPC secret must be exactly 32 bytes encoded as 64 hexadecimal characters: %w", err)
	}
	canonical := []byte(hex.EncodeToString(decoded))
	digest := sha256.Sum256(decoded)
	return canonical, hex.EncodeToString(digest[:]), nil
}

func (r *GarageClusterReconciler) resolveRPCSecretSource(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) (*resolvedRPCSecretSource, error) {
	selectorSource := func(namespace string, selector *corev1.SecretKeySelector) *resolvedRPCSecretSource {
		if selector == nil {
			return nil
		}
		key := selector.Key
		if key == "" {
			key = RPCSecretKey
		}
		return &resolvedRPCSecretSource{namespace: namespace, name: selector.Name, key: key}
	}
	// An explicit network credential is authoritative for every tier, including
	// an edge gateway. Every explicit ref remains an untouched user/GitOps-owned
	// source, even when it happens to use the historical generated Secret name.
	// Only absence of a ref authorizes the operator to generate that target.
	if cluster.Spec.Network.RPCSecretRef != nil {
		return selectorSource(cluster.Namespace, cluster.Spec.Network.RPCSecretRef), nil
	}
	if cluster.Spec.ConnectTo == nil {
		return nil, nil
	}
	if cluster.Spec.ConnectTo.RPCSecretRef != nil {
		return selectorSource(cluster.Namespace, cluster.Spec.ConnectTo.RPCSecretRef), nil
	}
	if cluster.Spec.ConnectTo.ClusterRef == nil {
		return nil, nil
	}
	if namespace := cluster.Spec.ConnectTo.ClusterRef.Namespace; namespace != "" && namespace != cluster.Namespace {
		return nil, fmt.Errorf("connectTo.clusterRef namespace %q must match GarageCluster namespace %q; cross-namespace RPC identity inheritance is not permitted", namespace, cluster.Namespace)
	}
	storageNN := types.NamespacedName{
		Name: cluster.Spec.ConnectTo.ClusterRef.Name, Namespace: cluster.Namespace,
	}
	storageCluster := &garagev1beta2.GarageCluster{}
	if err := r.Get(ctx, storageNN, storageCluster); err != nil {
		return nil, fmt.Errorf("getting referenced storage GarageCluster %s for RPC identity: %w", storageNN, err)
	}
	if storageCluster.IsManagementHandle() {
		return nil, fmt.Errorf("connectTo.clusterRef %s is a management handle and owns no Garage workload RPC identity; set spec.connectTo.rpcSecretRef or spec.network.rpcSecretRef explicitly", storageNN)
	}
	// Consume the storage cluster's already-pinned identity, not its possibly
	// mutable external source. The gateway snapshots it locally so every
	// workload mounts an immutable credential owned by its GarageCluster.
	return &resolvedRPCSecretSource{
		namespace: storageNN.Namespace,
		name:      managedRPCSecretName(storageCluster),
		key:       RPCSecretKey,
	}, nil
}

func (r *GarageClusterReconciler) persistRPCIdentityFingerprint(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	fingerprint string,
) error {
	expectedUID := cluster.UID
	expectedGeneration := cluster.Generation
	var updated *garagev1beta2.GarageCluster
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &garagev1beta2.GarageCluster{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), fresh); err != nil {
			return err
		}
		if fresh.UID != expectedUID || fresh.Generation != expectedGeneration {
			return fmt.Errorf("garageCluster UID or generation changed while pinning its RPC identity")
		}
		if current := fresh.Annotations[annotationRPCIdentitySHA256]; current != "" {
			if current != fingerprint {
				return fmt.Errorf("garageCluster pins RPC identity %s but the mounted Secret contains %s; restore the original RPC Secret", current, fingerprint)
			}
			updated = fresh
			return nil
		}
		if fresh.Annotations == nil {
			fresh.Annotations = make(map[string]string)
		}
		fresh.Annotations[annotationRPCIdentitySHA256] = fingerprint
		if err := r.Update(ctx, fresh); err != nil {
			return err
		}
		updated = fresh
		return nil
	})
	if err != nil {
		return fmt.Errorf("persisting immutable RPC identity fingerprint: %w", err)
	}
	if updated != nil {
		adoptGarageClusterSnapshot(cluster, updated)
	}
	return nil
}

func (r *GarageClusterReconciler) ensureRPCSecret(ctx context.Context, cluster *garagev1beta2.GarageCluster) (*corev1.Secret, error) {
	log := logf.FromContext(ctx)
	targetKey := types.NamespacedName{Name: managedRPCSecretName(cluster), Namespace: cluster.Namespace}
	source, err := r.resolveRPCSecretSource(ctx, cluster)
	if err != nil {
		return nil, err
	}
	generated := source == nil

	target := &corev1.Secret{}
	targetErr := r.Get(ctx, targetKey, target)
	if targetErr != nil && !errors.IsNotFound(targetErr) {
		return nil, fmt.Errorf("getting pinned RPC identity Secret %s: %w", targetKey, targetErr)
	}

	var sourceSecret *corev1.Secret
	var sourceCanonical []byte
	var sourceFingerprint string
	if !generated {
		sourceSecret = &corev1.Secret{}
		sourceKey := types.NamespacedName{Name: source.name, Namespace: source.namespace}
		if err := r.Get(ctx, sourceKey, sourceSecret); err != nil {
			if !errors.IsNotFound(err) || targetErr != nil {
				return nil, fmt.Errorf("getting RPC identity source %s: %w", source.descriptor(), err)
			}
			log.Info("RPC identity source is unavailable; continuing from the immutable pinned snapshot",
				"source", source.descriptor(), "snapshot", targetKey.String())
			sourceSecret = nil
		} else {
			raw, found := sourceSecret.Data[source.key]
			if !found {
				return nil, fmt.Errorf("RPC identity source %s has no key %q", sourceKey, source.key)
			}
			sourceCanonical, sourceFingerprint, err = canonicalRPCIdentity(raw)
			if err != nil {
				return nil, fmt.Errorf("validating RPC identity source %s: %w", source.descriptor(), err)
			}
		}
	}

	if targetErr == nil {
		if !metav1.IsControlledBy(target, cluster) {
			return nil, fmt.Errorf("pinned RPC identity Secret %s collides with an object not controlled by GarageCluster %s/%s; refusing to adopt or mutate it", targetKey, cluster.Namespace, cluster.Name)
		}
		raw, found := target.Data[RPCSecretKey]
		if !found {
			return nil, fmt.Errorf("pinned RPC identity Secret %s has no canonical key %q", targetKey, RPCSecretKey)
		}
		canonical, fingerprint, err := canonicalRPCIdentity(raw)
		if err != nil {
			return nil, fmt.Errorf("validating pinned RPC identity Secret %s: %w", targetKey, err)
		}
		if pinned := cluster.Annotations[annotationRPCIdentitySHA256]; pinned != "" && pinned != fingerprint {
			return nil, fmt.Errorf("pinned RPC identity Secret %s changed from fingerprint %s to %s; restore the original Secret", targetKey, pinned, fingerprint)
		}
		if source != nil {
			recorded := target.Annotations[annotationRPCIdentitySource]
			if recorded == "" && sourceSecret != nil && sourceFingerprint == fingerprint &&
				string(sourceCanonical) == string(canonical) && len(target.Data) == 1 {
				// Released operators mounted the mutable generated-name Secret
				// directly and recorded no source descriptor. A staged legacy-env
				// migration may point spec.network.rpcSecretRef at that same Secret
				// (or an exact-copy source). Adopt it only when both credential
				// bytes already match; never overwrite a mismatched live identity.
				if target.Annotations == nil {
					target.Annotations = make(map[string]string)
				}
				target.Annotations[annotationRPCIdentitySource] = source.descriptor()
				target.Annotations[annotationRPCIdentitySHA256] = fingerprint
				target.Immutable = ptr.To(true)
				if err := r.Update(ctx, target); err != nil {
					return nil, fmt.Errorf("adopting released RPC identity snapshot %s: %w", targetKey, err)
				}
				if err := r.persistRPCIdentityFingerprint(ctx, cluster, fingerprint); err != nil {
					return nil, err
				}
				return target, nil
			}
			if recorded != source.descriptor() {
				return nil, fmt.Errorf("RPC identity source changed from %s to %s; live RPC credential rotation is unsupported", recorded, source.descriptor())
			}
			if sourceSecret != nil && (sourceFingerprint != fingerprint || string(sourceCanonical) != string(canonical)) {
				return nil, fmt.Errorf("RPC identity source %s no longer matches immutable snapshot %s; restore the original source value instead of rotating a live Garage mesh", source.descriptor(), targetKey)
			}
			if target.Immutable == nil || !*target.Immutable ||
				target.Annotations[annotationRPCIdentitySHA256] != fingerprint ||
				len(target.Data) != 1 || string(raw) != string(canonical) {
				return nil, fmt.Errorf("RPC identity snapshot %s lost its exact immutable ownership/source/data contract; restore the operator-created Secret", targetKey)
			}
			if err := r.persistRPCIdentityFingerprint(ctx, cluster, fingerprint); err != nil {
				return nil, err
			}
			return target, nil
		}
		needsUpdate := target.Immutable == nil || !*target.Immutable ||
			target.Annotations[annotationRPCIdentitySHA256] != fingerprint || string(raw) != string(canonical)
		if needsUpdate {
			if target.Annotations == nil {
				target.Annotations = make(map[string]string)
			}
			if target.Immutable == nil || !*target.Immutable {
				target.Data[RPCSecretKey] = canonical
			}
			target.Immutable = ptr.To(true)
			target.Annotations[annotationRPCIdentitySHA256] = fingerprint
			if err := r.Update(ctx, target); err != nil {
				return nil, fmt.Errorf("making RPC identity Secret %s immutable: %w", targetKey, err)
			}
		}
		if err := r.persistRPCIdentityFingerprint(ctx, cluster, fingerprint); err != nil {
			return nil, err
		}
		return target, nil
	}

	if pinned := cluster.Annotations[annotationRPCIdentitySHA256]; generated && pinned != "" {
		return nil, fmt.Errorf("generated RPC identity Secret %s was deleted after bootstrap; refusing to generate a different identity for fingerprint %s—restore the original Secret", targetKey, pinned)
	}
	var canonical []byte
	var fingerprint string
	if generated {
		randomBytes := make([]byte, 32)
		if _, err := rand.Read(randomBytes); err != nil {
			return nil, fmt.Errorf("generating RPC identity: %w", err)
		}
		canonical = []byte(hex.EncodeToString(randomBytes))
		digest := sha256.Sum256(randomBytes)
		fingerprint = hex.EncodeToString(digest[:])
	} else {
		canonical = sourceCanonical
		fingerprint = sourceFingerprint
		if pinned := cluster.Annotations[annotationRPCIdentitySHA256]; pinned != "" && pinned != fingerprint {
			return nil, fmt.Errorf("RPC identity source %s has fingerprint %s, but GarageCluster pins %s; restore the original source value", source.descriptor(), fingerprint, pinned)
		}
	}
	target = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: targetKey.Name, Namespace: targetKey.Namespace,
			Labels:      r.labelsForCluster(cluster),
			Annotations: map[string]string{annotationRPCIdentitySHA256: fingerprint},
		},
		Type:      corev1.SecretTypeOpaque,
		Immutable: ptr.To(true),
		Data:      map[string][]byte{RPCSecretKey: canonical},
	}
	if source != nil {
		target.Annotations[annotationRPCIdentitySource] = source.descriptor()
	}
	if err := controllerutil.SetControllerReference(cluster, target, r.Scheme); err != nil {
		return nil, err
	}
	log.Info("Creating immutable pinned RPC identity Secret", "name", targetKey.Name, "source", target.Annotations[annotationRPCIdentitySource])
	if err := r.Create(ctx, target); err != nil {
		return nil, fmt.Errorf("creating pinned RPC identity Secret %s: %w", targetKey, err)
	}
	if err := r.persistRPCIdentityFingerprint(ctx, cluster, fingerprint); err != nil {
		return nil, err
	}
	return target, nil
}

// reconcileConfigMap creates/updates the ConfigMap(s) and returns config hashes
// for pod restart triggering. Garage does NOT support hot-reload of config
// (SIGHUP is explicitly ignored in src/garage/server.rs). All config changes
// require pod restarts, which we trigger via the checksum annotation.
//
// Returns (edgeGatewayHash, poolHashes). A cluster-owned edge gateway consumes
// the shared revision. Unified gateway identities are GarageNode-owned and get
// per-node revisions from the GarageNode reconciler. Every named node-local pool
// has an independent revision because its data_dir shape can differ.
func (r *GarageClusterReconciler) reconcileConfigMap(ctx context.Context, cluster *garagev1beta2.GarageCluster) (string, map[string]string, error) {
	log := logf.FromContext(ctx)

	// Validate bootstrap peers format before generating config
	// Garage requires format: "<64-hex-nodeid>@<hostname>:<port>"
	// Invalid entries are silently ignored by Garage, so warn users here
	validateBootstrapPeers(log, cluster.Spec.Network.BootstrapPeers)

	// Build config context with resolved secrets. Do NOT fall back to an empty
	// context on error: that silently drops the resolved Consul token and any
	// publicEndpoint-derived rpc_public_addr, then rolls every pod onto the
	// degraded config (a v0.5.3-class peering break) with no signal. A missing
	// secret is "config not ready" — return the error so the reconcile requeues.
	cfgCtx, err := buildConfigContext(ctx, r.Client, cluster)
	if err != nil {
		return "", nil, fmt.Errorf("building cluster config context (config not ready): %w", err)
	}

	// Default config revision (used by storage pods, and by gateway pods when no
	// gateway-specific rpc_public_addr override is set).
	storageBody := generateGarageConfig(cluster, cfgCtx)
	storageExpectedHash, err := garageConfigRevision(ctx, r.safetyReader(), cluster, storageBody)
	if err != nil {
		return "", nil, err
	}
	storageBaseName := cluster.Name + "-config"
	storageHash, err := r.writeConfigMapWithLabels(
		ctx,
		cluster,
		garageConfigRevisionName(storageBaseName, storageExpectedHash),
		storageBody,
		nil,
		garageConfigRevisionAnnotations(storageBaseName, nil),
	)
	if err != nil {
		return "", nil, err
	}
	gatewayHash := storageHash
	// Unified gateway identities use GarageNode-specific revisions so each can
	// advertise its own RPC address; edge gateway StatefulSets consume the shared
	// revision. The historical <cluster>-gateway-config resource has no current
	// consumer and is retired by reference-aware cleanup after legacy Pods leave.

	poolHashes := make(map[string]string)
	if cluster.Spec.Storage != nil {
		for i := range cluster.Spec.Storage.NodeLocalPools {
			pool := &cluster.Spec.Storage.NodeLocalPools[i]
			poolCfgCtx := nodeLocalPoolConfigContext(cfgCtx, pool)
			body := generateGarageConfig(cluster, poolCfgCtx)
			configHash, err := garageConfigRevision(ctx, r.safetyReader(), cluster, body)
			if err != nil {
				return "", nil, fmt.Errorf("deriving node-local pool %q Garage config revision: %w", pool.Name, err)
			}
			if err := r.cleanupObsoleteNodeLocalPoolConfigMapsForDeployedDaemonSet(
				ctx,
				cluster,
				pool.Name,
			); err != nil {
				return "", nil, fmt.Errorf(
					"cleaning completed node-local pool %q ConfigMap rollout: %w",
					pool.Name,
					err,
				)
			}
			diskLayout := storageDiskLayoutForPool(pool)
			diskLayoutAnnotation, err := marshalStorageDiskLayout(diskLayout)
			if err != nil {
				return "", nil, fmt.Errorf(
					"building node-local pool %q disk-layout guard: %w",
					pool.Name,
					err,
				)
			}
			if err := r.validateNodeLocalPoolDiskLayoutBeforeConfigUpdate(
				ctx,
				cluster,
				pool.Name,
				diskLayout,
			); err != nil {
				return "", nil, fmt.Errorf(
					"validating node-local pool %q before ConfigMap update: %w",
					pool.Name,
					err,
				)
			}
			baseName := storageDaemonSetConfigMapName(cluster, pool.Name)
			hash, err := r.writeConfigMapWithLabels(
				ctx,
				cluster,
				storageDaemonSetConfigResourceName(cluster, pool, configHash),
				body,
				map[string]string{labelNodeLocalPool: pool.Name},
				garageConfigRevisionAnnotations(baseName, map[string]string{annotationStorageDiskLayout: diskLayoutAnnotation}),
			)
			if err != nil {
				return "", nil, fmt.Errorf("reconciling node-local pool %q ConfigMap: %w", pool.Name, err)
			}
			poolHashes[pool.Name] = hash
		}
	}

	return gatewayHash, poolHashes, nil
}

func nodeLocalPoolConfigContext(
	base *configContext,
	pool *garagev1beta2.NodeLocalPoolSpec,
) *configContext {
	poolContext := configContext{}
	if base != nil {
		poolContext = *base
	}
	// Every pod in a pool shares this ConfigMap, so neither the default
	// node-local pool's nor the cluster-wide shared rpc_public_addr can be correct
	// for all identities. Per-node addresses travel in layout tags instead.
	poolContext.OmitClusterRPCPublicAddr = true
	poolContext.TierRPCPublicAddrOverride = ""
	poolContext.RPCPublicAddr = ""
	poolContext.NodeRPCPublicAddr = ""
	poolContext.NodeDataDirPaths = nil
	poolContext.ForceSingleDataDir = pool != nil && pool.Data != nil
	if pool != nil && len(pool.DataPaths) > 0 {
		poolContext.ForceSingleDataDir = false
		poolContext.NodeDataDirPaths = make([]NodeDataDirPath, 0, len(pool.DataPaths))
		dataPaths := sortedNodeLocalPoolDataPaths(pool)
		for i := range dataPaths {
			dataPath := &dataPaths[i]
			entry := NodeDataDirPath{Path: dataPath.Path, ReadOnly: dataPath.ReadOnly}
			if dataPath.Capacity != nil {
				entry.Capacity = garageBytesize(dataPath.Capacity)
			}
			poolContext.NodeDataDirPaths = append(poolContext.NodeDataDirPaths, entry)
		}
	}
	return &poolContext
}

func sortedNodeLocalPoolDataPaths(pool *garagev1beta2.NodeLocalPoolSpec) []garagev1beta2.NodeLocalPoolDataPath {
	if pool == nil || len(pool.DataPaths) == 0 {
		return nil
	}
	dataPaths := append([]garagev1beta2.NodeLocalPoolDataPath(nil), pool.DataPaths...)
	sort.Slice(dataPaths, func(i, j int) bool { return dataPaths[i].Path < dataPaths[j].Path })
	return dataPaths
}

func (r *GarageClusterReconciler) writeConfigMapWithLabels(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	name,
	body string,
	extraLabels map[string]string,
	managedAnnotations map[string]string,
) (string, error) {
	labels := mergeLabels(r.labelsForCluster(cluster), extraLabels)
	revision, err := garageConfigRevision(ctx, r.safetyReader(), cluster, body)
	if err != nil {
		return "", err
	}
	if garageConfigUsesSecret(cluster) {
		return reconcileGarageConfigSecret(
			ctx,
			r.Client,
			r.Scheme,
			cluster,
			cluster.Namespace,
			name,
			body,
			revision,
			labels,
			managedAnnotations,
			true,
		)
	}
	return reconcileGarageConfigMap(
		ctx,
		r.Client,
		r.Scheme,
		cluster,
		cluster.Namespace,
		name,
		body,
		revision,
		labels,
		managedAnnotations,
		true,
	)
}

func garageConfigHash(body string) string {
	configHash := sha256.Sum256([]byte(body))
	return hex.EncodeToString(configHash[:])
}

// configContext holds resolved secret values needed for config generation.
// This allows config generation functions to remain pure while still
// incorporating secret values that must be read from the API.
type configContext struct {
	// ConsulToken is the resolved Consul ACL token from TokenSecretRef
	ConsulToken string
	// RPCPublicAddr is the auto-derived rpc_public_addr from publicEndpoint.
	// Only set when publicEndpoint is configured and an address can be resolved.
	// Explicit network.rpcPublicAddr takes precedence over this field.
	RPCPublicAddr string
	// MetadataFsync overrides the cluster-level storage.metadataFsync setting.
	// Only used when set (non-nil); nil means fall back to the cluster spec.
	MetadataFsync *bool
	// DataFsync overrides the cluster-level storage.dataFsync setting.
	// Only used when set (non-nil); nil means fall back to the cluster spec.
	DataFsync *bool
	// NodeRPCPublicAddr is a per-node rpc_public_addr that takes highest priority,
	// overriding even cluster.Spec.Network.RPCPublicAddr. Used by the GarageNode
	// controller to ensure each node advertises its own externally-routable address
	// even when the cluster also has a static RPCPublicAddr configured.
	NodeRPCPublicAddr string
	// TierRPCPublicAddrOverride, when set, overrides cluster.Spec.Network.RPCPublicAddr
	// for this tier's ConfigMap. Used to generate a gateway-specific config that
	// advertises spec.gateway.rpcPublicAddr instead of inheriting the storage tier's
	// address — gateways otherwise advertise the storage LB hostname, which routes
	// peers to the wrong node ID on RPC and breaks the handshake.
	TierRPCPublicAddrOverride string
	// OmitClusterRPCPublicAddr suppresses the cluster.Spec.Network.RPCPublicAddr
	// fallback in writeRPCConfig. Set for gateway nodes so they never inherit the
	// storage tier's rpc_public_addr when the gateway tier has none of its own
	// (the v0.5.3 outage). A higher-priority Node/Tier override still wins.
	OmitClusterRPCPublicAddr bool
	// NodeDataDirPaths, when non-empty, replaces the cluster-level data_dir with a
	// per-node TOML array (one entry per mount). Used by the GarageNode controller
	// for multi-HDD nodes. Capacity (e.g. "100Gi") is optional; when set it is
	// emitted as the per-path `capacity` so Garage knows the disk size.
	NodeDataDirPaths []NodeDataDirPath
	// ForceSingleDataDir makes the node use the universally mounted /data/data
	// directory even when the cluster's storage tier has a multi-disk data_dir.
	// Unified-cluster gateway nodes need this: they do not mount storage disks.
	ForceSingleDataDir bool
	// NodeMetadataSnapshotsDir overrides storage.metadataSnapshotsDir for this node's
	// garage.toml. Empty means inherit from cluster spec.
	NodeMetadataSnapshotsDir string
	// NodeMetadataAutoSnapshotInterval overrides storage.metadataAutoSnapshotInterval
	// for this node's garage.toml. Empty means inherit from cluster spec.
	NodeMetadataAutoSnapshotInterval string
}

// NodeDataDirPath is one mount path in a per-node multi-HDD garage.toml data_dir array.
type NodeDataDirPath struct {
	Path     string
	Capacity string // optional; if empty and ReadOnly is false the entry has no capacity attribute
	ReadOnly bool   // emits `read_only = true`; mutually exclusive with Capacity per Garage's parser
}

// buildConfigContext creates a configContext by resolving secrets referenced in the cluster spec.
// This reads secrets that need to be embedded inline in the config (e.g., Consul token which
// doesn't support file-based loading in Garage).
func buildConfigContext(ctx context.Context, cl client.Client, cluster *garagev1beta2.GarageCluster) (*configContext, error) {
	cfgCtx := &configContext{}

	// Read Consul token if configured
	if cluster.Spec.Discovery != nil && cluster.Spec.Discovery.Consul != nil &&
		cluster.Spec.Discovery.Consul.Enabled != nil && *cluster.Spec.Discovery.Consul.Enabled && cluster.Spec.Discovery.Consul.TokenSecretRef != nil {

		tokenRef := cluster.Spec.Discovery.Consul.TokenSecretRef
		secret := &corev1.Secret{}
		secretName := tokenRef.Name
		tokenKey := remoteAdminTokenKey
		if snapshot := currentStaticCredentialsSecretName(cluster); snapshot != "" {
			secretName = snapshot
			tokenKey = staticCredentialConsulTokenKey
		} else if tokenRef.Key != "" {
			tokenKey = tokenRef.Key
		}
		if err := cl.Get(ctx, types.NamespacedName{
			Name:      secretName,
			Namespace: cluster.Namespace,
		}, secret); err != nil {
			return nil, fmt.Errorf("failed to get Consul token secret %s: %w", secretName, err)
		}

		if tokenData, ok := secret.Data[tokenKey]; ok {
			cfgCtx.ConsulToken = strings.TrimSpace(string(tokenData))
		} else {
			return nil, fmt.Errorf("consul token key %q not found in secret %s", tokenKey, secretName)
		}
	}

	// Derive rpc_public_addr from publicEndpoint if configured and network.rpcPublicAddr is not set.
	if cluster.Spec.PublicEndpoint != nil && cluster.Spec.Network.RPCPublicAddr == "" {
		rpcPort := getRPCPort(cluster)
		switch cluster.Spec.PublicEndpoint.Type {
		case publicEndpointTypeLoadBalancer:
			if cluster.Spec.PublicEndpoint.LoadBalancer == nil || !cluster.Spec.PublicEndpoint.LoadBalancer.PerNode {
				svc := &corev1.Service{}
				if err := cl.Get(ctx, types.NamespacedName{
					Name:      cluster.Name + "-rpc",
					Namespace: cluster.Namespace,
				}, svc); err == nil {
					for _, ing := range svc.Status.LoadBalancer.Ingress {
						addr := ing.IP
						if addr == "" {
							addr = ing.Hostname
						}
						if addr != "" {
							cfgCtx.RPCPublicAddr = rpcAddr(addr, rpcPort)
							break
						}
					}
				}
			} else if !cluster.HasStorageTier() && cluster.HasGatewayTier() {
				// Edge-gateway (gateway-only) cluster with perNode=true: derive
				// rpc_public_addr from the ordinal-0 per-node service. All pods share
				// a single cluster-level ConfigMap, so ordinal 0's IP is used as a
				// best-effort address for single-replica gateways; multi-replica edge
				// gateways with perNode would need per-pod ConfigMaps to be exact.
				svc := &corev1.Service{}
				if err := cl.Get(ctx, types.NamespacedName{
					Name:      perNodeRPCServiceName(cluster.Name, 0),
					Namespace: cluster.Namespace,
				}, svc); err == nil {
					for _, ing := range svc.Status.LoadBalancer.Ingress {
						addr := ing.IP
						if addr == "" {
							addr = ing.Hostname
						}
						if addr != "" {
							cfgCtx.RPCPublicAddr = rpcAddr(addr, rpcPort)
							break
						}
					}
				}
			}
		case publicEndpointTypeNodePort:
			if ep := cluster.Spec.PublicEndpoint.NodePort; ep != nil && len(ep.ExternalAddresses) > 0 {
				basePort := ep.BasePort
				if basePort == 0 {
					basePort = 30901
				}
				cfgCtx.RPCPublicAddr = rpcAddr(ep.ExternalAddresses[0], basePort)
			}
		}
	}

	return cfgCtx, nil
}

func generateGarageConfig(cluster *garagev1beta2.GarageCluster, cfgCtx *configContext) string {
	var config strings.Builder

	// Both storage and gateway clusters use /data paths for consistency.
	// Gateway clusters use StatefulSet with metadata PVC (for node identity persistence)
	// and EmptyDir for data (since gateways don't store blocks).
	config.WriteString("metadata_dir = \"/data/metadata\"\n")
	writeDataDirConfig(&config, cluster, cfgCtx)
	config.WriteString("\n")

	writeDBConfig(&config, cluster)
	writeReplicationConfig(&config, cluster)
	writeStorageConfig(&config, cluster, cfgCtx)
	writeBlockConfig(&config, cluster)
	writeSecurityConfig(&config, cluster)
	writeRPCConfig(&config, cluster, cfgCtx)
	writeS3APIConfig(&config, cluster)
	writeK2VAPIConfig(&config, cluster)
	writeWebAPIConfig(&config, cluster)
	writeAdminConfig(&config, cluster)
	writeKubernetesDiscoveryConfig(&config, cluster)
	writeConsulDiscoveryConfig(&config, cluster, cfgCtx)

	return config.String()
}

// tomlQuote emits one TOML basic string without relying on Go's %q: Go may use
// \xNN escapes, which TOML does not accept. Quoting every user-controlled TOML
// string and key prevents malformed configuration and structural injection.
func tomlQuote(value string) string {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, char := range value {
		switch char {
		case '\b':
			quoted.WriteString(`\b`)
		case '\t':
			quoted.WriteString(`\t`)
		case '\n':
			quoted.WriteString(`\n`)
		case '\f':
			quoted.WriteString(`\f`)
		case '\r':
			quoted.WriteString(`\r`)
		case '"':
			quoted.WriteString(`\"`)
		case '\\':
			quoted.WriteString(`\\`)
		default:
			if char < 0x20 || char == 0x7f {
				fmt.Fprintf(&quoted, `\u%04X`, char)
			} else {
				quoted.WriteRune(char)
			}
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

// writeDataDirConfig writes the data_dir configuration, supporting both single path
// and multi-path configurations. Garage supports multiple data directories since v0.9.0
// with format: data_dir = [{ path = "/path", capacity = "2T" }, ...]
func writeDataDirConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster, cfgCtx *configContext) {
	if cfgCtx != nil && cfgCtx.ForceSingleDataDir {
		config.WriteString("data_dir = \"/data/data\"\n")
		return
	}
	// Per-node multi-HDD override takes precedence over cluster-level paths.
	if cfgCtx != nil && len(cfgCtx.NodeDataDirPaths) > 0 {
		config.WriteString("data_dir = [\n")
		for i, p := range cfgCtx.NodeDataDirPaths {
			fmt.Fprintf(config, "    { path = %s", tomlQuote(p.Path))
			switch {
			case p.ReadOnly:
				config.WriteString(", read_only = true")
			case p.Capacity != "":
				fmt.Fprintf(config, ", capacity = %s", tomlQuote(p.Capacity))
			}
			config.WriteString(" }")
			if i < len(cfgCtx.NodeDataDirPaths)-1 {
				config.WriteString(",")
			}
			config.WriteString("\n")
		}
		config.WriteString("]\n")
		return
	}
	if cluster.HasStorageTier() && cluster.Spec.Storage.Data != nil && len(cluster.Spec.Storage.Data.Paths) > 0 {
		// Multi-path configuration
		paths := cluster.Spec.Storage.Data.Paths
		config.WriteString("data_dir = [\n")
		for i, path := range paths {
			config.WriteString("    { path = ")
			config.WriteString(tomlQuote(path.Path))
			if path.ReadOnly {
				config.WriteString(", read_only = true")
			} else {
				// Garage requires every entry to set either capacity or read_only.
				// Prefer the per-path Capacity, then fall back to volume.size (the
				// PVC size is the disk size).
				cap := path.Capacity
				if cap == nil && path.Volume != nil && path.Volume.Size != nil {
					cap = path.Volume.Size
				}
				if cap != nil {
					fmt.Fprintf(config, ", capacity = %s", tomlQuote(garageBytesize(cap)))
				}
			}
			config.WriteString(" }")
			if i < len(paths)-1 {
				config.WriteString(",")
			}
			config.WriteString("\n")
		}
		config.WriteString("]\n")
	} else {
		// Single path (default) — also used for gateway pods which write nothing here.
		config.WriteString("data_dir = \"/data/data\"\n")
	}
}

func writeDBConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	dbEngine := "lmdb"
	if cluster.Spec.Database != nil && cluster.Spec.Database.Engine != "" {
		dbEngine = cluster.Spec.Database.Engine
	}
	fmt.Fprintf(config, "db_engine = %s\n", tomlQuote(dbEngine))

	if cluster.Spec.Database != nil {
		if cluster.Spec.Database.LMDBMapSize != nil {
			fmt.Fprintf(config, "lmdb_map_size = %d\n", cluster.Spec.Database.LMDBMapSize.Value())
		}
		if cluster.Spec.Database.FjallBlockCacheSize != nil {
			fmt.Fprintf(config, "fjall_block_cache_size = %d\n", cluster.Spec.Database.FjallBlockCacheSize.Value())
		}
	}
}

func writeReplicationConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	r := cluster.Spec.Replication
	if r == nil {
		r = &garagev1beta2.ReplicationConfig{Factor: 3, ConsistencyMode: consistencyModeConsistent}
	}
	fmt.Fprintf(config, "replication_factor = %d\n", r.Factor)
	if r.ConsistencyMode != "" {
		fmt.Fprintf(config, "consistency_mode = %s\n", tomlQuote(r.ConsistencyMode))
	}
}

func writeStorageConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster, cfgCtx *configContext) {
	st := cluster.Spec.Storage
	var (
		metadataFsync                bool
		dataFsync                    bool
		metadataSnapshotsDir         string
		metadataAutoSnapshotInterval string
	)
	if st != nil {
		metadataFsync = st.MetadataFsync
		dataFsync = st.DataFsync
		metadataSnapshotsDir = st.MetadataSnapshotsDir
		metadataAutoSnapshotInterval = st.MetadataAutoSnapshotInterval
	}
	// Node-level overrides take precedence over cluster-level settings.
	if cfgCtx != nil && cfgCtx.MetadataFsync != nil {
		metadataFsync = *cfgCtx.MetadataFsync
	}
	if cfgCtx != nil && cfgCtx.DataFsync != nil {
		dataFsync = *cfgCtx.DataFsync
	}
	if cfgCtx != nil && cfgCtx.NodeMetadataSnapshotsDir != "" {
		metadataSnapshotsDir = cfgCtx.NodeMetadataSnapshotsDir
	}
	if cfgCtx != nil && cfgCtx.NodeMetadataAutoSnapshotInterval != "" {
		metadataAutoSnapshotInterval = cfgCtx.NodeMetadataAutoSnapshotInterval
	}

	if metadataFsync {
		config.WriteString("metadata_fsync = true\n")
	}
	if dataFsync {
		config.WriteString("data_fsync = true\n")
	}
	if metadataSnapshotsDir != "" {
		fmt.Fprintf(config, "metadata_snapshots_dir = %s\n", tomlQuote(metadataSnapshotsDir))
	}
	if metadataAutoSnapshotInterval != "" {
		fmt.Fprintf(config, "metadata_auto_snapshot_interval = %s\n", tomlQuote(metadataAutoSnapshotInterval))
	}
}

func writeBlockConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	if cluster.Spec.Blocks == nil {
		return
	}
	if cluster.Spec.Blocks.Size != nil {
		fmt.Fprintf(config, "block_size = %d\n", cluster.Spec.Blocks.Size.Value())
	}
	if cluster.Spec.Blocks.RAMBufferMax != nil {
		fmt.Fprintf(config, "block_ram_buffer_max = %d\n", cluster.Spec.Blocks.RAMBufferMax.Value())
	}
	if cluster.Spec.Blocks.MaxConcurrentReads != nil {
		fmt.Fprintf(config, "block_max_concurrent_reads = %d\n", *cluster.Spec.Blocks.MaxConcurrentReads)
	}
	if cluster.Spec.Blocks.MaxConcurrentWritesPerRequest != nil {
		fmt.Fprintf(config, "block_max_concurrent_writes_per_request = %d\n", *cluster.Spec.Blocks.MaxConcurrentWritesPerRequest)
	}
	if cluster.Spec.Blocks.CompressionLevel != nil {
		level := *cluster.Spec.Blocks.CompressionLevel
		if level == "none" {
			config.WriteString("compression_level = \"none\"\n")
		} else {
			fmt.Fprintf(config, "compression_level = %s\n", level)
		}
	}
	if cluster.Spec.Blocks.DisableScrub {
		config.WriteString("disable_scrub = true\n")
	}
	if cluster.Spec.Blocks.UseLocalTZ {
		config.WriteString("use_local_tz = true\n")
	}
}

func writeSecurityConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	if cluster.Spec.Security == nil {
		return
	}
	if cluster.Spec.Security.AllowInsecureSecretPermissions {
		config.WriteString("allow_world_readable_secrets = true\n")
	}
	if cluster.Spec.Security.AllowPunycode {
		config.WriteString("allow_punycode = true\n")
	}
}

func writeRPCConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster, cfgCtx *configContext) {
	if cluster.Spec.Network.RPCBindAddress != "" {
		fmt.Fprintf(config, "rpc_bind_addr = %s\n", tomlQuote(cluster.Spec.Network.RPCBindAddress))
	} else {
		rpcPort := getRPCPort(cluster)
		fmt.Fprintf(config, "rpc_bind_addr = \"[::]:%d\"\n", rpcPort)
	}
	config.WriteString("rpc_secret_file = \"/secrets/rpc/rpc-secret\"\n")

	// Priority: edge-gateway tier addr > per-node override > per-tier override >
	// cluster static > publicEndpoint-derived.
	switch {
	case cluster.HasGatewayTier() && !cluster.HasStorageTier() && cluster.Spec.Gateway != nil && cluster.Spec.Gateway.RPCPublicAddr != "":
		// Edge gateway (gateway-only CR connecting to remote storage): the
		// gateway tier's own rpcPublicAddr is the documented "preferred" field and
		// must reach the rendered config, otherwise Garage advertises the
		// unroutable pod IP and the remote cluster can never dial back (the
		// v0.5.3 outage class). It has no storage tier to inherit from.
		fmt.Fprintf(config, "rpc_public_addr = %s\n", tomlQuote(cluster.Spec.Gateway.RPCPublicAddr))
	case cfgCtx != nil && cfgCtx.NodeRPCPublicAddr != "":
		fmt.Fprintf(config, "rpc_public_addr = %s\n", tomlQuote(cfgCtx.NodeRPCPublicAddr))
	case cfgCtx != nil && cfgCtx.TierRPCPublicAddrOverride != "":
		fmt.Fprintf(config, "rpc_public_addr = %s\n", tomlQuote(cfgCtx.TierRPCPublicAddrOverride))
	case cluster.Spec.Network.RPCPublicAddr != "" && (cfgCtx == nil || !cfgCtx.OmitClusterRPCPublicAddr):
		fmt.Fprintf(config, "rpc_public_addr = %s\n", tomlQuote(cluster.Spec.Network.RPCPublicAddr))
	case cfgCtx != nil && cfgCtx.RPCPublicAddr != "":
		fmt.Fprintf(config, "rpc_public_addr = %s\n", tomlQuote(cfgCtx.RPCPublicAddr))
	}
	if cluster.Spec.Network.RPCPublicAddrSubnet != "" {
		fmt.Fprintf(config, "rpc_public_addr_subnet = %s\n", tomlQuote(cluster.Spec.Network.RPCPublicAddrSubnet))
	}
	if cluster.Spec.Network.RPCBindOutgoing {
		config.WriteString("rpc_bind_outgoing = true\n")
	}
	if cluster.Spec.Network.RPCPingTimeout != nil {
		fmt.Fprintf(config, "rpc_ping_timeout_msec = %d\n", cluster.Spec.Network.RPCPingTimeout.Milliseconds())
	}
	if cluster.Spec.Network.RPCTimeout != nil {
		fmt.Fprintf(config, "rpc_timeout_msec = %d\n", cluster.Spec.Network.RPCTimeout.Milliseconds())
	}

	// Bootstrap peers for multi-cluster federation.
	// IMPORTANT: Garage REQUIRES the format "<nodeid>@<addr>:<port>" where nodeid is
	// the 64-character hex node ID. Peers without node IDs are silently ignored.
	// For multi-cluster setups:
	//   1. Discover node IDs via 'garage node id' or Admin API on each cluster
	//   2. Configure bootstrap_peers with full "<nodeid>@<addr>:<port>" format
	//   3. Use ExternalName services for DNS resolution across clusters
	// The operator handles intra-cluster node discovery via Admin API; bootstrap peers
	// are primarily for initial cross-cluster connectivity.
	if len(cluster.Spec.Network.BootstrapPeers) > 0 {
		quotedPeers := make([]string, 0, len(cluster.Spec.Network.BootstrapPeers))
		for _, peer := range cluster.Spec.Network.BootstrapPeers {
			quotedPeers = append(quotedPeers, tomlQuote(peer))
		}
		fmt.Fprintf(config, "bootstrap_peers = [%s]\n", strings.Join(quotedPeers, ", "))
	} else {
		fmt.Fprintf(config, "bootstrap_peers = []\n")
	}
}

// validateBootstrapPeers checks that bootstrap peers are in the correct format
// and logs warnings for invalid entries. Garage requires format: "<64-hex-nodeid>@<hostname>:<port>"
// Invalid entries are silently ignored by Garage (see src/rpc/system.rs), so we warn users here.
func validateBootstrapPeers(log logr.Logger, peers []string) {
	for _, peer := range peers {
		// Check for @ separator (required for nodeid@addr format)
		atIdx := strings.Index(peer, "@")
		if atIdx == -1 {
			log.Info("WARNING: bootstrap_peer missing '@' separator - will be ignored by Garage",
				"peer", peer,
				"expectedFormat", "<64-hex-nodeid>@<hostname>:<port>")
			continue
		}

		nodeID := peer[:atIdx]
		addr := peer[atIdx+1:]

		// Node ID should be 64 hex characters (32 bytes = Ed25519 public key)
		if len(nodeID) != 64 {
			log.Info("WARNING: bootstrap_peer has invalid node ID length - will be ignored by Garage",
				"peer", peer,
				"nodeIdLength", len(nodeID),
				"expectedLength", 64)
			continue
		}

		// Check that node ID is valid hex
		if _, err := hex.DecodeString(nodeID); err != nil {
			log.Info("WARNING: bootstrap_peer has invalid node ID (not hex) - will be ignored by Garage",
				"peer", peer,
				"nodeId", nodeID)
			continue
		}

		// Check for port in address
		if !strings.Contains(addr, ":") {
			log.Info("WARNING: bootstrap_peer address missing port - will be ignored by Garage",
				"peer", peer,
				"address", addr,
				"expectedFormat", "<hostname>:<port>")
		}
	}
}

func writeS3APIConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	// NOTE: [s3_api] section is REQUIRED by Garage - it's not an Option<T> in the config schema.
	// Garage will fail to start if this section is missing.
	config.WriteString("\n[s3_api]\n")
	s3Port := getS3Port(cluster)
	if cluster.Spec.S3API != nil && cluster.Spec.S3API.BindAddress != "" {
		fmt.Fprintf(config, "api_bind_addr = %s\n", tomlQuote(cluster.Spec.S3API.BindAddress))
	} else {
		fmt.Fprintf(config, "api_bind_addr = \"[::]:%d\"\n", s3Port)
	}
	region := defaultS3Region
	if cluster.Spec.S3API != nil && cluster.Spec.S3API.Region != "" {
		region = cluster.Spec.S3API.Region
	}
	fmt.Fprintf(config, "s3_region = %s\n", tomlQuote(region))
	if cluster.Spec.S3API != nil && cluster.Spec.S3API.RootDomain != "" {
		fmt.Fprintf(config, "root_domain = %s\n", tomlQuote(cluster.Spec.S3API.RootDomain))
	}
	if clusterSupportsPublicEndpoint(cluster) && cluster.Spec.S3API != nil {
		if ep := strings.TrimSpace(cluster.Spec.S3API.PublicEndpoint); ep != "" {
			fmt.Fprintf(config, "public_endpoint = %s\n", tomlQuote(ep))
		}
		if cluster.Spec.S3API.PublicEndpointPathStyle != nil {
			fmt.Fprintf(config, "public_endpoint_path_style = %t\n", *cluster.Spec.S3API.PublicEndpointPathStyle)
		}
	}
}

func writeK2VAPIConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	if cluster.Spec.K2VAPI == nil {
		return
	}
	config.WriteString("\n[k2v_api]\n")
	if cluster.Spec.K2VAPI.BindAddress != "" {
		fmt.Fprintf(config, "api_bind_addr = %s\n", tomlQuote(cluster.Spec.K2VAPI.BindAddress))
	} else {
		k2vPort := getK2VPort(cluster)
		fmt.Fprintf(config, "api_bind_addr = \"[::]:%d\"\n", k2vPort)
	}
	if clusterSupportsPublicEndpoint(cluster) {
		if ep := strings.TrimSpace(cluster.Spec.K2VAPI.PublicEndpoint); ep != "" {
			fmt.Fprintf(config, "public_endpoint = %s\n", tomlQuote(ep))
		}
	}
}

// clusterSupportsPublicEndpoint reports whether garage.toml should include the
// v2.5+ public_endpoint keys. Known releases older than v2.5.0 are skipped
// (admission already warns). Untagged or digest-only references render the
// keys: older Garage ignores unknown fields, and skipping would drop the
// setting on a digest-pinned v2.5+ image.
func clusterSupportsPublicEndpoint(cluster *garagev1beta2.GarageCluster) bool {
	image := resolveGarageImage(cluster.Spec.Image, cluster.Spec.ImageRepository, "")
	supported, ok := garageversion.PublicEndpointSupported(image)
	return !ok || supported
}

// effectiveWebAPI returns the effective WebAPI config for the cluster,
// applying defaults without mutating the original spec.
// Returns nil if web hosting should be disabled.
func effectiveWebAPI(cluster *garagev1beta2.GarageCluster) *garagev1beta2.WebAPIConfig {
	w := cluster.Spec.WebAPI
	// Explicitly disabled via Enabled: false
	if w != nil && w.Enabled != nil && !*w.Enabled {
		return nil
	}
	// Web hosting enabled by default; compute effective config.
	eff := &garagev1beta2.WebAPIConfig{}
	if w != nil {
		eff = w.DeepCopy()
	}
	if eff.RootDomain == "" {
		eff.RootDomain = fmt.Sprintf(".%s.%s.svc", cluster.Name, cluster.Namespace)
	}
	if eff.Scheme == "" {
		eff.Scheme = schemeHTTP
	}
	return eff
}

// bucketWebsiteURL builds the externally reachable URL advertised for a
// website-enabled bucket. Garage does not terminate TLS itself, so Scheme is
// an operator-side description of the proxy or load balancer in front of its
// Web API.
func bucketWebsiteURL(cluster *garagev1beta2.GarageCluster, alias string) string {
	if alias == "" {
		return ""
	}
	w := effectiveWebAPI(cluster)
	if w == nil {
		return ""
	}
	return w.Scheme + "://" + alias + w.RootDomain
}

func writeWebAPIConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	w := effectiveWebAPI(cluster)
	if w == nil {
		return
	}
	config.WriteString("\n[s3_web]\n")
	if w.BindAddress != "" {
		fmt.Fprintf(config, "bind_addr = %s\n", tomlQuote(w.BindAddress))
	} else {
		webPort := getWebPort(cluster)
		fmt.Fprintf(config, "bind_addr = \"[::]:%d\"\n", webPort)
	}
	fmt.Fprintf(config, "root_domain = %s\n", tomlQuote(w.RootDomain))
	if w.AddHostToMetrics {
		config.WriteString("add_host_to_metrics = true\n")
	}
}

func writeAdminConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	config.WriteString("\n[admin]\n")
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.BindAddress != "" {
		fmt.Fprintf(config, "api_bind_addr = %s\n", tomlQuote(cluster.Spec.Admin.BindAddress))
	} else {
		adminPort := getAdminPort(cluster)
		fmt.Fprintf(config, "api_bind_addr = \"[::]:%d\"\n", adminPort)
	}
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.AdminTokenSecretRef != nil {
		config.WriteString("admin_token_file = \"/secrets/admin/admin-token\"\n")
	}
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.MetricsTokenSecretRef != nil {
		config.WriteString("metrics_token_file = \"/secrets/metrics/metrics-token\"\n")
	}
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.MetricsRequireToken {
		config.WriteString("metrics_require_token = true\n")
	}
	if cluster.Spec.Admin != nil && cluster.Spec.Admin.TraceSink != "" {
		fmt.Fprintf(config, "trace_sink = %s\n", tomlQuote(cluster.Spec.Admin.TraceSink))
	}
}

func writeKubernetesDiscoveryConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster) {
	if !kubernetesDiscoveryEnabled(cluster) {
		return
	}
	k8s := cluster.Spec.Discovery.Kubernetes
	config.WriteString("\n[kubernetes_discovery]\n")
	if k8s.Namespace != "" {
		fmt.Fprintf(config, "namespace = %s\n", tomlQuote(k8s.Namespace))
	} else {
		fmt.Fprintf(config, "namespace = %s\n", tomlQuote(cluster.Namespace))
	}
	if k8s.ServiceName != "" {
		fmt.Fprintf(config, "service_name = %s\n", tomlQuote(k8s.ServiceName))
	} else {
		fmt.Fprintf(config, "service_name = %s\n", tomlQuote(cluster.Name))
	}
	if k8s.SkipCRD {
		config.WriteString("skip_crd = true\n")
	}
}

func writeConsulDiscoveryConfig(config *strings.Builder, cluster *garagev1beta2.GarageCluster, cfgCtx *configContext) {
	if cluster.Spec.Discovery == nil || cluster.Spec.Discovery.Consul == nil ||
		cluster.Spec.Discovery.Consul.Enabled == nil || !*cluster.Spec.Discovery.Consul.Enabled {
		return
	}
	consul := cluster.Spec.Discovery.Consul
	config.WriteString("\n[consul_discovery]\n")
	if consul.API != "" {
		fmt.Fprintf(config, "api = %s\n", tomlQuote(consul.API))
	}
	if consul.HTTPAddr != "" {
		fmt.Fprintf(config, "consul_http_addr = %s\n", tomlQuote(consul.HTTPAddr))
	}
	if consul.ServiceName != "" {
		fmt.Fprintf(config, "service_name = %s\n", tomlQuote(consul.ServiceName))
	}

	// CA certificate: prefer secret ref over inline value
	if consul.CACertSecretRef != nil {
		config.WriteString("ca_cert = \"/secrets/consul/ca/ca.crt\"\n")
	} else if consul.CACert != "" {
		fmt.Fprintf(config, "ca_cert = %s\n", tomlQuote(consul.CACert))
	}

	// Client certificate (for mTLS with Consul)
	if consul.ClientCertSecretRef != nil {
		config.WriteString("client_cert = \"/secrets/consul/client-cert/tls.crt\"\n")
	}

	// Client key (for mTLS with Consul)
	if consul.ClientKeySecretRef != nil {
		config.WriteString("client_key = \"/secrets/consul/client-key/tls.key\"\n")
	}

	// Consul ACL token: Garage requires the actual token string (no token_file support)
	// The token is read from the secret and passed via configContext
	if cfgCtx != nil && cfgCtx.ConsulToken != "" {
		fmt.Fprintf(config, "token = %s\n", tomlQuote(cfgCtx.ConsulToken))
	}

	if consul.TLSSkipVerify {
		config.WriteString("tls_skip_verify = true\n")
	}
	if len(consul.Tags) > 0 {
		config.WriteString("tags = [")
		for i, tag := range consul.Tags {
			if i > 0 {
				config.WriteString(", ")
			}
			config.WriteString(tomlQuote(tag))
		}
		config.WriteString("]\n")
	}
	// Parent-table keys must be emitted before opening [consul_discovery.meta].
	// TOML table headers retain scope; writing datacenters afterward would make
	// it meta.datacenters (an array where Garage expects meta values to be
	// strings) and can prevent the process from starting.
	if len(consul.Datacenters) > 0 {
		config.WriteString("datacenters = [")
		for i, dc := range consul.Datacenters {
			if i > 0 {
				config.WriteString(", ")
			}
			config.WriteString(tomlQuote(dc))
		}
		config.WriteString("]\n")
	}
	if len(consul.Meta) > 0 {
		config.WriteString("[consul_discovery.meta]\n")
		// Sort keys so the rendered TOML is deterministic. Iterating the map
		// directly produces a different field order on every reconcile, which
		// churns the config hash and drives an endless StatefulSet rolling-update
		// loop even though the config is logically unchanged.
		keys := make([]string, 0, len(consul.Meta))
		for k := range consul.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(config, "%s = %s\n", tomlQuote(k), tomlQuote(consul.Meta[k]))
		}
	}
}
