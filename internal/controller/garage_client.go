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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	stderrors "errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// GetGarageClient creates a Garage Admin API client for the given cluster.
// This is a shared helper used by all controllers that need to interact with Garage.
// GetAdminToken prefers the operator's table-backed token after it has reached
// every running process, and otherwise uses the immutable static bootstrap
// credential revision.
func GetAdminToken(ctx context.Context, c client.Client, cluster *garagev1beta2.GarageCluster) (string, error) {
	// An unproven dynamic token is deliberately NOT downgraded to the static
	// credential here. This client dials the load-balanced cluster Service, and
	// GetStaticAdminToken returns the cluster's *current* credential revision —
	// which a Pod that started before the last rotation does not have, because
	// Garage reads its config once at startup. Substituting it sends a bearer the
	// receiving process never accepted and earns a 403 from whichever Pod the
	// Service happens to pick, intermittently.
	//
	// Callers that legitimately need to reach Garage while the dynamic token is
	// unprovable must pin to one Pod instead: directVerifiedOperatorAdminClient
	// once a layout is committed, or staticGarageClientForPod before one exists,
	// which reads the credential from that Pod's own spec and so cannot mismatch.
	token, ready, err := getReadyOperatorAdminToken(ctx, c, cluster)
	if err != nil {
		return "", err
	}
	if ready {
		return token, nil
	}
	return GetStaticAdminToken(ctx, c, cluster)
}

// GetStaticAdminToken returns the startup credential mounted into the current
// workload revision. Direct probes of fresh/unassigned identities must use this
// token because Garage's dynamic token table is local and has not replicated to
// a brand-new metadata database yet.
func GetStaticAdminToken(ctx context.Context, c client.Client, cluster *garagev1beta2.GarageCluster) (string, error) {
	if cluster.Spec.Admin == nil || cluster.Spec.Admin.AdminTokenSecretRef == nil {
		return "", fmt.Errorf("admin token not configured on cluster")
	}
	secret := &corev1.Secret{}
	secretName := currentStaticCredentialsSecretName(cluster)
	key := DefaultAdminTokenKey
	if secretName == "" {
		// Initial convergence and unit-test compatibility before the cluster
		// controller has published the first content-addressed revision.
		ref := cluster.Spec.Admin.AdminTokenSecretRef
		secretName = ref.Name
		key = ref.Key
		if key == "" {
			key = DefaultAdminTokenKey
		}
	}
	if err := c.Get(ctx, types.NamespacedName{Name: secretName, Namespace: cluster.Namespace}, secret); err != nil {
		return "", fmt.Errorf("failed to get static admin token secret %s/%s: %w", cluster.Namespace, secretName, err)
	}
	tokenData, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("admin token key %q not found in secret %s", key, secret.Name)
	}
	canonical, err := canonicalStaticBearer(tokenData)
	if err != nil {
		return "", fmt.Errorf("admin token secret %s key %q is invalid: %w", secret.Name, key, err)
	}
	return string(canonical), nil
}

// deriveKeyMaterial derives a deterministic Garage access key ID and secret
// from the shared RPC secret and a per-key identity string. Using the federation's
// RPC secret as the HMAC key guarantees all operators in the same ring produce
// identical material for identical inputs, eliminating creation races.
//
// Output formats satisfy Garage's ImportKey constraints:
//
//	access_key_id: "GK" + 24 hex chars (26 total, alphanumeric only) ✓
//	secret_access_key: 64 hex chars (graphic ASCII, len >= 16) ✓
func deriveKeyMaterial(rpcSecret []byte, namespace, keyName string) (accessKeyID, secretKey string) {
	identity := namespace + "/" + keyName

	akMAC := hmac.New(sha256.New, rpcSecret)
	akMAC.Write([]byte("ak:" + identity))
	accessKeyID = "GK" + hex.EncodeToString(akMAC.Sum(nil)[:12])

	skMAC := hmac.New(sha256.New, rpcSecret)
	skMAC.Write([]byte("sk:" + identity))
	secretKey = hex.EncodeToString(skMAC.Sum(nil))

	return
}

// GetRPCSecret reads the operator-pinned local RPC identity used by every
// managed workload. External and inherited sources are copied once into this
// immutable Secret by GarageCluster reconciliation; consumers must never race
// a mutable source Secret independently.
func GetRPCSecret(ctx context.Context, c client.Reader, cluster *garagev1beta2.GarageCluster) ([]byte, error) {
	ns := cluster.Namespace
	name := managedRPCSecretName(cluster)
	key := RPCSecretKey

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: ns}, secret); err != nil {
		return nil, fmt.Errorf("failed to get RPC secret %s/%s: %w", ns, name, err)
	}

	raw, ok := secret.Data[key]
	if !ok {
		return nil, fmt.Errorf("RPC secret %s/%s missing key %q", ns, name, key)
	}

	canonical, _, err := canonicalRPCIdentity(raw)
	if err != nil {
		return nil, fmt.Errorf("RPC secret %s/%s key %q is invalid: %w", ns, name, key, err)
	}
	decoded, err := hex.DecodeString(string(canonical))
	if err != nil {
		return nil, fmt.Errorf("decoding canonical RPC secret %s/%s key %q: %w", ns, name, key, err)
	}
	return decoded, nil
}

// GetGarageClient creates a Garage Admin API client for the given cluster.
// NOTE: HTTP is intentional here — Garage does not natively support TLS for its
// Admin API (see TLSConfig docs). The admin endpoint is cluster-internal
// (svc.<clusterDomain>) and authenticated via a bearer token. For TLS, deploy a
// service mesh (Istio/Linkerd) with mTLS or an in-cluster reverse proxy.
func GetGarageClient(ctx context.Context, c client.Client, cluster *garagev1beta2.GarageCluster, clusterDomain string) (*garage.Client, error) {
	return getGarageClient(ctx, c, cluster, clusterDomain, make(map[types.NamespacedName]struct{}), false)
}

// GetGarageClientForCleanup resolves the same fully validated local
// management-handle chain as GetGarageClient, but permits referenced clusters
// that are already deleting. This is cleanup-only: dependent finalizers must
// still reach the dying root in order to remove their remote resources before
// the root finalizer can finish.
func GetGarageClientForCleanup(ctx context.Context, c client.Client, cluster *garagev1beta2.GarageCluster, clusterDomain string) (*garage.Client, error) {
	return getGarageClient(ctx, c, cluster, clusterDomain, make(map[types.NamespacedName]struct{}), true)
}

// resolveGarageLayoutOwner follows connection-only and edge-gateway
// clusterRef chains to the single local object that canonically represents the
// Garage layout. A locally managed storage cluster is its own owner. For an
// external layout, the terminal direct-endpoint management handle/edge object
// is returned; layoutOwnerKey then collapses equivalent endpoint aliases to the
// same process-wide lock key.
//
// Admin-client resolution, coordination, and durable rollout/drain status must
// follow the same chain. Resolving only one hop lets edge -> handle -> storage
// actors acquire different keys for the same upstream staging area.
func resolveGarageLayoutOwner(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
) (*garagev1beta2.GarageCluster, error) {
	return resolveGarageLayoutOwnerWithPolicy(ctx, reader, cluster, false)
}

// resolveGarageLayoutOwnerForCleanup preserves the same validated, cycle-safe
// chain traversal while allowing a referenced owner that is already deleting.
// Dependent finalizers need the dying root's durable layout transaction until
// their exact roles and workloads have been retired.
func resolveGarageLayoutOwnerForCleanup(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
) (*garagev1beta2.GarageCluster, error) {
	return resolveGarageLayoutOwnerWithPolicy(ctx, reader, cluster, true)
}

func resolveGarageLayoutOwnerWithPolicy(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
	allowDeletingReferences bool,
) (*garagev1beta2.GarageCluster, error) {
	if cluster == nil {
		return nil, fmt.Errorf("garageCluster is nil")
	}
	current := cluster
	visited := make(map[types.NamespacedName]struct{})
	for {
		key := types.NamespacedName{Namespace: current.Namespace, Name: current.Name}
		if _, seen := visited[key]; seen {
			return nil, fmt.Errorf("cyclic GarageCluster connectTo.clusterRef chain at %s", key.String())
		}
		visited[key] = struct{}{}

		if current.HasStorageTier() || current.Spec.ConnectTo == nil ||
			(current.IsManagementHandle() && current.Spec.ConnectTo.AdminAPIEndpoint != "") ||
			current.Spec.ConnectTo.ClusterRef == nil {
			return current, nil
		}
		if reader == nil {
			return nil, fmt.Errorf("kubernetes reader is required to resolve GarageCluster connectTo.clusterRef")
		}
		next, err := getLocalConnectToClusterWithPolicy(ctx, reader, current, allowDeletingReferences)
		if err != nil {
			return nil, fmt.Errorf("resolving Garage layout owner from %s: %w", key.String(), err)
		}
		current = next
	}
}

func getGarageClient(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	clusterDomain string,
	visited map[types.NamespacedName]struct{},
	allowDeletingReferences bool,
) (*garage.Client, error) {
	if cluster == nil {
		return nil, fmt.Errorf("garageCluster is nil")
	}
	key := types.NamespacedName{Namespace: cluster.Namespace, Name: cluster.Name}
	if _, seen := visited[key]; seen {
		return nil, fmt.Errorf("cyclic GarageCluster connectTo.clusterRef chain at %s", key.String())
	}
	visited[key] = struct{}{}

	// Management handle (#269): the operator owns no workload for this CR, so
	// there is no managed Service to dial. Resolve the Admin API from
	// spec.connectTo instead. Every controller (bucket, key, cluster) routes
	// through this function, so they all transparently manage the external
	// cluster's Admin-API state.
	if cluster.IsManagementHandle() {
		return resolveConnectToClientWithVisited(ctx, c, cluster, clusterDomain, visited, allowDeletingReferences)
	}

	adminPort := getAdminPort(cluster)
	adminEndpoint := "http://" + svcFQDN(cluster.Name, cluster.Namespace, adminPort, clusterDomain)

	adminToken, err := GetAdminToken(ctx, c, cluster)
	if err != nil {
		// #544: an intact but unproven dynamic token must not ride the LB with the
		// static bootstrap credential (that 403s on pods that started before the
		// last rotation). Pin to one exact Pod that already accepts the dynamic
		// token so GarageKey/GarageBucket and drain recovery can continue.
		if stderrors.Is(err, errAdminTokenUnproven) {
			if direct, directErr := directVerifiedOperatorAdminClient(ctx, c, cluster, adminPort); directErr == nil {
				return direct, nil
			}
		}
		return nil, err
	}

	return garage.NewClient(adminEndpoint, adminToken), nil
}

// resolveConnectToClientWithVisited builds an Admin API client from
// spec.connectTo for a management handle. It does not probe reachability;
// callers that need a health signal do that separately. The visited set makes
// clusterRef traversal cycle-safe.
func resolveConnectToClientWithVisited(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	clusterDomain string,
	visited map[types.NamespacedName]struct{},
	allowDeletingReferences bool,
) (*garage.Client, error) {
	ct := cluster.Spec.ConnectTo
	if ct == nil {
		return nil, fmt.Errorf("management handle has no spec.connectTo")
	}

	if ct.AdminAPIEndpoint != "" {
		if ct.AdminTokenSecretRef == nil {
			return nil, fmt.Errorf("connectTo.adminApiEndpoint requires connectTo.adminTokenSecretRef")
		}
		// Re-validate stored endpoints: admission may have been bypassed, and the
		// referenced Secret's token must only be sent to a well-formed endpoint.
		if err := garageconfig.ValidateAdminAPIEndpoint(ct.AdminAPIEndpoint, "spec.connectTo.adminApiEndpoint"); err != nil {
			return nil, err
		}
		secret := &corev1.Secret{}
		if err := c.Get(ctx, types.NamespacedName{Name: ct.AdminTokenSecretRef.Name, Namespace: cluster.Namespace}, secret); err != nil {
			return nil, fmt.Errorf("failed to get connectTo admin token secret: %w", err)
		}
		key := ct.AdminTokenSecretRef.Key
		if key == "" {
			key = DefaultAdminTokenKey
		}
		token := string(secret.Data[key])
		if token == "" {
			return nil, fmt.Errorf("connectTo admin token secret %s has empty key %q", ct.AdminTokenSecretRef.Name, key)
		}
		return garage.NewClient(ct.AdminAPIEndpoint, token), nil
	}

	if ct.ClusterRef != nil {
		ref, err := getLocalConnectToClusterWithPolicy(ctx, c, cluster, allowDeletingReferences)
		if err != nil {
			return nil, err
		}
		return getGarageClient(ctx, c, ref, clusterDomain, visited, allowDeletingReferences)
	}

	return nil, fmt.Errorf("management handle connectTo missing adminApiEndpoint or clusterRef")
}

func getLocalConnectToClusterWithPolicy(
	ctx context.Context,
	reader client.Reader,
	cluster *garagev1beta2.GarageCluster,
	allowDeleting bool,
) (*garagev1beta2.GarageCluster, error) {
	if cluster == nil || cluster.Spec.ConnectTo == nil || cluster.Spec.ConnectTo.ClusterRef == nil {
		return nil, fmt.Errorf("GarageCluster connectTo.clusterRef is required")
	}
	ref := cluster.Spec.ConnectTo.ClusterRef
	if err := garageconfig.ValidateNamespacedObjectReference(ref.Name, ref.Namespace, "spec.connectTo.clusterRef"); err != nil {
		return nil, err
	}
	if ref.Namespace != "" && ref.Namespace != cluster.Namespace {
		return nil, fmt.Errorf("spec.connectTo.clusterRef.namespace must be empty or match metadata.namespace")
	}
	objectKey := types.NamespacedName{Name: ref.Name, Namespace: cluster.Namespace}
	next := &garagev1beta2.GarageCluster{}
	if err := reader.Get(ctx, objectKey, next); err != nil {
		return nil, fmt.Errorf("failed to get connectTo clusterRef %s: %w", objectKey, err)
	}
	if !allowDeleting && !next.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("connectTo clusterRef %s is deleting", objectKey)
	}
	return next, nil
}
