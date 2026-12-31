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
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// federatedRemoteLayoutReadTimeout bounds each remote Admin API layout read so
// an unreachable site cannot stall a reconcile.
const federatedRemoteLayoutReadTimeout = 10 * time.Second

// remoteClusterAdminToken resolves the Admin API token for one
// spec.remoteClusters entry.
//
// The token always comes from the entry's own
// connection.adminTokenSecretRef, read in the GarageCluster's namespace
// (SecretKeySelector cannot name another namespace). The local cluster's static
// admin token is never substituted: connection.adminApiEndpoint is chosen by the
// GarageCluster author, so an implicit fallback would let that author make the
// operator send the local admin credential to an arbitrary URL. Shared-token
// federations reference the shared Secret explicitly.
//
// The endpoint is re-validated here because admission webhooks can be disabled
// or bypassed for objects already stored; a credential is never resolved for an
// endpoint that is not an absolute http(s) URL without user information.
func remoteClusterAdminToken(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
) (string, error) {
	if err := garageconfig.ValidateAdminAPIEndpoint(
		remote.Connection.AdminAPIEndpoint,
		fmt.Sprintf("remote cluster %q connection.adminApiEndpoint", remote.Name),
	); err != nil {
		return "", err
	}

	ref := remote.Connection.AdminTokenSecretRef
	if ref == nil || strings.TrimSpace(ref.Name) == "" {
		return "", fmt.Errorf(
			"remote cluster %q: connection.adminTokenSecretRef is required; "+
				"the local cluster's admin token is never sent to a remote adminApiEndpoint "+
				"(shared-token federations must reference the shared Secret explicitly)",
			remote.Name,
		)
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{
		Name:      ref.Name,
		Namespace: cluster.Namespace,
	}, secret); err != nil {
		return "", err
	}

	key := DefaultAdminTokenKey
	if ref.Key != "" {
		key = ref.Key
	}

	if secret.Data != nil {
		if tokenData, ok := secret.Data[key]; ok {
			return string(tokenData), nil
		}
	}
	return "", fmt.Errorf("admin token key %s not found in secret", key)
}

// federatedRemoteLayout is the layout one configured remote site served.
type federatedRemoteLayout struct {
	remote garagev1beta2.RemoteClusterConfig
	layout *garage.ClusterLayout
}

// readFederatedRemoteLayouts asks every eligible configured remote site for its
// Garage layout, concurrently and with a per-remote timeout, and returns the
// layouts that were served, in spec order.
//
// The self entry (zone equal to the local zone, as in templated deployments)
// and entries without an Admin API endpoint are skipped. asked reports whether
// any remote was eligible; failures names the remotes that did not answer.
func readFederatedRemoteLayouts(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
) (served []federatedRemoteLayout, failures []string, asked bool) {
	if cluster == nil {
		return nil, nil, false
	}
	localZone := localGatewayZone(cluster)
	type result struct {
		layout  *garage.ClusterLayout
		failure string
	}
	eligible := make([]garagev1beta2.RemoteClusterConfig, 0, len(cluster.Spec.RemoteClusters))
	for _, remote := range cluster.Spec.RemoteClusters {
		if remote.Zone == localZone || remote.Connection.AdminAPIEndpoint == "" {
			continue
		}
		eligible = append(eligible, remote)
	}
	if len(eligible) == 0 {
		return nil, nil, false
	}
	results := make([]result, len(eligible))
	var wg sync.WaitGroup
	for i := range eligible {
		remote := eligible[i]
		token, err := remoteClusterAdminToken(ctx, c, cluster, remote)
		if err != nil {
			results[i].failure = fmt.Sprintf("remote cluster %q admin token: %v", remote.Name, err)
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			readCtx, cancel := context.WithTimeout(ctx, federatedRemoteLayoutReadTimeout)
			defer cancel()
			layout, err := garage.NewClient(remote.Connection.AdminAPIEndpoint, token).GetClusterLayout(readCtx)
			switch {
			case err != nil:
				results[i].failure = fmt.Sprintf("remote cluster %q layout: %v", remote.Name, err)
			case layout == nil:
				results[i].failure = fmt.Sprintf("remote cluster %q returned no layout", remote.Name)
			default:
				results[i].layout = layout
			}
		}(i)
	}
	wg.Wait()
	for i := range eligible {
		if results[i].layout != nil {
			served = append(served, federatedRemoteLayout{remote: eligible[i], layout: results[i].layout})
			continue
		}
		failures = append(failures, results[i].failure)
	}
	return served, failures, true
}

// highestFederatedRemoteLayout returns the served layout with the highest
// version; the earliest in spec order wins a tie.
func highestFederatedRemoteLayout(served []federatedRemoteLayout) (federatedRemoteLayout, bool) {
	best := -1
	for i := range served {
		if served[i].layout == nil {
			continue
		}
		if best < 0 || served[i].layout.Version > served[best].layout.Version {
			best = i
		}
	}
	if best < 0 {
		return federatedRemoteLayout{}, false
	}
	return served[best], true
}

// readFederatedRemoteLayout returns the highest-version Garage layout served by
// any configured remote site, together with that remote's name.
//
// Every remote is asked, not just the first that answers: in a federation of
// three or more sites, a peer that is itself still joining (version 0) must not
// hide another peer that already holds the committed layout. Remotes that fail
// are ignored as long as one answers. It returns (nil, "", nil) when no remote
// is eligible to be asked, and an error when at least one was asked but none
// answered.
func readFederatedRemoteLayout(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
) (*garage.ClusterLayout, string, error) {
	served, failures, asked := readFederatedRemoteLayouts(ctx, c, cluster)
	if !asked {
		return nil, "", nil
	}
	best, ok := highestFederatedRemoteLayout(served)
	if !ok {
		return nil, "", fmt.Errorf("no remote cluster served the shared Garage layout: %s", strings.Join(failures, "; "))
	}
	return best.layout, best.remote.Name, nil
}

// federatedPeerLayoutsKey carries a per-federation-pass, lazily filled cache
// of every remote site's layout, so the per-remote import does not re-read all
// remotes once per remote and does not spend its own short layout timeout on
// it.
type federatedPeerLayoutsKey struct{}

type federatedPeerLayoutCache struct {
	once   sync.Once
	fetch  func() []federatedRemoteLayout
	served []federatedRemoteLayout
}

// withFederatedPeerLayoutCache returns ctx carrying a cache whose single read
// uses ctx itself (the federation pass), not a later, shorter-lived child.
func withFederatedPeerLayoutCache(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
) context.Context {
	cache := &federatedPeerLayoutCache{}
	cache.fetch = func() []federatedRemoteLayout {
		served, _, _ := readFederatedRemoteLayouts(ctx, c, cluster)
		return served
	}
	return context.WithValue(ctx, federatedPeerLayoutsKey{}, cache)
}

// federatedPeerLayouts returns the layouts every reachable configured remote
// serves, from the federation pass cache when ctx carries one.
func federatedPeerLayouts(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
) []federatedRemoteLayout {
	if cache, ok := ctx.Value(federatedPeerLayoutsKey{}).(*federatedPeerLayoutCache); ok && cache != nil {
		cache.once.Do(func() { cache.served = cache.fetch() })
		return cache.served
	}
	served, _, _ := readFederatedRemoteLayouts(ctx, c, cluster)
	return served
}

// withFreshRemoteLayout returns peers with the entry for remote replaced by (or
// extended with) the layout just read from it.
func withFreshRemoteLayout(
	peers []federatedRemoteLayout,
	remote garagev1beta2.RemoteClusterConfig,
	layout *garage.ClusterLayout,
) []federatedRemoteLayout {
	out := make([]federatedRemoteLayout, 0, len(peers)+1)
	for _, peer := range peers {
		if peer.remote.Name == remote.Name {
			continue
		}
		out = append(out, peer)
	}
	if layout != nil {
		out = append(out, federatedRemoteLayout{remote: remote, layout: layout})
	}
	return out
}

// federatedJoinMustAwaitSharedLayout reports whether a site must not commit a
// layout yet: its local Garage has never committed one (version 0) while a
// remote site of the same federation already has.
//
// Garage merges layout histories by version number. If this site committed its
// own version 1 while the remote site's version 1 already exists with a
// different composition, every process logs "Inconsistent layout histories" and
// the cluster stays split until a later version replaces both. A joining site
// must instead receive the committed layout through Garage's gossip (its local
// version then jumps to the remote's) and stage its own roles on top of it.
//
// Only positive evidence blocks: an unknown remote layout (nil) never does, so
// the first site of a federation can still bootstrap while its peers are not
// reachable yet, and sites that bootstrap together (all at version 0) keep the
// existing shared-bootstrap behavior.
func federatedJoinMustAwaitSharedLayout(local, remote *garage.ClusterLayout) bool {
	return local != nil && remote != nil && local.Version == 0 && remote.Version > 0
}

// awaitFederatedSharedLayout refuses, with errLayoutMutationPending, to commit
// a layout from a federated site whose local Garage is still at layout version
// 0 while a configured remote site already serves a committed layout. Any other
// state, including an unreadable remote, returns nil so existing behavior is
// unchanged.
func awaitFederatedSharedLayout(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	local *garage.ClusterLayout,
) error {
	if cluster == nil || local == nil || local.Version != 0 ||
		len(cluster.Spec.RemoteClusters) == 0 || cluster.Spec.ConnectTo != nil {
		return nil
	}
	remote, remoteName, err := readFederatedRemoteLayout(ctx, c, cluster)
	if err != nil || remote == nil {
		return nil
	}
	if federatedJoinMustAwaitSharedLayout(local, remote) {
		return fmt.Errorf(
			"%w: remote cluster %q already committed Garage layout version %d; waiting for this site's Garage to receive it before committing any layout change",
			errLayoutMutationPending, remoteName, remote.Version,
		)
	}
	return nil
}
