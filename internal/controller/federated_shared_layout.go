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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// federatedRemoteLayoutReadTimeout bounds each remote Admin API layout read so
// an unreachable site cannot stall a reconcile.
const federatedRemoteLayoutReadTimeout = 10 * time.Second

// remoteClusterAdminToken resolves the Admin API token for one
// spec.remoteClusters entry: the entry's own Secret when configured, otherwise
// the local static token (shared-secret federations).
func remoteClusterAdminToken(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
	remote garagev1beta2.RemoteClusterConfig,
) (string, error) {
	if remote.Connection.AdminTokenSecretRef != nil {
		secret := &corev1.Secret{}
		if err := c.Get(ctx, types.NamespacedName{
			Name:      remote.Connection.AdminTokenSecretRef.Name,
			Namespace: cluster.Namespace,
		}, secret); err != nil {
			return "", err
		}

		key := DefaultAdminTokenKey
		if remote.Connection.AdminTokenSecretRef.Key != "" {
			key = remote.Connection.AdminTokenSecretRef.Key
		}

		if secret.Data != nil {
			if tokenData, ok := secret.Data[key]; ok {
				return string(tokenData), nil
			}
		}
		return "", fmt.Errorf("admin token key %s not found in secret", key)
	}

	return GetStaticAdminToken(ctx, c, cluster)
}

// readFederatedRemoteLayout returns the committed Garage layout served by the
// first configured remote site that answers, together with that remote's name.
// Every site of one federated Garage cluster serves the same layout, so any
// answering remote is authoritative for it.
//
// Remotes are tried in spec order. The self entry (zone equal to the local
// zone, as in templated deployments) and entries without an Admin API endpoint
// are skipped. It returns (nil, "", nil) when no remote is eligible to be
// asked, and an error when at least one was asked but none answered.
func readFederatedRemoteLayout(
	ctx context.Context,
	c client.Client,
	cluster *garagev1beta2.GarageCluster,
) (*garage.ClusterLayout, string, error) {
	if cluster == nil {
		return nil, "", nil
	}
	localZone := localGatewayZone(cluster)
	asked := false
	var failures []string
	for _, remote := range cluster.Spec.RemoteClusters {
		if remote.Zone == localZone || remote.Connection.AdminAPIEndpoint == "" {
			continue
		}
		asked = true
		token, err := remoteClusterAdminToken(ctx, c, cluster, remote)
		if err != nil {
			failures = append(failures, fmt.Sprintf("remote cluster %q admin token: %v", remote.Name, err))
			continue
		}
		readCtx, cancel := context.WithTimeout(ctx, federatedRemoteLayoutReadTimeout)
		layout, err := garage.NewClient(remote.Connection.AdminAPIEndpoint, token).GetClusterLayout(readCtx)
		cancel()
		if err != nil {
			failures = append(failures, fmt.Sprintf("remote cluster %q layout: %v", remote.Name, err))
			continue
		}
		if layout == nil {
			failures = append(failures, fmt.Sprintf("remote cluster %q returned no layout", remote.Name))
			continue
		}
		return layout, remote.Name, nil
	}
	if !asked {
		return nil, "", nil
	}
	return nil, "", fmt.Errorf("no remote cluster served the shared Garage layout: %s", strings.Join(failures, "; "))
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
