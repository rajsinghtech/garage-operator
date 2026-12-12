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
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// garagePeerViewTimeout bounds one per-Pod health read. The sweep runs only
// before the operator deliberately stops a Garage process.
const garagePeerViewTimeout = 10 * time.Second

// garagePeerView is one Garage process's own answer to GetClusterHealth.
type garagePeerView struct {
	pod    types.NamespacedName
	health *garage.ClusterHealth
	err    error
}

// garagePeerMeshObservation holds every live Garage process's view of the
// layout (#733).
//
// Garage health is local to the process that answers it: storage_nodes_ok and
// partitions_all_ok count peers that *this* process considers up
// (garage src/rpc/system.rs:458-471,506,513-530), and a peer is up only while
// this process holds an outgoing connection to it (src/net/peering.rs:143-145,
// 172-174). RPCs are only sent over those outgoing connections
// (src/net/endpoint.rs:127-139, "Not connected: <id>"), and a survivor whose
// connection to a restarted peer dropped redials on a 30s backoff
// (src/net/peering.rs:24,572-579) or the 60s discovery loop
// (src/rpc/system.rs:43,681-787). One healthy answer through the load-balanced
// Admin Service therefore does not prove that the other storage processes or
// the gateways can reach a just-restarted node. Stopping the next node in that
// window drops the processes that have not redialed below quorum.
type garagePeerMeshObservation struct {
	views []garagePeerView
	// err is a discovery failure (listing Pods or gateway clusters). It is kept
	// here rather than returned so callers that only read history/health keep
	// working; require() turns it into a wait.
	err error
}

// garagePeerViewFullyConnected mirrors Garage's own Healthy classification
// (src/rpc/system.rs:532-538) and additionally refuses an empty layout.
func garagePeerViewFullyConnected(health *garage.ClusterHealth) bool {
	return health != nil && health.Status == healthStatusHealthy &&
		health.StorageNodes > 0 && health.StorageNodesUp == health.StorageNodes &&
		health.Partitions > 0 && health.PartitionsQuorum == health.Partitions &&
		health.PartitionsAllOK == health.Partitions
}

// require returns nil only when at least one live process was observed and
// every observed process reports every storage node connected and every
// partition fully replicated from its own point of view.
func (o *garagePeerMeshObservation) require() error {
	if o == nil {
		return fmt.Errorf("no per-process Garage connectivity observation")
	}
	if o.err != nil {
		return o.err
	}
	if len(o.views) == 0 {
		return fmt.Errorf("no live Garage process was available to prove peer connectivity")
	}
	for i := range o.views {
		view := &o.views[i]
		if view.err != nil {
			return fmt.Errorf("could not read Garage health from Pod %s: %v", view.pod, view.err)
		}
		if !garagePeerViewFullyConnected(view.health) {
			h := view.health
			if h == nil {
				return fmt.Errorf("pod %s returned no Garage health", view.pod)
			}
			return fmt.Errorf(
				"pod %s does not yet see every storage node (status=%q storage=%d/%d quorum=%d/%d all-ok=%d/%d)",
				view.pod, h.Status, h.StorageNodesUp, h.StorageNodes,
				h.PartitionsQuorum, h.Partitions, h.PartitionsAllOK, h.Partitions,
			)
		}
	}
	return nil
}

type garagePeerMeshTarget struct {
	pod       *corev1.Pod
	adminPort int32
}

// garagePeerMeshTargets lists every Ready Garage process (storage or gateway
// tier) that this operator manages for cluster's layout: the cluster's own
// Pods plus the Pods of gateway-only GarageClusters whose connectTo chain
// resolves to the same canonical layout owner. Gateways are where client S3
// traffic lands, so their view of the storage nodes is the one that turns into
// 503s when it lags.
func (r *GarageClusterReconciler) garagePeerMeshTargets(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) ([]garagePeerMeshTarget, error) {
	reader := r.nodeLocalPoolReader()
	sources := []*garagev1beta2.GarageCluster{cluster}

	owner, err := resolveGarageLayoutOwner(ctx, reader, cluster)
	if err != nil {
		return nil, fmt.Errorf("resolving canonical Garage layout owner: %w", err)
	}
	ownerKey := layoutOwnerKey(owner)
	// connectTo.clusterRef is same-namespace only (getLocalConnectToClusterWithPolicy
	// in helpers.go), so every gateway that can share this layout through the
	// operator lives in the cluster's own namespace.
	clusters := &garagev1beta2.GarageClusterList{}
	if err := reader.List(ctx, clusters, client.InNamespace(cluster.Namespace)); err != nil {
		return nil, fmt.Errorf("listing gateway GarageClusters that share this layout: %w", err)
	}
	sort.Slice(clusters.Items, func(i, j int) bool {
		left := types.NamespacedName{Namespace: clusters.Items[i].Namespace, Name: clusters.Items[i].Name}
		right := types.NamespacedName{Namespace: clusters.Items[j].Namespace, Name: clusters.Items[j].Name}
		return left.String() < right.String()
	})
	for i := range clusters.Items {
		source := &clusters.Items[i]
		if source.UID == cluster.UID || !source.DeletionTimestamp.IsZero() ||
			!source.HasGatewayTier() || source.HasStorageTier() {
			continue
		}
		resolved, err := resolveGarageLayoutOwner(ctx, reader, source)
		if err != nil {
			// A gateway whose first hop already names this layout cannot be
			// proven unrelated; keep the stop gated until its chain is readable.
			if layoutOwnerKey(source) == ownerKey {
				return nil, fmt.Errorf("resolving gateway GarageCluster %s/%s: %w", source.Namespace, source.Name, err)
			}
			continue
		}
		if layoutOwnerKey(resolved) != ownerKey {
			continue
		}
		sources = append(sources, source)
	}

	var targets []garagePeerMeshTarget
	for _, source := range sources {
		pods := &corev1.PodList{}
		if err := reader.List(ctx, pods,
			client.InNamespace(source.Namespace),
			client.MatchingLabels{labelCluster: source.Name},
		); err != nil {
			return nil, fmt.Errorf("listing Garage Pods of %s/%s: %w", source.Namespace, source.Name, err)
		}
		sort.Slice(pods.Items, func(i, j int) bool { return pods.Items[i].Name < pods.Items[j].Name })
		for i := range pods.Items {
			pod := &pods.Items[i]
			if tier := pod.Labels[labelTier]; tier != tierStorage && tier != tierGateway {
				continue
			}
			// A Pod that is not Ready is not behind any Service endpoint and,
			// for storage, is already rejected by the rollout member checks.
			if !garagePodReady(pod) {
				continue
			}
			targets = append(targets, garagePeerMeshTarget{pod: pod, adminPort: getAdminPort(source)})
		}
	}
	return targets, nil
}

// readGaragePeerView asks one exact Pod for its own health over its Pod IP,
// authenticated with the static Admin token that Pod mounted. A Pod rendered
// before static credentials falls back to the table-backed operator token.
func (r *GarageClusterReconciler) readGaragePeerView(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
	target garagePeerMeshTarget,
) (*garage.ClusterHealth, error) {
	if r.garagePeerHealthGetter != nil {
		return r.garagePeerHealthGetter(ctx, target.pod)
	}
	ips, err := managedPodIPs(target.pod)
	if err != nil {
		return nil, err
	}
	token, err := mountedStaticAdminToken(ctx, r.nodeLocalPoolReader(), target.pod)
	if err != nil {
		fallback, ready, fallbackErr := getReadyOperatorAdminToken(ctx, r.Client, cluster)
		if fallbackErr != nil || !ready || fallback == "" {
			return nil, err
		}
		token = fallback
	}
	readCtx, cancel := context.WithTimeout(ctx, garagePeerViewTimeout)
	defer cancel()
	return garage.NewClient(adminEndpoint(ips[0], target.adminPort), token).GetClusterHealth(readCtx)
}

// observeGaragePeerMesh collects every live process's own health view. It
// never returns an error; failures are recorded and enforced by require().
func (r *GarageClusterReconciler) observeGaragePeerMesh(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) *garagePeerMeshObservation {
	targets, err := r.garagePeerMeshTargets(ctx, cluster)
	if err != nil {
		return &garagePeerMeshObservation{err: err}
	}
	observation := &garagePeerMeshObservation{views: make([]garagePeerView, 0, len(targets))}
	for _, target := range targets {
		health, readErr := r.readGaragePeerView(ctx, cluster, target)
		observation.views = append(observation.views, garagePeerView{
			pod:    client.ObjectKeyFromObject(target.pod),
			health: health,
			err:    readErr,
		})
	}
	return observation
}

// requireGaragePeerMeshConnected is the gate every deliberate stop of a live
// Garage process must pass: each surviving process, including gateways, must
// itself report every storage node connected.
func (r *GarageClusterReconciler) requireGaragePeerMeshConnected(
	ctx context.Context,
	cluster *garagev1beta2.GarageCluster,
) error {
	return r.observeGaragePeerMesh(ctx, cluster).require()
}
