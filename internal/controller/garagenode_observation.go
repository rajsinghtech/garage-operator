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
	stderrors "errors"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Observed GarageNode status
//
// status.inLayout, status.connected, status.lastSeen and status.observedPodUid
// describe the live Garage process, not the spec. updateStatusFromGarage writes
// them at the end of the ordinary workload path, but many passes return before
// it: drain preparation, suspension, rollout-prepare waits, peer waits and
// every Pending/Failed early return. Both #696 bugs were gates reading values
// frozen by such a return (#698 inLayout, #707 observedPodUid).
//
// Reconcile therefore ends every pass with refreshGarageNodeObservation unless
// the pass already wrote a full observation or an identity transition. The
// refresh reuses the GetClusterLayout / GetClusterStatus responses the pass
// already fetched (garage.ObservationRecorder) and the exact Pod self response
// discoverNodeIdentityDirect already obtained; it issues its own Admin reads
// only for what the pass did not fetch, at most once per
// garageNodeObservationMinInterval per node.
//
// It never writes status.observedGeneration: that field means "this spec
// generation was applied", which only the workload path can claim.
//
// Evidence, Garage v2.6.0:
//   - inLayout: role membership in GetClusterLayout, which lists only the
//     current committed version's roles; staged changes are reported
//     separately (src/api/admin/layout.rs:29-71).
//   - connected/lastSeen: is_up in GetClusterStatus, which lists every known
//     peer with or without a role (src/api/admin/cluster.rs:28-46,
//     src/rpc/system.rs:403-428).
//   - observedPodUid: only from the exact owned Pod's GetNodeInfo(self), the
//     serving process's own garage.system.id (src/api/admin/node.rs:17-32),
//     and only when it equals the node's durable ID.

const garageNodeObservationMinInterval = 30 * time.Second

type garageNodeObservationMemo struct {
	mu sync.Mutex
	// written: this pass already persisted a full observation
	// (updateStatusFromGarage) or an identity transition (first discovery,
	// canonicalization, invalidation, node-local identity replacement).
	written    bool
	identities map[types.UID]managedPodIdentity
}

type garageNodeObservationMemoKey struct{}

func withGarageNodeObservationMemo(ctx context.Context, memo *garageNodeObservationMemo) context.Context {
	return context.WithValue(ctx, garageNodeObservationMemoKey{}, memo)
}

func garageNodeObservationMemoFrom(ctx context.Context) *garageNodeObservationMemo {
	memo, _ := ctx.Value(garageNodeObservationMemoKey{}).(*garageNodeObservationMemo)
	return memo
}

// markGarageNodeObservationWritten records that this pass persisted observed
// status itself, so the end-of-pass refresh must not run.
func markGarageNodeObservationWritten(ctx context.Context) {
	if memo := garageNodeObservationMemoFrom(ctx); memo != nil {
		memo.mu.Lock()
		memo.written = true
		memo.mu.Unlock()
	}
}

func recordGarageNodeIdentityProof(ctx context.Context, node *garagev1beta1.GarageNode, identity *managedPodIdentity) {
	memo := garageNodeObservationMemoFrom(ctx)
	if memo == nil || node == nil || identity == nil {
		return
	}
	memo.mu.Lock()
	defer memo.mu.Unlock()
	if memo.identities == nil {
		memo.identities = make(map[types.UID]managedPodIdentity)
	}
	memo.identities[node.UID] = *identity
}

func (m *garageNodeObservationMemo) state(nodeUID types.UID) (written bool, identity *managedPodIdentity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if proven, ok := m.identities[nodeUID]; ok {
		identity = &proven
	}
	return m.written, identity
}

// Reconcile runs one GarageNode pass and then keeps its observed status
// truthful, whatever branch the pass returned from.
func (r *GarageNodeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	memo := &garageNodeObservationMemo{}
	recorder := &garage.ObservationRecorder{}
	ctx = withGarageNodeObservationMemo(garage.WithObservationRecorder(ctx, recorder), memo)
	result, err := r.reconcileGarageNode(ctx, req)
	if refreshErr := r.refreshGarageNodeObservationAfterPass(ctx, req, memo); refreshErr != nil {
		logf.FromContext(ctx).Info("Refreshing observed GarageNode status failed; the next pass retries", "error", refreshErr.Error())
	}
	return result, err
}

func (r *GarageNodeReconciler) refreshGarageNodeObservationAfterPass(
	ctx context.Context,
	req ctrl.Request,
	memo *garageNodeObservationMemo,
) error {
	if written, _ := memo.state(""); written {
		return nil
	}
	node := &garagev1beta1.GarageNode{}
	if err := r.Get(ctx, req.NamespacedName, node); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !node.DeletionTimestamp.IsZero() && !controllerutil.ContainsFinalizer(node, garageNodeFinalizer) {
		return nil
	}
	cluster := &garagev1beta2.GarageCluster{}
	clusterNamespace := node.Namespace
	if node.Spec.ClusterRef.Namespace != "" {
		clusterNamespace = node.Spec.ClusterRef.Namespace
	}
	if node.Spec.ClusterRef.Name == "" {
		return nil
	}
	if err := r.Get(ctx, types.NamespacedName{Name: node.Spec.ClusterRef.Name, Namespace: clusterNamespace}, cluster); err != nil {
		return client.IgnoreNotFound(err)
	}
	return r.refreshGarageNodeObservationWithBudget(ctx, node, cluster, func() bool {
		return r.garageNodeObservationDue(node.UID)
	})
}

// refreshGarageNodeObservation updates inLayout, connected, lastSeen and
// observedPodUid from Garage evidence; see the package comment above. Every
// read is best-effort: a field whose evidence is unavailable keeps its value.
func (r *GarageNodeReconciler) refreshGarageNodeObservation(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
) error {
	return r.refreshGarageNodeObservationWithBudget(ctx, node, cluster, nil)
}

// refreshGarageNodeObservationWithBudget is refreshGarageNodeObservation with
// an optional limiter for its own Admin reads; nil means always allowed.
func (r *GarageNodeReconciler) refreshGarageNodeObservationWithBudget(
	ctx context.Context,
	node *garagev1beta1.GarageNode,
	cluster *garagev1beta2.GarageCluster,
	readsAllowed func() bool,
) error {
	if node == nil || cluster == nil {
		return nil
	}
	nodeID, err := node.ResolvedGarageNodeID()
	if err != nil || canonicalGarageNodeID(nodeID) == "" {
		return nil
	}
	nodeID = canonicalGarageNodeID(nodeID)
	log := logf.FromContext(ctx)
	memo := garageNodeObservationMemoFrom(ctx)
	var provenIdentity *managedPodIdentity
	if memo != nil {
		_, provenIdentity = memo.state(node.UID)
	}
	recorder := garageObservationRecorderFrom(ctx)
	layout, layoutAttempted := recorder.ClusterLayout()
	status, statusAttempted := recorder.ClusterStatus()

	// Exact Pod identity: reuse this pass's proof, else probe only when the
	// current owned Pod is not the one already proven (a new UID or none).
	observedPodUID, clearPodUID := "", false
	if node.Spec.External == nil {
		if provenIdentity == nil {
			pod, podErr := r.managedPodForNode(ctx, node, cluster)
			switch {
			case podErr == nil && string(pod.UID) != node.Status.ObservedPodUID:
				if identity, identityErr := r.discoverNodeIdentityDirect(ctx, node, cluster); identityErr != nil {
					log.V(1).Info("GarageNode observation: exact Pod identity unavailable", "error", identityErr)
				} else {
					provenIdentity = identity
				}
			case podErr != nil && !stderrors.Is(podErr, errManagedPodAbsent) && !apierrors.IsNotFound(podErr):
				log.V(1).Info("GarageNode observation: managed Pod lookup failed", "error", podErr)
			}
		}
		if provenIdentity != nil && provenIdentity.podUID != "" {
			if canonicalGarageNodeID(provenIdentity.nodeID) == nodeID {
				observedPodUID = string(provenIdentity.podUID)
			} else if string(provenIdentity.podUID) == node.Status.ObservedPodUID {
				// The Pod we had bound now serves another identity: fail closed.
				clearPodUID = true
			}
		}
	}

	needLayout, needStatus := !layoutAttempted, !statusAttempted
	if needLayout || needStatus {
		if readsAllowed != nil && observedPodUID == "" && !readsAllowed() {
			needLayout, needStatus = false, false
		}
	}
	if needLayout || needStatus {
		if garageClient, clientErr := r.lostSourceGarageClient(ctx, cluster); clientErr != nil {
			log.V(1).Info("GarageNode observation: no cluster Admin client", "error", clientErr)
		} else {
			if needLayout {
				if fetched, layoutErr := garageClient.GetClusterLayout(ctx); layoutErr != nil {
					log.V(1).Info("GarageNode observation: layout read failed", "error", layoutErr)
				} else {
					layout = fetched
				}
			}
			if needStatus {
				if fetched, statusErr := garageClient.GetClusterStatus(ctx); statusErr != nil {
					log.V(1).Info("GarageNode observation: cluster status read failed", "error", statusErr)
				} else {
					status = fetched
				}
			}
		}
	}

	var inLayout bool
	var layoutVersion int64
	if layout != nil {
		layoutVersion = int64(layout.Version)
		for i := range layout.Roles {
			if canonicalGarageNodeID(layout.Roles[i].ID) == nodeID {
				inLayout = true
				break
			}
		}
	}
	up := false
	if status != nil {
		for i := range status.Nodes {
			if canonicalGarageNodeID(status.Nodes[i].ID) == nodeID {
				up = status.Nodes[i].IsUp
				break
			}
		}
	}

	now := metav1.Now()
	heartbeatDue := up && (node.Status.LastSeen == nil || now.Sub(node.Status.LastSeen.Time) >= garageNodeObservationMinInterval)
	changed := (layout != nil && node.Status.InLayout != inLayout) ||
		(status != nil && (node.Status.Connected != up || heartbeatDue)) ||
		(observedPodUID != "" && node.Status.ObservedPodUID != observedPodUID) ||
		(clearPodUID && node.Status.ObservedPodUID != "")
	if !changed {
		return nil
	}
	apply := func() {
		if canonicalGarageNodeID(node.Status.NodeID) != "" && canonicalGarageNodeID(node.Status.NodeID) != nodeID {
			return // identity moved on concurrently; this evidence is for the old one
		}
		if layout != nil {
			node.Status.InLayout = inLayout
			if inLayout {
				node.Status.LayoutVersion = layoutVersion
			}
		}
		if status != nil {
			node.Status.Connected = up
			if up {
				seen := now
				node.Status.LastSeen = &seen
			}
		}
		if observedPodUID != "" {
			node.Status.ObservedPodUID = observedPodUID
		} else if clearPodUID {
			node.Status.ObservedPodUID = ""
		}
	}
	apply()
	log.V(1).Info("Refreshed observed GarageNode status",
		"nodeID", shortID(nodeID), "inLayout", node.Status.InLayout, "connected", node.Status.Connected,
		"observedPodUID", node.Status.ObservedPodUID)
	return UpdateStatusWithRetry(ctx, r.Client, node, apply)
}

func garageObservationRecorderFrom(ctx context.Context) *garage.ObservationRecorder {
	return garage.ObservationRecorderFrom(ctx)
}

// garageNodeObservationDue rate-limits the refresh's own Admin reads (not the
// reuse of responses the pass already fetched) for passes that requeue fast.
func (r *GarageNodeReconciler) garageNodeObservationDue(nodeUID types.UID) bool {
	now := time.Now()
	if last, ok := r.observationReads.Load(nodeUID); ok {
		if now.Sub(last.(time.Time)) < garageNodeObservationMinInterval {
			return false
		}
	}
	r.observationReads.Store(nodeUID, now)
	return true
}
