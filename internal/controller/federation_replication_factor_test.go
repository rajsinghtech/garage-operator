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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// rfLayout builds a committed layout whose storage roles hold 256*factor
// partition slots in total, as Garage reports it (storedPartitions per role).
func rfLayout(version uint64, factor, nodes int, prefix string) *garage.ClusterLayout {
	l := &garage.ClusterLayout{Version: version}
	total := uint64(garagePartitionCount * factor)
	for i := 0; i < nodes; i++ {
		capacity := uint64(1 << 30)
		share := total / uint64(nodes)
		if i == 0 {
			share += total % uint64(nodes)
		}
		l.Roles = append(l.Roles, garage.LayoutNodeRole{
			ID: strings.Repeat(prefix, 63) + string(rune('0'+i)), Zone: "z", Capacity: &capacity, StoredPartitions: &share,
		})
	}
	// A gateway role carries no partitions and must not affect the result.
	zero := uint64(0)
	l.Roles = append(l.Roles, garage.LayoutNodeRole{ID: strings.Repeat(prefix, 63) + "g", Zone: "z", StoredPartitions: &zero})
	return l
}

func TestLayoutReplicationFactor(t *testing.T) {
	for _, factor := range []int{1, 2, 3, 5} {
		if got, ok := layoutReplicationFactor(rfLayout(4, factor, 5, "a")); !ok || got != factor {
			t.Fatalf("factor %d derived as %d (ok=%v)", factor, got, ok)
		}
	}
	if _, ok := layoutReplicationFactor(rfLayout(0, 3, 3, "a")); ok {
		t.Fatal("uncommitted layout reported a factor")
	}
	missing := rfLayout(2, 3, 3, "a")
	missing.Roles[1].StoredPartitions = nil
	if _, ok := layoutReplicationFactor(missing); ok {
		t.Fatal("layout with a storage role lacking storedPartitions reported a factor")
	}
}

func TestRequireMatchingFederatedReplicationFactor(t *testing.T) {
	cluster := &garagev1beta2.GarageCluster{Spec: garagev1beta2.GarageClusterSpec{
		Replication: &garagev1beta2.ReplicationConfig{Factor: 3},
	}}
	if err := requireMatchingFederatedReplicationFactor(cluster, rfLayout(3, 3, 3, "a"), rfLayout(5, 3, 4, "b")); err != nil {
		t.Fatalf("equal factors refused: %v", err)
	}
	err := requireMatchingFederatedReplicationFactor(cluster, rfLayout(3, 3, 3, "a"), rfLayout(5, 2, 4, "b"))
	if err == nil || !strings.Contains(err.Error(), "replication factor 2 but this site uses 3") {
		t.Fatalf("mismatched committed layouts accepted: %v", err)
	}
	// A joining site (v0) is compared through spec.replication.factor.
	err = requireMatchingFederatedReplicationFactor(cluster, &garage.ClusterLayout{}, rfLayout(5, 2, 4, "b"))
	if err == nil || !strings.Contains(err.Error(), "spec.replication.factor") {
		t.Fatalf("joining site with mismatched spec factor accepted: %v", err)
	}
	// Unknowns proceed as before.
	if err := requireMatchingFederatedReplicationFactor(cluster, rfLayout(3, 3, 3, "a"), nil); err != nil {
		t.Fatalf("unreadable remote layout refused: %v", err)
	}
	migrating := cluster.DeepCopy()
	migrating.Status.FactorMigration = &garagev1beta2.FactorMigrationStatus{}
	if err := requireMatchingFederatedReplicationFactor(migrating, &garage.ClusterLayout{}, rfLayout(5, 2, 4, "b")); err != nil {
		t.Fatalf("v0 site mid factor-migration refused on spec factor: %v", err)
	}
}

// Regression: before the guard, addRemoteNodesToLayoutLocked staged and
// applied the remote site's roles into a layout with a different replication
// factor, which Garage on the remote side then discards
// (src/rpc/layout/manager.rs:300-308).
func TestAddRemoteNodesToLayoutRefusesReplicationFactorMismatch(t *testing.T) {
	var writes atomic.Int32
	serve := func(layout *garage.ClusterLayout) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch req.URL.Path {
			case "/v2/GetClusterLayout":
				_ = json.NewEncoder(w).Encode(layout)
			case "/v2/UpdateClusterLayout", "/v2/ApplyClusterLayout":
				writes.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
	}
	local := serve(rfLayout(3, 3, 3, "a"))
	defer local.Close()
	remote := serve(rfLayout(5, 2, 2, "b"))
	defer remote.Close()

	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "site-a", Namespace: "ns", UID: "uid-a"},
		Spec:       garagev1beta2.GarageClusterSpec{Replication: &garagev1beta2.ReplicationConfig{Factor: 3}},
	}
	recorder := record.NewFakeRecorder(2)
	kube := fake.NewClientBuilder().WithScheme(federatedBootstrapScheme(t)).WithObjects(cluster).Build()
	r := &GarageClusterReconciler{Client: kube, EventRecorder: recorder}
	remoteCapacity := uint64(1 << 30)
	remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
		ID: strings.Repeat("b", 63) + "0", IsUp: true,
		Role: &garage.NodeAssignedRole{Zone: "remote", Capacity: &remoteCapacity, Tags: []string{"cluster-uid:uid-b"}},
	}}}
	err := r.addRemoteNodesToLayoutLocked(context.Background(), cluster,
		garage.NewClient(local.URL, "t"), garage.NewClient(remote.URL, "t"),
		remoteStatus, &garage.ClusterStatus{}, garagev1beta2.RemoteClusterConfig{Name: "site-b", Zone: "remote"})
	if err == nil || !strings.Contains(err.Error(), "replication factor 2 but this site uses 3") {
		t.Fatalf("import with mismatched replication factor not refused: %v", err)
	}
	if writes.Load() != 0 {
		t.Fatalf("%d layout writes issued despite the mismatch", writes.Load())
	}
	select {
	case ev := <-recorder.Events:
		if !strings.Contains(ev, eventReasonFederationReplicationFactorMismatch) {
			t.Fatalf("unexpected event %q", ev)
		}
	default:
		t.Fatal("no warning event for the refused import")
	}
}
