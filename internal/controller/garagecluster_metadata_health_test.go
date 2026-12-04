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
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Node IDs are full 64-hex Garage IDs, as ListWorkers?node=* keys them.
const (
	metaNodeA = "1a2b3c4d5e6f70811a2b3c4d5e6f70811a2b3c4d5e6f70811a2b3c4d5e6f7081"
	metaNodeB = "2b3c4d5e6f7081922b3c4d5e6f7081922b3c4d5e6f7081922b3c4d5e6f708192"
	metaNodeC = "3c4d5e6f708192a33c4d5e6f708192a33c4d5e6f708192a33c4d5e6f708192a3"
	metaGW    = "4d5e6f708192a3b44d5e6f708192a3b44d5e6f708192a3b44d5e6f708192a3b4"

	// The exact text Garage v2.6.0 produces for a corrupt Sqlite DB:
	// util::Error::Db "DB error: " (src/util/error.rs:30-31) around
	// db::DbError "database error: " (src/db/lib.rs:48-50) around
	// "Sqlite: " + rusqlite's SQLITE_CORRUPT text (src/db/sqlite_adapter.rs:35-39).
	sqliteCorruptDBError = "DB error: database error: Sqlite: database disk image is malformed"
)

// workerJSON renders one entry of Garage's LocalListWorkersResponse
// (WorkerInfoResp, src/api/admin/api.rs:1386-1400; filled in
// src/api/admin/worker.rs:94-116). state is the serialized WorkerStateResp.
func workerJSON(id int, name, state string, errors, consecutive int, lastError string, secsAgo int, queue *int) string {
	last := "null"
	if lastError != "" {
		b, _ := json.Marshal(lastError)
		last = fmt.Sprintf(`{"message":%s,"secsAgo":%d}`, b, secsAgo)
	}
	q := "null"
	if queue != nil {
		q = fmt.Sprint(*queue)
	}
	return fmt.Sprintf(`{"id":%d,"name":%q,"state":%s,"errors":%d,"consecutiveErrors":%d,"lastError":%s,`+
		`"tranquility":null,"progress":null,"queueLength":%s,"persistentErrors":null,"freeform":[]}`,
		id, name, state, errors, consecutive, last, q)
}

func healthyNodeWorkersJSON(remoteDBErrorPeer string) string {
	zero := 0
	// A healthy peer of the corrupt node: its object sync logged
	// "Sync error with <peer>: Remote error: DB error: ..." but still reached
	// quorum (src/table/sync.rs:136-148), so the worker did not fail. Its
	// block_ref sync once failed with a quorum error that only wraps the
	// peer's DB error and has since recovered (consecutiveErrors 0).
	quorumRemote := fmt.Sprintf(`Could not reach quorum of 2 (sets=Some(1)). 1 of 3 request succeeded, others returned errors: [%q, %q]`,
		remoteDBErrorPeer[:16]+"…: Remote error: "+sqliteCorruptDBError,
		"deadbeef…: Network error: Not connected: deadbeef")
	return "[" + strings.Join([]string{
		workerJSON(1, "object sync", `"idle"`, 0, 0, "", 0, &zero),
		workerJSON(2, "block_ref sync", `"idle"`, 4, 0, quorumRemote, 300, &zero),
		workerJSON(3, "object Merkle", `"idle"`, 0, 0, "", 0, nil),
		workerJSON(4, "Block resync worker #1", `"idle"`, 0, 0, "", 0, &zero),
		workerJSON(5, metadataSnapshotWorkerName, `"idle"`, 0, 0, "", 0, nil),
	}, ",") + "]"
}

// corruptNodeWorkersJSON is the #604 node: its Metadata snapshot worker has
// failed 5511 times in a row (it never advances next_snapshot on failure,
// src/model/snapshot.rs:124-137) and its own table sync fails with a quorum
// error whose entries are its local DB failures.
func corruptNodeWorkersJSON() string {
	queue := 128
	quorumLocal := fmt.Sprintf(`Could not reach quorum of 2 (sets=Some(1)). 1 of 3 request succeeded, others returned errors: [%q, %q]`,
		metaNodeB[:16]+"…: "+sqliteCorruptDBError, metaNodeC[:16]+"…: "+sqliteCorruptDBError)
	return "[" + strings.Join([]string{
		workerJSON(11, "object sync", `{"throttled":{"durationSecs":57.665}}`, 812, 812, quorumLocal, 20, &queue),
		workerJSON(12, "object Merkle", `"idle"`, 0, 0, "", 0, nil),
		workerJSON(13, "Block resync worker #1", `"busy"`, 0, 0, "", 0, &queue),
		workerJSON(14, metadataSnapshotWorkerName, `{"throttled":{"durationSecs":57.665}}`, 5511, 5511, sqliteCorruptDBError, 31, nil),
	}, ",") + "]"
}

func listWorkersFixture(t *testing.T, body string) *garage.ListWorkersResponse {
	t.Helper()
	client := newResyncStatusAdmin(t, body, "")
	workers, err := client.ListWorkers(context.Background(), "*", false, false)
	if err != nil {
		t.Fatalf("ListWorkers: %v", err)
	}
	return workers
}

func metadataHealthCluster() *garagev1beta2.GarageCluster {
	return &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "garage", Generation: 3},
		Spec: garagev1beta2.GarageClusterSpec{
			Storage:     &garagev1beta2.StorageSpec{Replicas: 3},
			Replication: &garagev1beta2.ReplicationConfig{Factor: 3},
		},
		Status: garagev1beta2.GarageClusterStatus{Conditions: []metav1.Condition{{
			Type: PhaseReady, Status: metav1.ConditionTrue, Reason: "ClusterReady", Message: "All replicas are ready",
		}}},
	}
}

func metadataClusterStatus() *garage.ClusterStatus {
	return &garage.ClusterStatus{Nodes: []garage.NodeInfo{
		{ID: metaNodeA, Hostname: ptr.To("garage-0"), IsUp: true},
		{ID: metaNodeB, Hostname: ptr.To("garage-1"), IsUp: true},
		{ID: metaNodeC, Hostname: ptr.To("garage-2"), IsUp: true},
	}}
}

// #604: one node's Sqlite DB is corrupt. Before the fix nothing in the
// GarageCluster status changed. MetadataHealthy must name that node, a
// Warning event must fire once, and Ready must stay untouched.
func TestMetadataHealthy_CorruptSqliteNodeIsSurfaced(t *testing.T) {
	t.Parallel()
	body := `{"success":{` +
		fmt.Sprintf("%q:%s,", metaNodeA, healthyNodeWorkersJSON(metaNodeC)) +
		fmt.Sprintf("%q:%s,", metaNodeB, healthyNodeWorkersJSON(metaNodeC)) +
		fmt.Sprintf("%q:%s", metaNodeC, corruptNodeWorkersJSON()) +
		`},"error":{}}`
	cluster := metadataHealthCluster()
	status := metadataClusterStatus()
	rec := record.NewFakeRecorder(10)

	// Same data path as the status pass: observeBlockResyncStatus's
	// ListWorkers("*") answer feeds the condition.
	workers, _ := observeBlockResyncStatus(context.Background(), newResyncStatusAdmin(t, body, ""),
		&cluster.Status, time.Now(), nil, false)
	if workers == nil {
		t.Fatal("observeBlockResyncStatus returned no workers")
	}
	applyMetadataHealthCondition(rec, cluster, workers, status, nil)

	cond := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != reasonMetadataDBErrors {
		t.Fatalf("MetadataHealthy = %#v, want False/%s", cond, reasonMetadataDBErrors)
	}
	for _, want := range []string{"on 1 node;", "garage-2 (" + metaNodeC[:16], metadataSnapshotWorkerName, "object sync",
		sqliteCorruptDBError} {
		if !strings.Contains(cond.Message, want) {
			t.Errorf("message %q does not contain %q", cond.Message, want)
		}
	}
	for _, healthy := range []string{"garage-0", "garage-1"} {
		if strings.Contains(cond.Message, healthy) {
			t.Errorf("message %q blames healthy peer %s, which only saw the remote error", cond.Message, healthy)
		}
	}
	if strings.Contains(cond.Message, "5511") || strings.Contains(cond.Message, "secs") {
		t.Errorf("message %q carries a counter; it must stay stable across passes", cond.Message)
	}
	ready := meta.FindStatusCondition(cluster.Status.Conditions, PhaseReady)
	if ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("Ready = %#v; MetadataHealthy must not gate Ready (#474 D8 precedent)", ready)
	}
	events := drainEvents(rec)
	if len(events) != 1 || !strings.HasPrefix(events[0], "Warning "+eventReasonMetadataUnhealthy+" ") {
		t.Fatalf("events = %q, want one Warning %s", events, eventReasonMetadataUnhealthy)
	}

	// Next pass: counters moved on (5512 failures, new secsAgo), the message
	// must not, so status is not rewritten and no new event is emitted.
	body2 := strings.ReplaceAll(strings.ReplaceAll(body, "5511", "5512"), `"secsAgo":31`, `"secsAgo":3`)
	before := *cond
	applyMetadataHealthCondition(rec, cluster, listWorkersFixture(t, body2), status, nil)
	after := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if after.Message != before.Message || after.Status != before.Status {
		t.Fatalf("condition changed between identical failures: %q -> %q", before.Message, after.Message)
	}
	if events := drainEvents(rec); len(events) != 0 {
		t.Fatalf("repeat failure emitted events %q", events)
	}

	// The DB is restored from a snapshot and the workers succeed again
	// (consecutiveErrors resets on success, src/util/background/worker.rs:186-190;
	// lastError is kept).
	recovered := `{"success":{` +
		fmt.Sprintf("%q:%s,", metaNodeA, healthyNodeWorkersJSON(metaNodeC)) +
		fmt.Sprintf("%q:%s,", metaNodeB, healthyNodeWorkersJSON(metaNodeC)) +
		fmt.Sprintf("%q:[%s]", metaNodeC, workerJSON(14, metadataSnapshotWorkerName, `"idle"`, 5511, 0, sqliteCorruptDBError, 600, nil)) +
		`},"error":{}}`
	applyMetadataHealthCondition(rec, cluster, listWorkersFixture(t, recovered), status, nil)
	cond = meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if cond.Status != metav1.ConditionTrue || cond.Reason != reasonMetadataHealthy {
		t.Fatalf("after recovery MetadataHealthy = %s/%s, want True/%s", cond.Status, cond.Reason, reasonMetadataHealthy)
	}
	events = drainEvents(rec)
	if len(events) != 1 || !strings.HasPrefix(events[0], "Normal "+eventReasonMetadataRecovered+" ") {
		t.Fatalf("recovery events = %q, want one Normal %s", events, eventReasonMetadataRecovered)
	}
}

func TestFailingMetadataWorker_Classification(t *testing.T) {
	t.Parallel()
	remoteOnlyQuorum := `Could not reach quorum of 2 (sets=Some(1)). 1 of 3 request succeeded, others returned errors: ["3c4d5e6f708192a3…: Remote error: ` +
		sqliteCorruptDBError + `", "2b3c…: Remote error (Internal error): DB error: database error: LMDB: MDB_CORRUPTED"]`
	cases := []struct {
		name        string
		worker      garage.WorkerInfo
		wantFailing bool
		wantDB      bool
	}{
		{"corrupt snapshot at threshold", workerInfo(metadataSnapshotWorkerName, metadataDBErrorThreshold, sqliteCorruptDBError), true, true},
		{"db error below threshold (short lock burst)", workerInfo("object sync", metadataDBErrorThreshold-1,
			"DB error: database error: Sqlite: database is locked"), false, false},
		{"lmdb corruption in local merkle", workerInfo("object Merkle", 40, "DB error: database error: LMDB: MDB_CORRUPTED: Located page was wrong type"), true, true},
		{"fjall error in block resync", workerInfo("Block resync worker #1", 15, "DB error: database error: fjall: Io(Custom { kind: Other })"), true, true},
		{"peer's DB error only (healthy node)", workerInfo("block_ref sync", 500, remoteOnlyQuorum), false, false},
		{"peer down quorum error on sync", workerInfo("object sync", 500,
			"Could not reach quorum of 2 (sets=Some(1)). 1 of 3 request succeeded, others returned errors: [\"aa…: Timeout\"]"), false, false},
		{"recovered worker keeps lastError", workerInfo(metadataSnapshotWorkerName, 0, sqliteCorruptDBError), false, false},
		{"manual snapshot holds the lock", workerInfo(metadataSnapshotWorkerName, metadataWorkerErrorThreshold-1,
			"Cannot acquire lock, another snapshot might be in progress"), false, false},
		{"snapshot dir out of space", workerInfo(metadataSnapshotWorkerName, metadataWorkerErrorThreshold,
			"IO error: No space left on device (os error 28)"), true, false},
		{"non-db errors on a remote-talking worker never count", workerInfo("object GC", 1000, "Network error: Not connected"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, failing := failingMetadataWorker(&tc.worker)
			if failing != tc.wantFailing || got.dbError != tc.wantDB {
				t.Fatalf("failing=%v db=%v, want failing=%v db=%v (excerpt %q)", failing, got.dbError, tc.wantFailing, tc.wantDB, got.excerpt)
			}
		})
	}
}

func workerInfo(name string, consecutive uint64, lastError string) garage.WorkerInfo {
	w := garage.WorkerInfo{Name: name, Errors: consecutive + 3, ConsecutiveErrors: consecutive}
	if lastError != "" {
		w.LastError = &garage.WorkerLastError{Message: lastError, SecsAgo: 5}
	}
	return w
}

func TestLocalDBErrorExcerpt_CutsQuorumListItem(t *testing.T) {
	t.Parallel()
	msg := `Could not reach quorum of 2 (sets=Some(1)). 1 of 3 request succeeded, others returned errors: ["aa…: Remote error: DB error: database error: Sqlite: x", "bb…: ` +
		sqliteCorruptDBError + `"]`
	got, ok := localDBErrorExcerpt(msg)
	if !ok || got != sqliteCorruptDBError {
		t.Fatalf("excerpt = %q, %v; want %q", got, ok, sqliteCorruptDBError)
	}
}

func TestMetadataHealthy_WorkerErrorsReasonAndManyNodes(t *testing.T) {
	t.Parallel()
	cluster := metadataHealthCluster()
	workers := &garage.ListWorkersResponse{Success: map[string][]garage.WorkerInfo{}}
	for i := 0; i < maxReportedMetadataNodes+2; i++ {
		id := fmt.Sprintf("%064x", i+1)
		workers.Success[id] = []garage.WorkerInfo{workerInfo(metadataSnapshotWorkerName, 25, "IO error: No space left on device (os error 28)")}
	}
	applyMetadataHealthCondition(nil, cluster, workers, nil, nil)
	cond := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if cond.Status != metav1.ConditionFalse || cond.Reason != reasonMetadataWorkerErrors {
		t.Fatalf("MetadataHealthy = %s/%s, want False/%s", cond.Status, cond.Reason, reasonMetadataWorkerErrors)
	}
	if !strings.Contains(cond.Message, "on 7 nodes") || !strings.Contains(cond.Message, "and 2 more") {
		t.Fatalf("message %q does not bound the node list", cond.Message)
	}
}

func TestMetadataHealthy_NotObservedAndSilentNodes(t *testing.T) {
	t.Parallel()
	healthy := []garage.WorkerInfo{workerInfo("object sync", 0, "")}

	// Never observed: Unknown.
	cluster := metadataHealthCluster()
	applyMetadataHealthCondition(nil, cluster, nil, nil, nil)
	if c := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy); c.Status != metav1.ConditionUnknown || c.Reason != reasonMetadataNotObserved {
		t.Fatalf("unobserved = %s/%s, want Unknown/%s", c.Status, c.Reason, reasonMetadataNotObserved)
	}

	// A storage node that did not answer: Unknown, not True.
	applyMetadataHealthCondition(nil, cluster, &garage.ListWorkersResponse{
		Success: map[string][]garage.WorkerInfo{metaNodeA: healthy},
		Error:   map[string]string{metaNodeB: "Timeout"},
	}, nil, nil)
	c := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if c.Status != metav1.ConditionUnknown || !strings.Contains(c.Message, metaNodeB[:16]) {
		t.Fatalf("silent storage node = %s %q, want Unknown naming it", c.Status, c.Message)
	}

	// A silent capacityless gateway is tolerated, like the resync counts.
	applyMetadataHealthCondition(nil, cluster, &garage.ListWorkersResponse{
		Success: map[string][]garage.WorkerInfo{metaNodeA: healthy},
		Error:   map[string]string{metaGW: "Timeout"},
	}, nil, map[string]struct{}{metaGW: {}})
	if c := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy); c.Status != metav1.ConditionTrue {
		t.Fatalf("silent gateway = %s, want True", c.Status)
	}

	// An observed failure is not downgraded to Unknown by a pass that could
	// not read ListWorkers (Admin backoff), so it neither flaps nor re-emits.
	rec := record.NewFakeRecorder(10)
	failing := &garage.ListWorkersResponse{Success: map[string][]garage.WorkerInfo{
		metaNodeC: {workerInfo(metadataSnapshotWorkerName, 5511, sqliteCorruptDBError)},
	}}
	applyMetadataHealthCondition(rec, cluster, failing, nil, nil)
	applyMetadataHealthCondition(rec, cluster, nil, nil, nil)
	applyMetadataHealthCondition(rec, cluster, &garage.ListWorkersResponse{
		Success: map[string][]garage.WorkerInfo{metaNodeA: healthy}, Error: map[string]string{metaNodeC: "Timeout"},
	}, nil, nil)
	applyMetadataHealthCondition(rec, cluster, failing, nil, nil)
	if c := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionMetadataHealthy); c.Status != metav1.ConditionFalse {
		t.Fatalf("after unobserved passes = %s, want False kept", c.Status)
	}
	if events := drainEvents(rec); len(events) != 1 {
		t.Fatalf("events = %q, want exactly one Warning", events)
	}
}

func TestMetadataHealthy_OnlyStorageOwners(t *testing.T) {
	t.Parallel()
	failing := &garage.ListWorkersResponse{Success: map[string][]garage.WorkerInfo{
		metaNodeC: {workerInfo(metadataSnapshotWorkerName, 5511, sqliteCorruptDBError)},
	}}
	stale := metav1.Condition{Type: garagev1beta1.ConditionMetadataHealthy, Status: metav1.ConditionFalse, Reason: reasonMetadataDBErrors}

	gateway := &garagev1beta2.GarageCluster{Spec: garagev1beta2.GarageClusterSpec{
		Gateway:   &garagev1beta2.GatewaySpec{Replicas: 1},
		ConnectTo: &garagev1beta2.ConnectToConfig{BootstrapPeers: []string{testBootstrapPeer}},
	}}
	gateway.Status.Conditions = []metav1.Condition{stale}
	rec := record.NewFakeRecorder(10)
	applyMetadataHealthCondition(rec, gateway, failing, nil, nil)
	if c := meta.FindStatusCondition(gateway.Status.Conditions, garagev1beta1.ConditionMetadataHealthy); c != nil {
		t.Fatalf("connectTo gateway kept MetadataHealthy %#v; the storage owner reports it", c)
	}
	if events := drainEvents(rec); len(events) != 0 {
		t.Fatalf("connectTo gateway emitted %q", events)
	}
}

// The status pass sets the condition: a storage cluster with no Admin
// access yet reports Unknown/NotObserved instead of omitting it.
func TestGarageClusterStatusPassSetsMetadataHealthy(t *testing.T) {
	scheme := garageClusterStatusTestScheme(t)
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("add client-go scheme: %v", err)
	}
	cluster := newZeroReplicaGarageCluster("metadata-healthy-wiring")
	cluster.Spec.Storage = &garagev1beta2.StorageSpec{Replicas: 1}
	base := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&garagev1beta2.GarageCluster{}).
		WithObjects(cluster).
		Build()
	current := &garagev1beta2.GarageCluster{}
	if err := base.Get(context.Background(), client.ObjectKeyFromObject(cluster), current); err != nil {
		t.Fatalf("get cluster: %v", err)
	}
	if _, err := (&GarageClusterReconciler{Client: base, Scheme: scheme}).updateStatusFromCluster(context.Background(), current); err != nil {
		t.Fatalf("updateStatusFromCluster: %v", err)
	}
	updated := &garagev1beta2.GarageCluster{}
	if err := base.Get(context.Background(), client.ObjectKeyFromObject(cluster), updated); err != nil {
		t.Fatalf("get updated cluster: %v", err)
	}
	c := meta.FindStatusCondition(updated.Status.Conditions, garagev1beta1.ConditionMetadataHealthy)
	if c == nil || c.Status != metav1.ConditionUnknown || c.Reason != reasonMetadataNotObserved {
		t.Fatalf("MetadataHealthy = %#v, want Unknown/%s from the status pass (phase %s, conditions %+v)", c, reasonMetadataNotObserved, updated.Status.Phase, updated.Status.Conditions)
	}
}
