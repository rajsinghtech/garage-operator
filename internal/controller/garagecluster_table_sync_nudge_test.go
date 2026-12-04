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
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	nudgeNodeA = "aaaa000000000000000000000000000000000000000000000000000000000000"
	nudgeNodeB = "bbbb000000000000000000000000000000000000000000000000000000000000"
)

func nudgeWorkers(state string, queue uint64) []garage.WorkerInfo {
	q := queue
	return []garage.WorkerInfo{
		{Name: "object sync", State: garage.WorkerState{State: state}, QueueLength: &q},
		{Name: "version sync", State: garage.WorkerState{State: "idle"}},
		{Name: "Block resync worker #1", State: garage.WorkerState{State: "busy"}},
		{Name: "object Merkle", State: garage.WorkerState{State: "busy"}},
	}
}

// The state observed in the Multi-Cluster E2E flake on Garage v2.6.0: v2 is
// current and acknowledged by everyone, node A finished its last full sync at
// v1, and A's sync workers are idle, so nothing restarts the sync until the
// 10-minute anti-entropy timer.
func lostWakeupObservation() (*garage.LayoutHistoryResponse, *garage.ClusterStatus, *garage.ListWorkersResponse) {
	history := &garage.LayoutHistoryResponse{
		CurrentVersion: 2,
		MinAck:         2,
		Versions: []garage.LayoutVersion{
			{Version: 2, Status: garage.LayoutVersionStatusCurrent},
			{Version: 1, Status: garage.LayoutVersionStatusDraining},
		},
		UpdateTrackers: map[string]garage.NodeUpdateTrackers{
			nudgeNodeA: {Ack: 2, Sync: 1, SyncAck: 1},
			nudgeNodeB: {Ack: 2, Sync: 2, SyncAck: 1},
		},
	}
	status := &garage.ClusterStatus{LayoutVersion: 2, Nodes: []garage.NodeInfo{
		{ID: nudgeNodeA, IsUp: true}, {ID: nudgeNodeB, IsUp: true},
	}}
	workers := &garage.ListWorkersResponse{Success: map[string][]garage.WorkerInfo{
		nudgeNodeA: nudgeWorkers("idle", 0),
		nudgeNodeB: nudgeWorkers("idle", 0),
	}}
	return history, status, workers
}

func TestStalledTableSyncNodes_DetectsLostWakeup(t *testing.T) {
	h, s, w := lostWakeupObservation()
	if got := stalledTableSyncNodes(h, s, w); !reflect.DeepEqual(got, []string{nudgeNodeA}) {
		t.Fatalf("stalled = %v, want [%s]", got, nudgeNodeA)
	}
}

func TestStalledTableSyncNodes_LeavesLegitimateWaitsAlone(t *testing.T) {
	cases := map[string]func(*garage.LayoutHistoryResponse, *garage.ClusterStatus, *garage.ListWorkersResponse){
		"not every node acked current": func(h *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, _ *garage.ListWorkersResponse) {
			h.MinAck = 1
		},
		"lagging node is down": func(_ *garage.LayoutHistoryResponse, s *garage.ClusterStatus, _ *garage.ListWorkersResponse) {
			s.Nodes[0].IsUp = false
		},
		"sync worker busy": func(_ *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, w *garage.ListWorkersResponse) {
			w.Success[nudgeNodeA] = nudgeWorkers("busy", 0)
		},
		"sync worker has queued partitions": func(_ *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, w *garage.ListWorkersResponse) {
			w.Success[nudgeNodeA] = nudgeWorkers("idle", 12)
		},
		"sync worker throttled after an error": func(_ *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, w *garage.ListWorkersResponse) {
			w.Success[nudgeNodeA] = nudgeWorkers(garage.WorkerStateThrottled, 0)
		},
		"node did not report workers": func(_ *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, w *garage.ListWorkersResponse) {
			delete(w.Success, nudgeNodeA)
		},
		"no draining version": func(h *garage.LayoutHistoryResponse, _ *garage.ClusterStatus, _ *garage.ListWorkersResponse) {
			h.Versions = h.Versions[:1]
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h, s, w := lostWakeupObservation()
			mutate(h, s, w)
			if got := stalledTableSyncNodes(h, s, w); len(got) != 0 {
				t.Fatalf("stalled = %v, want none", got)
			}
		})
	}
}

func TestTableSyncNudger_GraceAndRateLimit(t *testing.T) {
	n := &tableSyncNudger{clusters: map[string]map[string]*tableSyncNudgeState{}}
	t0 := time.Unix(1_800_000_000, 0)
	stalled := []string{nudgeNodeA}
	if got := n.due("c", 2, stalled, t0); len(got) != 0 {
		t.Fatalf("nudged on first sight: %v", got)
	}
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace-time.Second)); len(got) != 0 {
		t.Fatalf("nudged inside grace: %v", got)
	}
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace)); !reflect.DeepEqual(got, stalled) {
		t.Fatalf("not nudged after grace: %v", got)
	}
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace+time.Minute)); len(got) != 0 {
		t.Fatalf("nudged again inside the rate limit: %v", got)
	}
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace+tableSyncNudgeInterval)); !reflect.DeepEqual(got, stalled) {
		t.Fatalf("not re-nudged after the rate limit: %v", got)
	}
	// Third nudge for the same node and version is refused (cap = 2).
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace+3*tableSyncNudgeInterval)); len(got) != 0 {
		t.Fatalf("nudged past the per-version cap: %v", got)
	}
	// A new current version restarts grace and the cap.
	if got := n.due("c", 3, stalled, t0.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("new version nudged without a fresh grace period: %v", got)
	}
	if got := n.due("c", 3, stalled, t0.Add(time.Hour+tableSyncStallGrace)); !reflect.DeepEqual(got, stalled) {
		t.Fatalf("new version not nudged after grace: %v", got)
	}
	// Another cluster's pass does not touch this one.
	n.due("other", 7, nil, t0.Add(2*time.Hour))
	if _, ok := n.clusters["c"]; !ok {
		t.Fatal("other cluster's pass dropped this cluster's state")
	}
}

// The repair makes the workers Busy for a pass, then the signature returns if
// the lagging table is one Tables does not cover. That flap must not reset the
// rate limit, or the operator would relaunch the repair every grace period.
func TestTableSyncNudger_FlapDoesNotResetRateLimit(t *testing.T) {
	n := &tableSyncNudger{clusters: map[string]map[string]*tableSyncNudgeState{}}
	t0 := time.Unix(1_800_000_000, 0)
	stalled := []string{nudgeNodeA}
	n.due("c", 2, stalled, t0)
	if got := n.due("c", 2, stalled, t0.Add(tableSyncStallGrace)); len(got) != 1 {
		t.Fatalf("first nudge missing: %v", got)
	}
	launches := 1
	// Simulate the default one-minute status cadence for an hour: after each
	// repair one pass sees Busy workers, then the signature is back.
	for i := 1; i <= 60; i++ {
		now := t0.Add(tableSyncStallGrace + time.Duration(i)*time.Minute)
		var s []string
		if i%3 != 1 {
			s = stalled
		}
		launches += len(n.due("c", 2, s, now))
	}
	if launches > tableSyncMaxNudgesPerVersion {
		t.Fatalf("%d repairs launched in an hour of flapping, want at most %d", launches, tableSyncMaxNudgesPerVersion)
	}
}

type recordingRepairLauncher struct{ calls [][2]string }

func (l *recordingRepairLauncher) LaunchRepair(_ context.Context, nodeID, repairType string) error {
	l.calls = append(l.calls, [2]string{nodeID, repairType})
	return nil
}

func TestNudgeStalledTableSync_LaunchesTablesRepairOnStalledNodeOnly(t *testing.T) {
	saved := defaultTableSyncNudger
	defaultTableSyncNudger = &tableSyncNudger{clusters: map[string]map[string]*tableSyncNudgeState{}}
	defer func() { defaultTableSyncNudger = saved }()

	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns", UID: "uid-1"}}
	recorder := record.NewFakeRecorder(4)
	r := &GarageClusterReconciler{EventRecorder: recorder}
	launcher := &recordingRepairLauncher{}
	h, s, w := lostWakeupObservation()
	t0 := time.Unix(1_800_000_000, 0)

	r.nudgeStalledTableSync(context.Background(), cluster, launcher, h, s, w, t0)
	if len(launcher.calls) != 0 {
		t.Fatalf("repair launched before the grace period: %v", launcher.calls)
	}
	r.nudgeStalledTableSync(context.Background(), cluster, launcher, h, s, w, t0.Add(tableSyncStallGrace))
	want := [][2]string{{nudgeNodeA, garagev1beta1.RepairTypeTables}}
	if !reflect.DeepEqual(launcher.calls, want) {
		t.Fatalf("repair calls = %v, want %v", launcher.calls, want)
	}
	select {
	case ev := <-recorder.Events:
		if want := "Normal " + eventReasonTableSyncNudged; len(ev) < len(want) || ev[:len(want)] != want {
			t.Fatalf("event = %q", ev)
		}
	default:
		t.Fatal("no event recorded for the nudge")
	}
}
