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
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func TestDeferredResyncWorkerBlocksBarrierAndCountsQueue(t *testing.T) {
	nodeID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	capBytes := uint64(1 << 30)
	history := &garage.LayoutHistoryResponse{CurrentVersion: 2}
	layout := &garage.ClusterLayout{
		Version: 2,
		Roles:   []garage.LayoutNodeRole{{ID: nodeID, Zone: "z1", Capacity: &capBytes}},
	}
	status := &garage.ClusterStatus{
		LayoutVersion: 2,
		Nodes: []garage.NodeInfo{{
			ID:   nodeID,
			IsUp: true,
			Role: &garage.NodeAssignedRole{Zone: "z1", Capacity: &capBytes},
		}},
	}

	makeWorkers := func(deferredState string, deferredQueue uint64) *garage.ListWorkersResponse {
		return &garage.ListWorkersResponse{
			Success: map[string][]garage.WorkerInfo{
				nodeID: {
					{ID: 1, Name: "Block resync worker #1", State: garage.WorkerState{State: "idle"}, QueueLength: ptr.To(uint64(0)), PersistentErrors: ptr.To(uint64(0))},
					{ID: 2, Name: "Block resync worker #2", State: garage.WorkerState{State: "idle"}, QueueLength: ptr.To(uint64(0)), PersistentErrors: ptr.To(uint64(0))},
					{ID: 3, Name: blockResyncDeferredWorkerName, State: garage.WorkerState{State: deferredState}, QueueLength: ptr.To(deferredQueue)},
					{ID: 4, Name: blockRepairWorkerName, State: garage.WorkerState{State: "done"}},
				},
			},
		}
	}

	// 1. Deferred worker still holds 5 buffered hashes after Block repair worker is Done.
	workersPending := makeWorkers("idle", 5)
	obs, err := blockResyncObservationFromResponses(history, layout, status, workersPending)
	if err != nil {
		t.Fatalf("blockResyncObservationFromResponses: %v", err)
	}
	if obs.QueueLength != 5 {
		t.Fatalf("observation QueueLength = %d, want 5 (deferred worker queue)", obs.QueueLength)
	}
	if got := resyncQueueLength(workersPending); got != 5 {
		t.Fatalf("resyncQueueLength = %d, want 5", got)
	}

	now := time.Date(2026, 12, 17, 22, 0, 0, 0, time.UTC)
	quietSince := metav1.NewTime(now.Add(-10 * time.Minute))
	proof := &blockResyncProof{
		LayoutVersion:        2,
		VerificationNodeIDs:  []string{nodeID},
		RepairBaselines:      map[string]uint64{nodeID: 3},
		RepairWorkerIDs:      map[string]uint64{nodeID: 4},
		ResyncErrorBaselines: map[string]uint64{nodeID + "/1": 0, nodeID + "/2": 0},
		QuietSince:           &quietSince,
	}
	proof.TargetHash = storageDrainProofTargetHash(proof)

	decision := evaluateBlockResyncProgress(proof, obs, now, 5*time.Minute, false)
	if decision.Ready {
		t.Fatalf("expected barrier NOT ready while deferred worker has 5 queued hashes; message=%q", decision.Message)
	}

	// 2. Deferred worker is busy flushing even with queueLength=0.
	obsBusy, err := blockResyncObservationFromResponses(history, layout, status, makeWorkers("busy", 0))
	if err != nil {
		t.Fatalf("blockResyncObservationFromResponses (busy): %v", err)
	}
	decisionBusy := evaluateBlockResyncProgress(proof, obsBusy, now, 5*time.Minute, false)
	if decisionBusy.Ready {
		t.Fatalf("expected barrier NOT ready while deferred worker is busy; message=%q", decisionBusy.Message)
	}

	// 3. Once deferred worker is idle with queueLength=0, barrier becomes Ready.
	obsIdle, err := blockResyncObservationFromResponses(history, layout, status, makeWorkers("idle", 0))
	if err != nil {
		t.Fatalf("blockResyncObservationFromResponses (idle): %v", err)
	}
	if obsIdle.QueueLength != 0 {
		t.Fatalf("observation QueueLength = %d, want 0", obsIdle.QueueLength)
	}
	decisionReady := evaluateBlockResyncProgress(proof, obsIdle, now, 5*time.Minute, false)
	if !decisionReady.Ready {
		t.Fatalf("expected barrier Ready once deferred worker is idle and empty; message=%q", decisionReady.Message)
	}
}

func TestDeferredResyncWorkerBlocksRedundancySettlingAndProgress(t *testing.T) {
	nodeID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	workers := []garage.WorkerInfo{
		{ID: 1, Name: "Block resync worker #1", State: garage.WorkerState{State: "idle"}, QueueLength: ptr.To(uint64(2)), PersistentErrors: ptr.To(uint64(0))},
		{ID: 2, Name: blockResyncDeferredWorkerName, State: garage.WorkerState{State: "idle"}, QueueLength: ptr.To(uint64(4))},
	}
	obs := redundancyObservation{
		StorageNodeIDs:   []string{nodeID},
		OwnedNodeIDs:     []string{nodeID},
		WorkersOK:        map[string]bool{nodeID: true},
		BlockErrorsOK:    map[string]bool{nodeID: true},
		BlockErrorCounts: map[string]int64{nodeID: 0},
		Workers:          map[string][]garage.WorkerInfo{nodeID: workers},
	}
	progress := redundancyProgressNodes(nil, obs, nil)
	if len(progress) != 1 {
		t.Fatalf("progress len = %d, want 1", len(progress))
	}
	if progress[0].ResyncQueueLength == nil || *progress[0].ResyncQueueLength != 6 {
		t.Fatalf("ResyncQueueLength = %v, want 6 (2 + 4 deferred)", progress[0].ResyncQueueLength)
	}
	if progress[0].ResyncIdle == nil || *progress[0].ResyncIdle {
		t.Fatalf("ResyncIdle = %v, want false while deferred worker has 4 items", progress[0].ResyncIdle)
	}

	now := time.Date(2026, 12, 17, 22, 0, 0, 0, time.UTC)
	quietSince := metav1.NewTime(now.Add(-10 * time.Minute))
	step := &redundancyStep{
		in:  redundancyInput{QuietPeriod: 5 * time.Minute, Now: now},
		obs: obs,
		now: metav1.NewTime(now),
		next: &garagev1beta2.RedundancyStatus{
			Verification: &garagev1beta2.RedundancyVerificationStatus{
				Phase: garagev1beta2.RedundancyPhaseSettling,
				Evidence: &garagev1beta2.RedundancyProofEvidence{
					QuietSince:           &quietSince,
					ResyncErrorBaselines: map[string]uint64{redundancyWorkerKey(nodeID, 1): 0},
				},
			},
		},
	}
	cond := step.finish()
	if step.next.Verification.Phase == garagev1beta2.RedundancyPhaseVerified {
		t.Fatalf("expected redundancy to stay Settling while deferred worker has queued items; cond=%+v", cond)
	}
}

func TestGarageKeyInitialImportAppliesExpiryAndPermissions(t *testing.T) {
	expires := metav1.NewTime(time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC))
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	if err := garagev1beta1.AddToScheme(scheme); err != nil {
		t.Fatalf("add v1beta1 scheme: %v", err)
	}
	if err := garagev1beta2.AddToScheme(scheme); err != nil {
		t.Fatalf("add v1beta2 scheme: %v", err)
	}

	runCase := func(t *testing.T, importSpec *garagev1beta1.ImportKeyConfig) {
		t.Helper()
		var updateCalls []garage.UpdateKeyRequestBody
		var importedID string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v2/GetKeyInfo":
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":"NoSuchAccessKey","message":"not found"}`))
			case "/v2/ImportKey":
				var req garage.ImportKeyRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode ImportKey: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				importedID = req.AccessKeyID
				_ = json.NewEncoder(w).Encode(garage.Key{
					AccessKeyID: req.AccessKeyID,
					Name:        req.Name,
					Permissions: garage.KeyPermissions{CreateBucket: false},
				})
			case "/v2/UpdateKey":
				var body garage.UpdateKeyRequestBody
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode UpdateKey: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				updateCalls = append(updateCalls, body)
				_ = json.NewEncoder(w).Encode(garage.Key{
					AccessKeyID: importedID,
					Name:        "my-key",
					Expiration:  body.Expiration,
					Permissions: garage.KeyPermissions{CreateBucket: body.Allow != nil && body.Allow.CreateBucket},
				})
			default:
				t.Errorf("unexpected Garage path %s", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer server.Close()

		rpcSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "test-cluster-rpc-secret", Namespace: "default"},
			Data:       map[string][]byte{"rpc-secret": []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")},
		}
		key := &garagev1beta1.GarageKey{
			ObjectMeta: metav1.ObjectMeta{Name: "my-key", Namespace: "default"},
			Spec: garagev1beta1.GarageKeySpec{
				ClusterRef:  garagev1beta1.ClusterReference{Name: "test-cluster"},
				ImportKey:   importSpec,
				ExpiresAt:   &expires,
				Permissions: &garagev1beta1.KeyPermissions{CreateBucket: true},
			},
		}
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		}
		fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(rpcSecret, key, cluster).Build()
		reconciler := &GarageKeyReconciler{Client: fakeClient, Scheme: scheme}
		garageClient := garage.NewClient(server.URL, "token")

		gotKey, gotSecret, unchanged, err := reconciler.getOrCreateKey(context.Background(), key, cluster, garageClient, "my-key")
		if err != nil {
			t.Fatalf("getOrCreateKey: %v", err)
		}
		if gotKey == nil || gotSecret == "" || unchanged {
			t.Fatalf("unexpected getOrCreateKey result: key=%v secretLen=%d unchanged=%v", gotKey, len(gotSecret), unchanged)
		}
		if len(updateCalls) != 1 {
			t.Fatalf("UpdateKey calls = %d, want 1", len(updateCalls))
		}
		wantExp := expires.UTC().Format(time.RFC3339)
		if updateCalls[0].Expiration == nil || *updateCalls[0].Expiration != wantExp {
			t.Fatalf("UpdateKey expiration = %v, want %q", updateCalls[0].Expiration, wantExp)
		}
		if updateCalls[0].Allow == nil || !updateCalls[0].Allow.CreateBucket {
			t.Fatalf("UpdateKey allow = %+v, want CreateBucket=true", updateCalls[0].Allow)
		}
	}

	t.Run("deterministic import", func(t *testing.T) {
		runCase(t, nil)
	})
	t.Run("explicit importKey", func(t *testing.T) {
		runCase(t, &garagev1beta1.ImportKeyConfig{
			AccessKeyID:     "GK0123456789abcdef01234567",
			SecretAccessKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		})
	})
}

func TestApplyClusterWorkerVariablesSkipsScrubTranquilityWhenDisableScrub(t *testing.T) {
	var setVars []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/SetWorkerVariable" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req garage.SetWorkerVariableRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode SetWorkerVariable: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		setVars = append(setVars, req.Variable+"="+req.Value)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":{"node-a":{"variable":"ok","value":"ok"}},"error":{}}`))
	}))
	defer server.Close()

	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: garagev1beta2.GarageClusterSpec{
			Blocks: &garagev1beta2.BlockConfig{DisableScrub: true},
			Workers: &garagev1beta2.WorkersConfig{
				ScrubTranquility:  ptr.To[int32](5),
				ResyncWorkerCount: ptr.To[int32](4),
				ResyncTranquility: ptr.To[int32](3),
			},
		},
	}

	garageClient := garage.NewClient(server.URL, "token")
	if err := applyClusterWorkerVariables(context.Background(), cluster, garageClient); err != nil {
		t.Fatalf("applyClusterWorkerVariables (disableScrub=true): %v", err)
	}
	wantDisabled := []string{"resync-worker-count=4", "resync-tranquility=3"}
	if !slices.Equal(setVars, wantDisabled) {
		t.Fatalf("setVars = %v, want %v", setVars, wantDisabled)
	}

	setVars = nil
	cluster.Spec.Blocks.DisableScrub = false
	if err := applyClusterWorkerVariables(context.Background(), cluster, garageClient); err != nil {
		t.Fatalf("applyClusterWorkerVariables (disableScrub=false): %v", err)
	}
	wantEnabled := []string{"scrub-tranquility=5", "resync-worker-count=4", "resync-tranquility=3"}
	if !slices.Equal(setVars, wantEnabled) {
		t.Fatalf("setVars = %v, want %v", setVars, wantEnabled)
	}
}
