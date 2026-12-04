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

package garage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// #696: a pooled keep-alive connection DNAT'd to a Pod that has since left the
// Admin Service keeps reaching that Pod. Once its role is removed it answers
// Garage's 403 "Invalid bearer token". The client must drop idle connections
// and retry once on a fresh one instead of failing every reconcile until the
// operator restarts.
func TestClientRetriesTokenRejectionOnFreshConnection(t *testing.T) {
	var (
		mu        sync.Mutex
		firstConn string
		requests  atomic.Int32
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		mu.Lock()
		if firstConn == "" {
			firstConn = r.RemoteAddr
		}
		stale := r.RemoteAddr == firstConn
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if stale {
			// The role-less Pod reached through the pinned connection.
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"AccessDenied","message":"Forbidden: Invalid bearer token","region":"garage","path":"/v2/GetClusterStatus"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(ClusterStatus{LayoutVersion: 4})
	}))
	defer server.Close()

	client := NewClient(server.URL, "token")
	status, err := client.GetClusterStatus(context.Background())
	if err != nil {
		t.Fatalf("token rejection on a stale pooled connection was not retried on a fresh one: %v", err)
	}
	if status.LayoutVersion != 4 {
		t.Fatalf("unexpected status %+v", status)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expected exactly one retry (2 requests), got %d", got)
	}
}

// A genuine token rejection is retried only once and still surfaces.
func TestClientTokenRejectionRetriedOnlyOnce(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"AccessDenied","message":"Forbidden: Invalid bearer token"}`))
	}))
	defer server.Close()

	_, err := NewClient(server.URL, "bad").GetClusterStatus(context.Background())
	if err == nil {
		t.Fatal("persistent token rejection must surface")
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expected one retry (2 requests), got %d", got)
	}
}
