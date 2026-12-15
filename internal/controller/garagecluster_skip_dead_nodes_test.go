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
	"testing"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage v2.6.0 answers ClusterLayoutSkipDeadNodes with 400 both when only one
// layout version is live (src/api/admin/layout.rs:331-335) and when the
// requested version is outside min_stored+1..=current (:337-346). Only the
// first is a no-op; the second must surface so the one-shot annotation is
// kept and the request retried.
func TestSkipDeadNodesOnlyTreatsSingleVersion400AsNoop(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		message string
		wantErr bool
	}{
		{name: "single live version", message: "Bad request: This command cannot be called when there is only one live cluster layout version", wantErr: false},
		{name: "invalid version", message: "Bad request: Invalid version, you may use the following version numbers: 8 9", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var requested garage.SkipDeadNodesRequest
			skipCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 10})
				case testSkipDeadNodesPath:
					skipCalls++
					_ = json.NewDecoder(r.Body).Decode(&requested)
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "InvalidRequest", "message": tc.message})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			err := skipDeadNodesAtCurrentVersion(context.Background(), garage.NewClient(server.URL, "token"), false)
			if skipCalls != 1 || requested.Version != 10 || requested.AllowMissingData {
				t.Fatalf("skip-dead-nodes calls=%d request=%+v, want one call for current version 10 without allowMissingData", skipCalls, requested)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("skipDeadNodesAtCurrentVersion error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
