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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// A Pod whose GetClusterStatus has two up entries without lastSeenSecsAgo
// (itself plus a peer that has not answered a ping yet) and whose self address
// is a per-node Service instead of the Pod IP must still be identified, so the
// reconnect mesh includes it.
func TestDiscoverNodesUsesExactSelfIdentity(t *testing.T) {
	const (
		selfID = "1111111111111111111111111111111111111111111111111111111111111111"
		peerID = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	serviceAddr := "10.96.0.10:3901"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case testGetNodeInfoPath:
			if r.URL.Query().Get("node") != "self" {
				t.Errorf("GetNodeInfo node = %q, want self", r.URL.Query().Get("node"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				testHTTPSuccessKey: map[string]any{selfID: map[string]any{testNodeIDJSONKey: selfID}},
				testHTTPErrorKey:   map[string]string{},
			})
		case pathGetClusterStatus:
			_ = json.NewEncoder(w).Encode(garage.ClusterStatus{Nodes: []garage.NodeInfo{
				{ID: peerID, IsUp: true},
				{ID: selfID, IsUp: true, Address: &serviceAddr},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	adminPort := int32(server.Listener.Addr().(*net.TCPAddr).Port)

	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-pod", Namespace: "default"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "127.0.0.1"},
	}
	nodes := discoverNodes(context.Background(), []corev1.Pod{pod}, "token", adminPort)
	if len(nodes) != 1 || nodes[0].id != selfID || nodes[0].podName != pod.Name {
		t.Fatalf("discoverNodes = %#v, want exactly %s for %s", nodes, selfID, pod.Name)
	}
}
