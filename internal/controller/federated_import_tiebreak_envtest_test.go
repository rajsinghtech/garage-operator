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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

var _ = Describe("Federation - two committed sites import each other", func() {
	const (
		testNamespace = "federation-tiebreak-test"
		adminToken    = "test-admin-token-value"
	)

	var reconciler *GarageClusterReconciler

	BeforeEach(func() {
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}})
		reconciler = &GarageClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
	})

	// importFrom runs one federated import on a site whose own layout is
	// committed at version 1, from a remote site whose committed roles carry
	// remoteUID, and returns every layout write the local Garage received.
	importFrom := func(clusterName, localUID, remoteUID string) []string {
		capacity := uint64(10 << 30)
		localID := strings.Repeat("a", 64)
		remoteID := strings.Repeat("b", 64)
		cluster := &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: testNamespace, UID: types.UID(localUID)},
			Spec: garagev1beta2.GarageClusterSpec{
				Zone:        testZoneLocal,
				Storage:     &garagev1beta2.StorageSpec{Replicas: 1},
				Replication: &garagev1beta2.ReplicationConfig{Factor: 2},
			},
		}

		var mu sync.Mutex
		var writes []string
		localLayout := garage.ClusterLayout{Version: 1, Roles: []garage.LayoutNodeRole{{
			ID: localID, Zone: testZoneLocal, Capacity: &capacity,
			Tags: []string{"cluster:" + clusterName + "/" + testNamespace, nodeClusterUIDTagPrefix + localUID, testTierStorageTag},
		}}}
		local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case pathGetLayoutHistory:
				_ = json.NewEncoder(w).Encode(garage.LayoutHistoryResponse{
					CurrentVersion: localLayout.Version,
					Versions: []garage.LayoutVersion{{
						Version: localLayout.Version, Status: garage.LayoutVersionStatusCurrent,
					}},
				})
			case pathGetClusterLayout:
				_ = json.NewEncoder(w).Encode(localLayout)
			case pathUpdateLayout:
				writes = append(writes, r.URL.Path)
				var req garage.UpdateClusterLayoutRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				localLayout.StagedRoleChanges = append(localLayout.StagedRoleChanges, req.Roles...)
				_ = json.NewEncoder(w).Encode(localLayout)
			case pathApplyLayout:
				writes = append(writes, r.URL.Path)
				localLayout = committedStubLayout(localLayout, true)
				_ = json.NewEncoder(w).Encode(localLayout)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer local.Close()

		remoteTags := []string{"cluster:garage/remote-ns", nodeClusterUIDTagPrefix + remoteUID, testTierStorageTag}
		remoteLayout := garage.ClusterLayout{Version: 1, Roles: []garage.LayoutNodeRole{{
			ID: remoteID, Zone: testZoneRemote, Capacity: &capacity, Tags: remoteTags,
		}}}
		remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == pathGetClusterLayout {
				_ = json.NewEncoder(w).Encode(remoteLayout)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer remote.Close()

		remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
			ID: remoteID, IsUp: true,
			Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &capacity, Tags: remoteTags},
		}}}
		err := reconciler.addRemoteNodesToLayout(ctx, cluster,
			garage.NewClient(local.URL, adminToken), garage.NewClient(remote.URL, adminToken),
			remoteStatus, &garage.ClusterStatus{},
			garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote})
		Expect(err).NotTo(HaveOccurred())
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), writes...)
	}

	const (
		lowUID  = "11111111-aaaa-4aaa-8aaa-000000000001"
		highUID = "99999999-ffff-4fff-8fff-000000000009"
	)

	It("leaves the import to a peer with the lower cluster UID", func() {
		// Both sites importing at once would commit two different version-2
		// layouts; only the lower-UID site imports.
		Expect(importFrom("tiebreak-higher", highUID, lowUID)).To(BeEmpty())
	})

	It("imports when this site has the lower cluster UID", func() {
		Expect(importFrom("tiebreak-lower", lowUID, highUID)).To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})

	It("imports itself once the deferral has lasted its bound", func() {
		start := time.Now()
		now := start
		reconciler.federatedImportClock = func() time.Time { return now }
		Expect(importFrom("tiebreak-bounded", highUID, lowUID)).To(BeEmpty())
		now = start.Add(federatedImportDeferral)
		Expect(importFrom("tiebreak-bounded", highUID, lowUID)).To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})
})
