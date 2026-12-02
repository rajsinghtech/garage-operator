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

	// thirdSite is another configured remote, reachable through its Admin API,
	// serving its own committed layout.
	type thirdSite struct {
		uid     string
		version uint64
	}

	// importFromSites runs one federated import on a site whose own layout is
	// committed at localVersion, from a remote site at remoteVersion whose
	// committed roles carry remoteUID, with an optional third configured site,
	// and returns every layout write the local Garage received.
	importFromSites := func(clusterName, localUID string, localVersion uint64, remoteUID string, remoteVersion uint64, third *thirdSite) []string {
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
		localLayout := garage.ClusterLayout{Version: localVersion, Roles: []garage.LayoutNodeRole{{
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
		remoteLayout := garage.ClusterLayout{Version: remoteVersion, Roles: []garage.LayoutNodeRole{{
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

		if third != nil {
			const thirdZone = "zone-third"
			thirdLayout := garage.ClusterLayout{Version: third.version, Roles: []garage.LayoutNodeRole{{
				ID: strings.Repeat("c", 64), Zone: thirdZone, Capacity: &capacity,
				Tags: []string{"cluster:garage/third-ns", nodeClusterUIDTagPrefix + third.uid, testTierStorageTag},
			}}}
			thirdServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == pathGetClusterLayout {
					_ = json.NewEncoder(w).Encode(thirdLayout)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer thirdServer.Close()
			secretName := clusterName + "-third-token"
			_ = k8sClient.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: testNamespace},
				Data:       map[string][]byte{"admin-token": []byte(adminToken)},
			})
			cluster.Spec.RemoteClusters = []garagev1beta2.RemoteClusterConfig{{
				Name: "third", Zone: thirdZone,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: thirdServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: secretName}, Key: "admin-token",
					},
				},
			}}
		}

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

	importFrom := func(clusterName, localUID, remoteUID string) []string {
		return importFromSites(clusterName, localUID, 1, remoteUID, 1, nil)
	}

	const (
		midUID  = "55555555-cccc-4ccc-8ccc-000000000005"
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

	It("leaves the import to a remote site holding a higher layout version, whatever the UIDs", func() {
		// The lower-version site's merged layout would collide with versions
		// the other already holds; the higher-version site imports instead.
		Expect(importFromSites("tiebreak-behind", lowUID, 1, highUID, 3, nil)).To(BeEmpty())
	})

	It("imports when this site holds the higher layout version", func() {
		Expect(importFromSites("tiebreak-ahead", highUID, 3, lowUID, 1, nil)).
			To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})

	It("defers to the smallest-UID committed site even when importing from a larger-UID one", func() {
		// Three committed sites: a pairwise rule would let this middle site
		// import the high-UID site while the low-UID site imports both.
		Expect(importFromSites("tiebreak-three-mid", midUID, 1, highUID, 1, &thirdSite{uid: lowUID, version: 1})).
			To(BeEmpty())
	})

	It("imports as the smallest-UID site of three", func() {
		Expect(importFromSites("tiebreak-three-low", lowUID, 1, highUID, 1, &thirdSite{uid: midUID, version: 1})).
			To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})

	It("defers to the highest-version site of three", func() {
		Expect(importFromSites("tiebreak-three-version", lowUID, 2, midUID, 2, &thirdSite{uid: highUID, version: 4})).
			To(BeEmpty())
	})
})
