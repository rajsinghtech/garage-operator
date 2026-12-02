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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	pathGetClusterStatus    = "/v2/GetClusterStatus"
	pathGetClusterHealth    = "/v2/GetClusterHealth"
	pathGetClusterLayout    = "/v2/GetClusterLayout"
	pathGetLayoutHistory    = "/v2/GetClusterLayoutHistory"
	pathConnectNodes        = "/v2/ConnectClusterNodes"
	pathUpdateLayout        = "/v2/UpdateClusterLayout"
	pathApplyLayout         = "/v2/ApplyClusterLayout"
	testFedNodeID1          = "1111111111111111aaaaaaaaaaaa0001"
	testRemoteAdminToken    = "remote-admin-token"
	testAdminTokenSecretKey = remoteAdminTokenKey
	testZoneLocal           = "zone-local"
	testZoneRemote          = "zone-remote"
	testTagLocal            = "local"
	testTagRemoteCluster    = "remote-cluster"
	testGatewayOwnershipTag = "cluster:garage/garage"
	testTierGatewayTag      = "tier:gateway"
	testTierStorageTag      = "tier:storage"
	testRemoteRoleTag       = "remote"
)

func TestBootstrapReconnectDecisionUsesGlobalStorageMembership(t *testing.T) {
	tests := []struct {
		name          string
		cluster       *garagev1beta2.GarageCluster
		health        *garage.ClusterHealth
		localNodes    int
		wantReconnect bool
		wantExpected  int
	}{
		{
			name: "storage federation includes disconnected remote member",
			cluster: &garagev1beta2.GarageCluster{
				Spec: garagev1beta2.GarageClusterSpec{
					Storage:        &garagev1beta2.StorageSpec{},
					RemoteClusters: []garagev1beta2.RemoteClusterConfig{{Name: "remote"}},
				},
			},
			health:        &garage.ClusterHealth{Status: healthStatusHealthy, KnownNodes: 18, ConnectedNodes: 17},
			localNodes:    3,
			wantReconnect: true,
			wantExpected:  18,
		},
		{
			name: "storage uses local discovery when global count is incomplete",
			cluster: &garagev1beta2.GarageCluster{
				Spec: garagev1beta2.GarageClusterSpec{Storage: &garagev1beta2.StorageSpec{}},
			},
			health:        &garage.ClusterHealth{Status: healthStatusHealthy, KnownNodes: 1, ConnectedNodes: 2},
			localNodes:    3,
			wantReconnect: true,
			wantExpected:  3,
		},
		{
			name: "gateway federation expects local gateway members",
			cluster: &garagev1beta2.GarageCluster{
				Spec: garagev1beta2.GarageClusterSpec{Gateway: &garagev1beta2.GatewaySpec{}},
			},
			health:        &garage.ClusterHealth{Status: healthStatusHealthy, KnownNodes: 18, ConnectedNodes: 17},
			localNodes:    3,
			wantReconnect: false,
			wantExpected:  3,
		},
		{
			name:          "missing health probe retries",
			cluster:       &garagev1beta2.GarageCluster{Spec: garagev1beta2.GarageClusterSpec{Storage: &garagev1beta2.StorageSpec{}}},
			localNodes:    3,
			wantReconnect: true,
			wantExpected:  3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotReconnect, gotExpected := bootstrapReconnectDecision(tt.cluster, tt.health, tt.localNodes)
			if gotReconnect != tt.wantReconnect || gotExpected != tt.wantExpected {
				t.Fatalf("bootstrapReconnectDecision() = (%v, %d), want (%v, %d)", gotReconnect, gotExpected, tt.wantReconnect, tt.wantExpected)
			}
		})
	}
}

func settledLayoutHistoryResponse() garage.LayoutHistoryResponse {
	return garage.LayoutHistoryResponse{
		CurrentVersion: 1,
		Versions: []garage.LayoutVersion{{
			Version: 1,
			Status:  garage.LayoutVersionStatusCurrent,
		}},
	}
}

// newMockGarageServer creates a mock Garage Admin API server with configurable
// responses for GetClusterStatus, GetClusterHealth, GetClusterLayout, and
// ConnectClusterNodes endpoints. The handler can be swapped at runtime.
func newMockGarageServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(handler)
}

// garageHandler builds a standard mux for the Garage admin API endpoints.
type garageHandler struct {
	statusResp  func() (int, any)
	healthResp  func() (int, any)
	layoutResp  func() (int, any)
	connectResp func() (int, any)
	connectReq  func([]string)
	updateResp  func() (int, any)
	applyResp   func() (int, any)
}

func (h *garageHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var code int
	var body any

	switch r.URL.Path {
	case pathGetClusterStatus:
		code, body = h.statusResp()
	case pathGetClusterHealth:
		code, body = h.healthResp()
	case pathGetClusterLayout:
		if h.layoutResp != nil {
			code, body = h.layoutResp()
		} else {
			code, body = http.StatusOK, garage.ClusterLayout{Version: 1}
		}
	case pathGetLayoutHistory:
		code, body = http.StatusOK, settledLayoutHistoryResponse()
	case pathConnectNodes:
		if h.connectReq != nil {
			var req []string
			_ = json.NewDecoder(r.Body).Decode(&req)
			h.connectReq(req)
		}
		if h.connectResp != nil {
			code, body = h.connectResp()
		} else {
			code, body = http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
		}
	case pathUpdateLayout:
		if h.updateResp != nil {
			code, body = h.updateResp()
		} else {
			code, body = http.StatusOK, nil
		}
	case pathApplyLayout:
		if h.applyResp != nil {
			code, body = h.applyResp()
		} else {
			code, body = http.StatusOK, nil
		}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

var _ = Describe("Federation - connectToRemoteCluster", func() {
	const (
		testNamespace = "federation-test"
		clusterName   = "local-cluster"
		adminToken    = "test-admin-token-value"
	)

	var (
		reconciler *GarageClusterReconciler
		cluster    *garagev1beta2.GarageCluster
		ns         *corev1.Namespace
		secret     *corev1.Secret
	)

	BeforeEach(func() {
		ns = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: testNamespace},
		}
		_ = k8sClient.Create(ctx, ns) // ignore if already exists

		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      testRemoteAdminToken,
				Namespace: testNamespace,
			},
			StringData: map[string]string{testAdminTokenSecretKey: adminToken},
		}
		_ = k8sClient.Delete(ctx, secret)
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())

		cluster = &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{
				Name:      clusterName,
				Namespace: testNamespace,
			},
			Spec: garagev1beta2.GarageClusterSpec{
				Zone: testZoneLocal,
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 1,
					Metadata: &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
				Replication: &garagev1beta2.ReplicationConfig{
					Factor: 1,
				},
			},
		}

		reconciler = &GarageClusterReconciler{
			Client: k8sClient,
			Scheme: k8sClient.Scheme(),
		}
	})

	Context("when local status contains remote nodes (recovery path)", func() {
		It("should use local status and skip querying the remote API", func() {
			var remoteStatusCalled atomic.Int32

			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					remoteStatusCalled.Add(1)
					return http.StatusOK, garage.ClusterStatus{
						Nodes: []garage.NodeInfo{{ID: "fedcba9876543210fedcba98remote001"}},
					}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			// Local server handles ConnectClusterNodes
			var connectCalls atomic.Int32
			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				connectResp: func() (int, any) {
					connectCalls.Add(1)
					return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localClient := garage.NewClient(localServer.URL, adminToken)

			// Local status already knows about remote nodes in zone-remote
			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   "abcdef0123456789abcdef01local001",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal, Tags: []string{testTagLocal}},
					},
					{
						ID:   "abcdef0123456789abcdef01remote01",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Tags: []string{testTagRemoteCluster}},
					},
					{
						ID:   "abcdef0123456789abcdef01remote02",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Tags: []string{testTagRemoteCluster}},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, localClient, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// The remote API should NOT have been called for GetClusterStatus
			Expect(remoteStatusCalled.Load()).To(Equal(int32(0)),
				"remote GetClusterStatus should not be called when local status has remote nodes")

			// ConnectClusterNodes should be skipped — all remote nodes are already up
			Expect(connectCalls.Load()).To(Equal(int32(0)),
				"should skip ConnectClusterNodes when all remote nodes are already up")
		})

		It("refreshes a down DaemonSet node's rpc-address tag from the remote layout before reconnecting", func() {
			const (
				remoteNodeID = "abcdef0123456789abcdef01remote03"
				oldAddress   = "10.0.0.10:3901"
				newAddress   = "10.0.0.11:3901"
			)

			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				layoutResp: func() (int, any) {
					return http.StatusOK, garage.ClusterLayout{
						Version: 2,
						Roles: []garage.LayoutNodeRole{{
							ID:   remoteNodeID,
							Zone: testZoneRemote,
							Tags: []string{nodeRPCAddressTagPrefix + newAddress},
						}},
					}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			var connectedTo []string
			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				layoutResp: func() (int, any) {
					return http.StatusOK, garage.ClusterLayout{
						Version: 1,
						Roles: []garage.LayoutNodeRole{{
							ID:   remoteNodeID,
							Zone: testZoneRemote,
							Tags: []string{nodeRPCAddressTagPrefix + oldAddress},
						}},
					}
				},
				connectReq: func(req []string) {
					connectedTo = append(connectedTo, req...)
				},
				connectResp: func() (int, any) {
					return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
				ID:   remoteNodeID,
				IsUp: false,
				Role: &garage.NodeAssignedRole{
					Zone: testZoneRemote,
					Tags: []string{nodeRPCAddressTagPrefix + oldAddress},
				},
			}}}
			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, garage.NewClient(localServer.URL, adminToken), localStatus, remote)
			Expect(err).NotTo(HaveOccurred())
			Expect(connectedTo).To(Equal([]string{remoteNodeID + "@" + newAddress}),
				"reconnect must use the source region's current identity-specific address")
		})

		It("repairs a down remote peer without importing roles during a rollout wait", func() {
			const (
				remoteNodeID = "abcdef0123456789abcdef01remote04"
				oldAddress   = "10.0.0.20:3901"
				newAddress   = "10.0.0.21:3901"
			)
			var mutationCalls atomic.Int32
			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				layoutResp: func() (int, any) {
					return http.StatusOK, garage.ClusterLayout{
						Version: 2,
						Roles: []garage.LayoutNodeRole{{
							ID:   remoteNodeID,
							Zone: testZoneRemote,
							Tags: []string{nodeRPCAddressTagPrefix + newAddress},
						}},
					}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			var connectedTo []string
			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				connectReq: func(req []string) {
					connectedTo = append(connectedTo, req...)
				},
				connectResp: func() (int, any) {
					return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
				},
				updateResp: func() (int, any) {
					mutationCalls.Add(1)
					return http.StatusOK, nil
				},
				applyResp: func() (int, any) {
					mutationCalls.Add(1)
					return http.StatusOK, nil
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
				ID:   remoteNodeID,
				IsUp: false,
				Role: &garage.NodeAssignedRole{
					Zone: testZoneRemote,
					Tags: []string{nodeRPCAddressTagPrefix + oldAddress},
				},
			}}}
			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteClusterWithLayout(
				ctx, cluster, garage.NewClient(localServer.URL, adminToken), localStatus, remote, false,
			)
			Expect(err).NotTo(HaveOccurred())
			Expect(connectedTo).To(Equal([]string{remoteNodeID + "@" + newAddress}))
			Expect(mutationCalls.Load()).To(BeZero(),
				"rollout recovery may repair RPC addressing but must not stage or apply a layout")
		})

		It("should skip nodes that belong to the local zone", func() {
			var connectCalls atomic.Int32
			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				connectResp: func() (int, any) {
					connectCalls.Add(1)
					return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			localClient := garage.NewClient(localServer.URL, adminToken)

			// Only local zone nodes, no nodes matching the remote zone
			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   testFedNodeID1,
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal, Tags: []string{testTagLocal}},
					},
					{
						ID:   "fedcba9876543210fedcba98remote001",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Tags: []string{testRemoteRoleTag}},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, localClient, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// ConnectClusterNodes should be skipped — the remote node is already up.
			Expect(connectCalls.Load()).To(Equal(int32(0)))
		})
	})

	Context("when local status has no remote nodes (bootstrap path)", func() {
		It("should fall back to querying the remote API with a timeout", func() {
			var remoteStatusCalled atomic.Int32

			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					remoteStatusCalled.Add(1)
					return http.StatusOK, garage.ClusterStatus{
						Nodes: []garage.NodeInfo{
							{
								ID:   "bbbbbbbbbbbbbbbb0000000000000001",
								IsUp: true,
							},
						},
					}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			var connectCalls atomic.Int32
			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
				connectResp: func() (int, any) {
					connectCalls.Add(1)
					return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localClient := garage.NewClient(localServer.URL, adminToken)

			// Empty local status: no remote nodes known yet
			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   "1111111111111111aaaaaaaaonly0001",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal, Tags: []string{testTagLocal}},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, localClient, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// Remote API should have been queried
			Expect(remoteStatusCalled.Load()).To(Equal(int32(1)),
				"should have called remote GetClusterStatus during bootstrap")

			// And we should have connected to the discovered remote node
			Expect(connectCalls.Load()).To(Equal(int32(1)))
		})

		It("should fail fast when remote health check fails", func() {
			remoteHandler := &garageHandler{
				statusResp: func() (int, any) {
					// This should never be reached
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusServiceUnavailable, map[string]string{testHTTPErrorKey: "unhealthy"}
				},
			}
			remoteServer := newMockGarageServer(remoteHandler)
			defer remoteServer.Close()

			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localClient := garage.NewClient(localServer.URL, adminToken)

			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   "1111111111111111bbbbbbbbonly0001",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: "unreachable-remote",
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: remoteServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, localClient, localStatus, remote)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("health check failed"))
		})

		It("should not deadlock when remote is completely unreachable", func() {
			// Start a server that hangs indefinitely on status requests
			hangServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/GetClusterHealth" {
					// Hang forever - simulating a deadlocked remote
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer hangServer.Close()

			localHandler := &garageHandler{
				statusResp: func() (int, any) {
					return http.StatusOK, garage.ClusterStatus{}
				},
				healthResp: func() (int, any) {
					return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
				},
			}
			localServer := newMockGarageServer(localHandler)
			defer localServer.Close()

			localClient := garage.NewClient(localServer.URL, adminToken)

			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   "1111111111111111bbbbbbbbonly0001",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: "hanging-remote",
				Zone: testZoneRemote,
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: hangServer.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: testRemoteAdminToken},
						Key:                  testAdminTokenSecretKey,
					},
				},
			}

			// Use a context with a generous timeout - the function should return
			// well within this due to its internal 3s health check timeout
			timeoutCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			start := time.Now()
			err := reconciler.connectToRemoteCluster(timeoutCtx, cluster, localClient, localStatus, remote)
			elapsed := time.Since(start)

			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("health check failed"))
			// Should return within the 3s health timeout + some margin, not the full 10s
			Expect(elapsed).To(BeNumerically("<", 8*time.Second),
				"connectToRemoteCluster should not block for the full context timeout")
		})
	})

	Context("self-connection skip", func() {
		It("should skip when remote zone matches local zone", func() {
			localClient := garage.NewClient("http://unused:3903", adminToken)
			localStatus := &garage.ClusterStatus{}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: "self",
				Zone: testZoneLocal, // same as cluster.Spec.Zone
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: "http://unused:3903",
				},
			}

			err := reconciler.connectToRemoteCluster(ctx, cluster, localClient, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})

var _ = Describe("Federation - addRemoteNodesToLayout", func() {
	const (
		testNamespace = "federation-layout-test"
		clusterName   = "layout-cluster"
		adminToken    = "test-admin-token-value"
	)

	var (
		reconciler *GarageClusterReconciler
		cluster    *garagev1beta2.GarageCluster
	)

	BeforeEach(func() {
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: testNamespace},
		}
		_ = k8sClient.Create(ctx, ns)

		cluster = &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{
				Name:      clusterName,
				Namespace: testNamespace,
			},
			Spec: garagev1beta2.GarageClusterSpec{
				Zone: testZoneLocal,
				Storage: &garagev1beta2.StorageSpec{
					Replicas: 1,
					Metadata: &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("1Gi"))},
					Data:     &garagev1beta2.VolumeConfig{Size: ptrQuantity(resource.MustParse("10Gi"))},
				},
				Replication: &garagev1beta2.ReplicationConfig{
					Factor: 1,
				},
			},
		}

		reconciler = &GarageClusterReconciler{
			Client: k8sClient,
			Scheme: k8sClient.Scheme(),
		}
	})

	Context("when remoteStatus is nil (recovery path)", func() {
		It("should use localStatus filtered by zone to build layout changes", func() {
			cap := uint64(107374182400) // 100Gi
			var updatedRoles []garage.NodeRoleChange

			// Local server: handles layout queries and update staging
			var applied bool
			localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(committedStubLayout(garage.ClusterLayout{
						Version: 1,
						Roles: []garage.LayoutNodeRole{
							{ID: testFedNodeID1, Zone: testZoneLocal, Tags: []string{testTagLocal}},
						},
						StagedRoleChanges: updatedRoles,
					}, applied))
				case pathUpdateLayout:
					var req garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					updatedRoles = req.Roles
				case pathApplyLayout:
					applied = true
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer localServer.Close()
			localClient := garage.NewClient(localServer.URL, adminToken)

			// Remote client: layout query fails (simulating unreachable remote)
			remoteServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer remoteServer.Close()
			remoteClient := garage.NewClient(remoteServer.URL, adminToken)

			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   testFedNodeID1,
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneLocal, Tags: []string{testTagLocal}},
					},
					{
						ID:   "fedcba9876543210fedcba98newnode01",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Tags: []string{testRemoteRoleTag}, Capacity: &cap},
					},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
			}

			// nil remoteStatus -> should use localStatus filtered by zone
			err := reconciler.addRemoteNodesToLayout(ctx, cluster, localClient, remoteClient, nil, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// Should have staged the remote node from localStatus
			Expect(updatedRoles).To(HaveLen(1))
			Expect(updatedRoles[0].ID).To(Equal("fedcba9876543210fedcba98newnode01"))
			Expect(updatedRoles[0].Zone).To(Equal(testZoneRemote))
			// Recovery preserves source metadata and derives a missing tier from
			// capacity without inventing local ownership.
			Expect(updatedRoles[0].Tags).To(ContainElements(testTierStorageTag, testRemoteRoleTag))
			Expect(updatedRoles[0].Tags).NotTo(ContainElement(testTagRemoteCluster),
				"the local friendly remote name must not replace source ownership metadata")
		})

		It("should not stage nodes that are already in the layout", func() {
			cap := uint64(107374182400)
			var updatedRoles []garage.NodeRoleChange

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(garage.ClusterLayout{
						Version: 1,
						Roles: []garage.LayoutNodeRole{
							{ID: testFedNodeID1, Zone: testZoneLocal},
							{ID: "fedcba9876543210fedcba98exist001", Zone: testZoneRemote}, // already in layout
						},
					})
				case pathUpdateLayout:
					var req garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					updatedRoles = req.Roles
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer server.Close()

			localClient := garage.NewClient(server.URL, adminToken)

			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{ID: testFedNodeID1, IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneLocal}},
					{ID: "fedcba9876543210fedcba98exist001", IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &cap}},
				},
			}

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
			}

			err := reconciler.addRemoteNodesToLayout(ctx, cluster, localClient, nil, nil, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// remote-existing is already in layout, so nothing to stage
			Expect(updatedRoles).To(BeNil())
		})
	})

	Context("when remoteStatus is provided (normal path)", func() {
		It("refuses an unknown staged role during federated bootstrap", func() {
			intended := []garage.NodeRoleChange{{ID: strings.Repeat("b", 64), Zone: testZoneRemote}}
			layout := &garage.ClusterLayout{StagedRoleChanges: []garage.NodeRoleChange{{
				ID: strings.Repeat("c", 64), Zone: testZoneLocal,
			}}}

			_, err := reconciler.includeLocalGarageNodeStagingIntent(ctx, cluster, layout, intended)
			Expect(err).To(MatchError(ContainSubstring("is not an assignable live GarageNode")))
		})

		It("commits an exact staged local GarageNode role with the remote bootstrap role", func() {
			localID := strings.Repeat("a", 64)
			remoteID := strings.Repeat("b", 64)
			localCapacity := uint64(10 * 1024 * 1024 * 1024)
			remoteCapacity := uint64(10 * 1024 * 1024 * 1024)
			localRole := garage.NodeRoleChange{
				ID:       localID,
				Zone:     testZoneLocal,
				Capacity: &localCapacity,
				Tags: desiredNodeRoleTags(nil, "",
					"cluster:"+clusterName+"/"+testNamespace,
					testTierStorageTag,
				),
			}
			staged := []garage.NodeRoleChange{localRole}
			var updateCalls, applyCalls atomic.Int32

			node := &garagev1beta1.GarageNode{
				ObjectMeta: metav1.ObjectMeta{Name: "local-storage", Namespace: testNamespace},
				Spec: garagev1beta1.GarageNodeSpec{
					ClusterRef: garagev1beta1.ClusterReference{Name: clusterName},
					NodeID:     localID,
					Zone:       testZoneLocal,
					Capacity:   ptrQuantity(resource.MustParse("10Gi")),
				},
			}
			Expect(k8sClient.Create(ctx, node)).To(Succeed())

			var applied bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch req.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(committedStubLayout(garage.ClusterLayout{Version: 1, StagedRoleChanges: staged}, applied))
				case pathUpdateLayout:
					var update garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(req.Body).Decode(&update)
					staged = append(staged, update.Roles...)
					updateCalls.Add(1)
				case pathApplyLayout:
					applied = true
					applyCalls.Add(1)
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer server.Close()

			remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{
				// A connected remote Admin API reports Garage's global node set,
				// including this site's still-uncommitted local node. It must not
				// be reinterpreted through the remote site's zone policy.
				{ID: localID, IsUp: true},
				{
					ID: remoteID, IsUp: true,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote, Capacity: &remoteCapacity,
						Tags: []string{"cluster:garage/remote-ns", "cluster-uid:remote-uid", testTierStorageTag},
					},
				},
			}}
			remote := garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote}
			localClient := garage.NewClient(server.URL, adminToken)

			err := reconciler.addRemoteNodesToLayout(
				ctx, cluster, localClient, localClient, remoteStatus, &garage.ClusterStatus{}, remote,
			)
			Expect(err).NotTo(HaveOccurred())
			Expect(updateCalls.Load()).To(Equal(int32(1)))
			Expect(applyCalls.Load()).To(Equal(int32(1)))
			Expect(staged).To(HaveLen(2))
			Expect(staged[0]).To(Equal(localRole))
			Expect(staged[1].ID).To(Equal(remoteID))
		})

		It("should use remoteStatus nodes for layout updates", func() {
			cap := uint64(107374182400)
			var updatedRoles []garage.NodeRoleChange

			var applied bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(committedStubLayout(garage.ClusterLayout{
						Version: 1,
						Roles: []garage.LayoutNodeRole{
							{ID: testFedNodeID1, Zone: testZoneLocal},
						},
						StagedRoleChanges: updatedRoles,
					}, applied))
				case pathUpdateLayout:
					var req garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					updatedRoles = req.Roles
				case pathApplyLayout:
					applied = true
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer server.Close()

			localClient := garage.NewClient(server.URL, adminToken)

			remoteStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{
						ID:   "fedcba9876543210fedcba98fromapi1",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &cap, Tags: []string{
							"cluster:garage/remote-ns", "cluster-uid:remote-site-uid", testTierStorageTag,
						}},
					},
					{
						ID:   "fedcba9876543210fedcba98fromapi2",
						IsUp: true,
						Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: nil, Tags: []string{
							"cluster:garage/remote-ns", "cluster-uid:remote-site-uid", testTierGatewayTag,
						}},
					},
				},
			}

			localStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{ID: testFedNodeID1, IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneLocal}},
				},
			}

			// remoteClient used for GetClusterLayout (staged roles check)
			remoteClient := garage.NewClient(server.URL, adminToken)

			remote := garagev1beta2.RemoteClusterConfig{
				Name: testTagRemoteCluster,
				Zone: testZoneRemote,
			}

			err := reconciler.addRemoteNodesToLayout(ctx, cluster, localClient, remoteClient, remoteStatus, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// Should have staged both remote nodes from remoteStatus
			Expect(updatedRoles).To(HaveLen(2))
			byID := map[string]garage.NodeRoleChange{}
			for _, role := range updatedRoles {
				byID[role.ID] = role
			}
			Expect(byID).To(HaveKey("fedcba9876543210fedcba98fromapi1"))
			Expect(byID).To(HaveKey("fedcba9876543210fedcba98fromapi2"))
			// Immutable source ownership and tier tags survive federation import;
			// the local friendly name is never rewritten into authoritative metadata.
			storage := byID["fedcba9876543210fedcba98fromapi1"]
			gateway := byID["fedcba9876543210fedcba98fromapi2"]
			Expect(storage.Tags).To(ContainElements(testTierStorageTag, "cluster:garage/remote-ns", "cluster-uid:remote-site-uid"))
			Expect(gateway.Tags).To(ContainElements(testTierGatewayTag, "cluster:garage/remote-ns", "cluster-uid:remote-site-uid"))
			Expect(gateway.Tags).NotTo(ContainElement(testTagRemoteCluster))
		})

		It("does not re-import a local role before GarageNode status.nodeId is persisted", func() {
			cluster.UID = types.UID("local-site-uid")
			localID := strings.Repeat("d", 64)
			remoteID := strings.Repeat("e", 64)
			localCapacity := uint64(10 * 1024 * 1024 * 1024)
			remoteCapacity := uint64(10 * 1024 * 1024 * 1024)
			var updatedRoles []garage.NodeRoleChange

			var applied bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch req.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(committedStubLayout(garage.ClusterLayout{Version: 1, StagedRoleChanges: updatedRoles}, applied))
				case pathUpdateLayout:
					var update garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(req.Body).Decode(&update)
					updatedRoles = update.Roles
				case pathApplyLayout:
					applied = true
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer server.Close()

			// The local GarageNode is deliberately absent from the fake Kubernetes
			// inventory: this models the interval after Garage's global status has
			// learned the identity but before status.nodeId has been persisted.
			remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{
				{
					ID: localID, IsUp: true,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneLocal, Capacity: &localCapacity,
						Tags: []string{"cluster:layout-cluster/federation-layout-test", "cluster-uid:local-site-uid", testTierStorageTag},
					},
				},
				{
					ID: remoteID, IsUp: true,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote, Capacity: &remoteCapacity,
						Tags: []string{"cluster:remote/remote-site", "cluster-uid:remote-site-uid", testTierStorageTag},
					},
				},
			}}
			remote := garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote}
			localClient := garage.NewClient(server.URL, adminToken)

			err := reconciler.addRemoteNodesToLayout(
				ctx, cluster, localClient, localClient, remoteStatus, &garage.ClusterStatus{}, remote,
			)
			Expect(err).NotTo(HaveOccurred())
			Expect(updatedRoles).To(HaveLen(1))
			Expect(updatedRoles[0].ID).To(Equal(remoteID))
			Expect(updatedRoles[0].Zone).To(Equal(testZoneRemote))
		})

		It("should skip importing a remote node that is reported down", func() {
			cap := uint64(107374182400)
			var updatedRoles []garage.NodeRoleChange

			var applied bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pathGetLayoutHistory:
					_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
				case pathGetClusterLayout:
					_ = json.NewEncoder(w).Encode(committedStubLayout(garage.ClusterLayout{
						Version:           1,
						Roles:             []garage.LayoutNodeRole{{ID: testFedNodeID1, Zone: testZoneLocal}},
						StagedRoleChanges: updatedRoles,
					}, applied))
				case pathUpdateLayout:
					var req garage.UpdateClusterLayoutRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					updatedRoles = req.Roles
				case pathApplyLayout:
					applied = true
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer server.Close()
			localClient := garage.NewClient(server.URL, adminToken)

			remoteStatus := &garage.ClusterStatus{
				Nodes: []garage.NodeInfo{
					{ID: "fedcba9876543210fedcba98upnode01", IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &cap}},
					{ID: "fedcba9876543210fedcba98downnode1", IsUp: false, Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &cap}},
				},
			}
			localStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{ID: testFedNodeID1, IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneLocal}}}}
			remote := garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote}

			err := reconciler.addRemoteNodesToLayout(ctx, cluster, localClient, garage.NewClient(server.URL, adminToken), remoteStatus, localStatus, remote)
			Expect(err).NotTo(HaveOccurred())

			// Only the up node is imported; the down node is skipped (#224: avoids
			// re-importing a just-orphaned node before its removal propagates).
			Expect(updatedRoles).To(HaveLen(1))
			Expect(updatedRoles[0].ID).To(Equal("fedcba9876543210fedcba98upnode01"))
		})
	})

	It("keeps import reconciliation non-destructive when source observations omit or report down roles", func() {
		var mutationCalls atomic.Int32
		remote := garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote}
		liveID := "fedcba9876543210fedcba98live0001"
		unobservedID := "fedcba9876543210fedcba98stale001"
		storageID := "deadst0000000000deadst000000dead"
		cap1 := uint64(1 << 30)
		layout := garage.ClusterLayout{
			Version: 4,
			Roles: []garage.LayoutNodeRole{
				{ID: liveID, Zone: testZoneRemote, Tags: remoteImportTags(remote, cluster.Namespace, nil)},
				{ID: unobservedID, Zone: testZoneRemote, Tags: remoteImportTags(remote, cluster.Namespace, nil)},
				{ID: storageID, Zone: testZoneRemote, Capacity: &cap1, Tags: remoteImportTags(remote, cluster.Namespace, &cap1)},
				{ID: "friendly-tag-only", Zone: testZoneLocal, Tags: []string{remote.Name, testTierGatewayTag}},
			},
		}

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case pathGetLayoutHistory:
				_ = json.NewEncoder(w).Encode(settledLayoutHistoryResponse())
			case pathGetClusterLayout:
				_ = json.NewEncoder(w).Encode(layout)
			case pathUpdateLayout, pathApplyLayout, "/v2/ClusterLayoutSkipDeadNodes":
				mutationCalls.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer server.Close()

		remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{
			{ID: liveID, IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneRemote}},
			{ID: storageID, IsUp: false, Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &cap1}},
		}}
		localStatus := &garage.ClusterStatus{}
		localClient := garage.NewClient(server.URL, adminToken)

		err := reconciler.addRemoteNodesToLayout(ctx, cluster, localClient, localClient, remoteStatus, localStatus, remote)
		Expect(err).NotTo(HaveOccurred())
		Expect(mutationCalls.Load()).To(BeZero(), "a remote importer must never retire source-site roles")
	})
})

var _ = Describe("Federation - connectRemoteGatewayPods", func() {
	const adminToken = "test-admin-token-value"
	var reconciler *GarageClusterReconciler

	BeforeEach(func() {
		reconciler = &GarageClusterReconciler{
			Client: k8sClient,
			Scheme: k8sClient.Scheme(),
		}
	})

	It("dials each remote gateway pod via the per-ordinal template", func() {
		type connectCall struct {
			id, addr string
		}
		var calls []connectCall

		handler := &garageHandler{
			statusResp: func() (int, any) {
				return http.StatusOK, garage.ClusterStatus{}
			},
			healthResp: func() (int, any) {
				return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
			},
		}
		// Custom handler captures the body to inspect per-call addresses.
		mux := http.NewServeMux()
		mux.HandleFunc(pathConnectNodes, func(w http.ResponseWriter, r *http.Request) {
			var body []string
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, peer := range body {
				at := -1
				for i := 0; i < len(peer); i++ {
					if peer[i] == '@' {
						at = i
						break
					}
				}
				if at > 0 {
					calls = append(calls, connectCall{id: peer[:at], addr: peer[at+1:]})
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]garage.ConnectNodeResult{{Success: true}})
		})
		mux.HandleFunc(pathGetClusterStatus, func(w http.ResponseWriter, r *http.Request) {
			code, body := handler.statusResp()
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(body)
		})
		server := httptest.NewServer(mux)
		defer server.Close()

		localClient := garage.NewClient(server.URL, adminToken)

		// localStatus describes 2 remote gateway pods in zone-remote — one up
		// (should be skipped), one down (should be connected).
		localStatus := &garage.ClusterStatus{
			Nodes: []garage.NodeInfo{
				{
					ID:   "1111111111111111aaaaaaaaaaaaaaaa1111111111111111aaaaaaaaaaaaaaab",
					IsUp: true,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote,
						Tags: []string{testGatewayOwnershipTag, testTierGatewayTag, "garage-gateway-0-0"},
					},
				},
				{
					ID:   "2222222222222222bbbbbbbbbbbbbbbb2222222222222222bbbbbbbbbbbbbbbb",
					IsUp: false,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote,
						Tags: []string{testGatewayOwnershipTag, testTierGatewayTag, "garage-gateway-1-0"},
					},
				},
				// Storage node in same zone — must be ignored by gateway loop
				{
					ID:   "3333333333333333cccccccccccccccc3333333333333333cccccccccccccccc",
					IsUp: false,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote,
						Tags: []string{testGatewayOwnershipTag, testTierStorageTag, "garage-0"},
					},
				},
			},
		}

		remote := garagev1beta2.RemoteClusterConfig{
			Name: testTagRemoteCluster,
			Zone: testZoneRemote,
			Connection: garagev1beta2.RemoteClusterConnection{
				AdminAPIEndpoint:           server.URL,
				GatewayRPCEndpointTemplate: "remote-gw-{ordinal}.example.com:3901",
			},
		}

		reconciler.connectRemoteGatewayPods(ctx, localClient, localStatus, remote, remote.Connection.GatewayRPCEndpointTemplate)

		// Only the down gateway pod (ordinal 1) should have triggered a ConnectNode.
		Expect(calls).To(HaveLen(1))
		Expect(calls[0].id).To(Equal("2222222222222222bbbbbbbbbbbbbbbb2222222222222222bbbbbbbbbbbbbbbb"))
		Expect(calls[0].addr).To(Equal("remote-gw-1.example.com:3901"))
	})

	It("is a no-op when GatewayRPCEndpointTemplate is empty", func() {
		var connectCalls atomic.Int32
		handler := &garageHandler{
			statusResp: func() (int, any) {
				return http.StatusOK, garage.ClusterStatus{}
			},
			healthResp: func() (int, any) {
				return http.StatusOK, garage.ClusterHealth{Status: healthStatusHealthy}
			},
			connectResp: func() (int, any) {
				connectCalls.Add(1)
				return http.StatusOK, []garage.ConnectNodeResult{{Success: true}}
			},
		}
		server := newMockGarageServer(handler)
		defer server.Close()

		localClient := garage.NewClient(server.URL, adminToken)
		localStatus := &garage.ClusterStatus{
			Nodes: []garage.NodeInfo{
				{
					ID:   "4444444444444444dddddddddddddddd4444444444444444dddddddddddddddd",
					IsUp: false,
					Role: &garage.NodeAssignedRole{
						Zone: testZoneRemote,
						Tags: []string{testGatewayOwnershipTag, testTierGatewayTag, "garage-gateway-0"},
					},
				},
			},
		}
		remote := garagev1beta2.RemoteClusterConfig{
			Name:       testTagRemoteCluster,
			Zone:       testZoneRemote,
			Connection: garagev1beta2.RemoteClusterConnection{AdminAPIEndpoint: server.URL},
		}

		reconciler.connectRemoteGatewayPods(ctx, localClient, localStatus, remote, remote.Connection.GatewayRPCEndpointTemplate)

		Expect(connectCalls.Load()).To(Equal(int32(0)))
	})
})

func TestParseRemoteGatewayOrdinal(t *testing.T) {
	cases := []struct {
		name   string
		tags   []string
		want   string
		wantOK bool
	}{
		{
			name:   "operator-managed pod-name tag (real shape)",
			tags:   []string{testGatewayOwnershipTag, testTierGatewayTag, "garage-gateway-1-0"},
			want:   "1",
			wantOK: true,
		},
		{
			name:   "hyphenated cluster name",
			tags:   []string{"cluster:my-cluster/ns", "tier:gateway", "my-cluster-gateway-2-0"},
			want:   "2",
			wantOK: true,
		},
		{
			name:   "legacy bare-ordinal pod-name tag still parses",
			tags:   []string{testGatewayOwnershipTag, testTierGatewayTag, "garage-gateway-3"},
			want:   "3",
			wantOK: true,
		},
		{
			name:   "no ownership tag",
			tags:   []string{"tier:gateway", "garage-gateway-0-0"},
			wantOK: false,
		},
		{
			name:   "storage node (no gateway pod-name tag)",
			tags:   []string{testGatewayOwnershipTag, testTierStorageTag, "garage-storage-0-0"},
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseRemoteGatewayOrdinal(tc.tags)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got != tc.want {
				t.Fatalf("ordinal = %q, want %q", got, tc.want)
			}
		})
	}
}

var _ = Describe("Bootstrap - connectNodes per-call timeout", func() {
	const adminToken = "test-admin-token-value"

	It("does not block on a hung ConnectClusterNodes endpoint", func() {
		hangServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == pathConnectNodes {
				// Hang until the client's per-call timeout cancels the request.
				// A hard fallback bounds the handler so a cancelled-mid-flight
				// request can never keep this goroutine alive and block the
				// deferred Server.Close() indefinitely (the per-call timeout is
				// 5s; this fallback only fires if that regresses).
				select {
				case <-r.Context().Done():
				case <-time.After(15 * time.Second):
				}
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer hangServer.Close()

		// adminEndpoint() always appends :port via net.JoinHostPort, so split the
		// httptest host:port and feed the port in as adminPort.
		hostport := strings.TrimPrefix(hangServer.URL, "http://")
		host, portStr, err := net.SplitHostPort(hostport)
		Expect(err).NotTo(HaveOccurred())
		port64, err := strconv.Atoi(portStr)
		Expect(err).NotTo(HaveOccurred())

		nodes := []bootstrapNodeInfo{
			{id: "1111111111111111aaaaaaaaaaaa0001", podIP: host, podName: "src"},
			{id: "2222222222222222bbbbbbbbbbbb0002", podIP: host, podName: "dst"},
		}

		done := make(chan struct{})
		start := time.Now()
		go func() {
			connectNodes(ctx, nodes, adminToken, int32(port64), 3901)
			close(done)
		}()
		Eventually(done, 30*time.Second).Should(BeClosed(),
			"connectNodes must return promptly via the 5s per-call timeout, not the 90s client timeout")
		Expect(time.Since(start)).To(BeNumerically("<", 25*time.Second))
	})
})

// committedStubLayout models Garage's Apply for the hand-written layout stubs
// in this file: once applied, the staged changes are committed roles and the
// staging area is empty. The operator re-reads the layout after Apply and
// re-stages anything Garage did not commit, so a stub whose Apply silently
// commits nothing would look like Garage dropping the changes.
func committedStubLayout(layout garage.ClusterLayout, applied bool) garage.ClusterLayout {
	if !applied {
		return layout
	}
	roles := make(map[string]garage.LayoutNodeRole, len(layout.Roles))
	order := make([]string, 0, len(layout.Roles)+len(layout.StagedRoleChanges))
	for _, role := range layout.Roles {
		roles[role.ID] = role
		order = append(order, role.ID)
	}
	for _, change := range layout.StagedRoleChanges {
		if _, ok := roles[change.ID]; !ok {
			order = append(order, change.ID)
		}
		if change.Remove {
			delete(roles, change.ID)
			continue
		}
		roles[change.ID] = garage.LayoutNodeRole{ID: change.ID, Zone: change.Zone, Capacity: change.Capacity, Tags: change.Tags}
	}
	layout.Roles = nil
	for _, id := range order {
		if role, ok := roles[id]; ok {
			layout.Roles = append(layout.Roles, role)
			delete(roles, id)
		}
	}
	layout.StagedRoleChanges = nil
	layout.Version++
	return layout
}

func TestReconcileFederationPopulatesRemoteClusterStatus(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme corev1: %v", err)
	}
	if err := garagev1beta1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme v1beta1: %v", err)
	}
	if err := garagev1beta2.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme v1beta2: %v", err)
	}

	var localStatusNodes []garage.NodeInfo
	var connectSuccess atomic.Bool
	connectSuccess.Store(true)
	localMux := http.NewServeMux()
	localMux.HandleFunc(pathGetClusterStatus, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(garage.ClusterStatus{Nodes: localStatusNodes})
	})
	localMux.HandleFunc(pathConnectNodes, func(w http.ResponseWriter, _ *http.Request) {
		ok := connectSuccess.Load()
		var errPtr *string
		if !ok {
			msg := "dial refused"
			errPtr = &msg
		}
		_ = json.NewEncoder(w).Encode([]garage.ConnectNodeResult{{Success: ok, Error: errPtr}})
	})
	localMux.HandleFunc(pathGetClusterLayout, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 1})
	})
	localSrv := httptest.NewServer(localMux)
	defer localSrv.Close()

	localHost, localPortStr, err := net.SplitHostPort(strings.TrimPrefix(localSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort local: %v", err)
	}
	localPort64, _ := strconv.Atoi(localPortStr)

	var remoteHealthy atomic.Bool
	remoteHealthy.Store(true)
	remoteMux := http.NewServeMux()
	remoteMux.HandleFunc(pathGetClusterHealth, func(w http.ResponseWriter, _ *http.Request) {
		if !remoteHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(garage.ClusterHealth{Status: healthStatusHealthy})
	})
	remoteMux.HandleFunc(pathGetClusterStatus, func(w http.ResponseWriter, _ *http.Request) {
		if !remoteHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(garage.ClusterStatus{
			Nodes: []garage.NodeInfo{
				{
					ID:   testFedNodeID1,
					IsUp: true,
					Role: &garage.NodeAssignedRole{Zone: testZoneRemote},
				},
			},
		})
	})
	remoteMux.HandleFunc(pathGetClusterLayout, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(garage.ClusterLayout{Version: 1})
	})
	remoteSrv := httptest.NewServer(remoteMux)
	defer remoteSrv.Close()

	localSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "local-admin-token", Namespace: "default"},
		Data:       map[string][]byte{DefaultAdminTokenKey: []byte("0123456789abcdef0123456789abcdef")},
	}
	remoteSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "remote-admin-token", Namespace: "default"},
		Data:       map[string][]byte{testAdminTokenSecretKey: []byte(testRemoteAdminToken)},
	}
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: "default"},
		Spec: garagev1beta2.GarageClusterSpec{
			Zone:    testZoneLocal,
			Storage: &garagev1beta2.StorageSpec{},
			Admin: &garagev1beta2.AdminConfig{
				BindPort:            int32(localPort64),
				AdminTokenSecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "local-admin-token"}, Key: DefaultAdminTokenKey},
			},
			Network: garagev1beta2.NetworkConfig{RPCPublicAddr: "local.example.com:3901"},
			RemoteClusters: []garagev1beta2.RemoteClusterConfig{
				{
					Name: "self",
					Zone: testZoneLocal,
					Connection: garagev1beta2.RemoteClusterConnection{
						AdminAPIEndpoint: localSrv.URL,
					},
				},
				{
					Name: "remote-a",
					Zone: testZoneRemote,
					Connection: garagev1beta2.RemoteClusterConnection{
						AdminAPIEndpoint: remoteSrv.URL,
						AdminTokenSecretRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "remote-admin-token"},
							Key:                  testAdminTokenSecretKey,
						},
					},
				},
			},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "local-0",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name: defaultAppName,
					Env: []corev1.EnvVar{
						{
							Name: envGarageAdminToken,
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{Name: "local-admin-token"},
									Key:                  DefaultAdminTokenKey,
								},
							},
						},
					},
				},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: localHost,
		},
	}

	reconciler := &GarageClusterReconciler{
		Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(localSecret, remoteSecret, cluster).Build(),
		Scheme: scheme,
	}
	pod.Labels = reconciler.selectorLabelsForCluster(cluster)
	if err := reconciler.Create(ctx, pod); err != nil {
		t.Fatalf("create pod: %v", err)
	}

	// 1. Bootstrap success: self + remote-a both Connected=true with LastSeen set.
	localStatusNodes = []garage.NodeInfo{
		{ID: "00000000000000000000000000000001", IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneLocal}},
	}
	reconciler.reconcileFederationWithLayout(ctx, cluster, false)
	if len(cluster.Status.RemoteClusters) != 2 {
		t.Fatalf("expected 2 RemoteClusters status entries, got %d", len(cluster.Status.RemoteClusters))
	}
	if !cluster.Status.RemoteClusters[0].Connected || cluster.Status.RemoteClusters[0].Nodes != 1 || cluster.Status.RemoteClusters[0].HealthyNodes != 1 || cluster.Status.RemoteClusters[0].LastSeen == nil {
		t.Fatalf("unexpected self remote status: %+v", cluster.Status.RemoteClusters[0])
	}
	if !cluster.Status.RemoteClusters[1].Connected || cluster.Status.RemoteClusters[1].Nodes != 1 || cluster.Status.RemoteClusters[1].HealthyNodes != 1 || cluster.Status.RemoteClusters[1].LastSeen == nil {
		t.Fatalf("unexpected bootstrap remote status: %+v", cluster.Status.RemoteClusters[1])
	}
	firstSeen := *cluster.Status.RemoteClusters[1].LastSeen

	// 2. Steady-state outage: remote node down in localStatus and reconnect fails.
	// Connected must become false while LastSeen is preserved.
	connectSuccess.Store(false)
	remoteHealthy.Store(false)
	localStatusNodes = []garage.NodeInfo{
		{ID: "00000000000000000000000000000001", IsUp: true, Role: &garage.NodeAssignedRole{Zone: testZoneLocal}},
		{ID: testFedNodeID1, IsUp: false, Role: &garage.NodeAssignedRole{Zone: testZoneRemote}},
	}
	reconciler.reconcileFederationWithLayout(ctx, cluster, false)
	rcOutage := cluster.Status.RemoteClusters[1]
	if rcOutage.Connected || rcOutage.Nodes != 1 || rcOutage.HealthyNodes != 0 {
		t.Fatalf("expected disconnected steady-state remote status, got %+v", rcOutage)
	}
	if rcOutage.LastSeen == nil || !rcOutage.LastSeen.Equal(&firstSeen) {
		t.Fatalf("expected LastSeen %v preserved across outage, got %v", firstSeen, rcOutage.LastSeen)
	}

	// Simulate an outage older than remoteStaleThreshold -> RemoteClustersHealthy=False.
	staleTime := metav1.NewTime(time.Now().Add(-2 * remoteStaleThreshold))
	cluster.Status.RemoteClusters[1].LastSeen = &staleTime
	setClusterHealthConditions(cluster)
	if st, _ := condStatus(cluster, garagev1beta1.ConditionRemoteClustersHealthy); st != metav1.ConditionFalse {
		t.Fatalf("expected RemoteClustersHealthy=False after stale outage, got %v", st)
	}

	// 3. Recovery: remote node back up -> Connected=true and RemoteClustersHealthy=True.
	localStatusNodes[1].IsUp = true
	reconciler.reconcileFederationWithLayout(ctx, cluster, false)
	if !cluster.Status.RemoteClusters[1].Connected || cluster.Status.RemoteClusters[1].HealthyNodes != 1 {
		t.Fatalf("expected recovered remote status, got %+v", cluster.Status.RemoteClusters[1])
	}
	setClusterHealthConditions(cluster)
	if st, _ := condStatus(cluster, garagev1beta1.ConditionRemoteClustersHealthy); st != metav1.ConditionTrue {
		t.Fatalf("expected RemoteClustersHealthy=True after recovery, got %v", st)
	}

	// 4. Clearing spec.remoteClusters clears status.remoteClusters.
	cluster.Spec.RemoteClusters = nil
	reconciler.reconcileFederationWithLayout(ctx, cluster, false)
	if len(cluster.Status.RemoteClusters) != 0 {
		t.Fatalf("expected empty status.remoteClusters when spec.remoteClusters is cleared, got %+v", cluster.Status.RemoteClusters)
	}
}

var _ = Describe("Federation - a fresh site joins a committed shared layout", func() {
	const (
		testNamespace = "federation-join-test"
		clusterName   = "joining-cluster"
		adminToken    = "test-admin-token-value"
	)

	var (
		reconciler *GarageClusterReconciler
		cluster    *garagev1beta2.GarageCluster
	)

	BeforeEach(func() {
		_ = k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}})
		cluster = &garagev1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: testNamespace},
			Spec: garagev1beta2.GarageClusterSpec{
				Zone:        testZoneLocal,
				Storage:     &garagev1beta2.StorageSpec{Replicas: 0},
				Replication: &garagev1beta2.ReplicationConfig{Factor: 2},
			},
		}
		reconciler = &GarageClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
	})

	// importAgainstSites runs the federated import with a local Garage that
	// has never committed a layout and a remote site at remoteVersion (plus,
	// when thirdVersion >= 0, a third configured site at that version), and
	// returns every layout write the local Garage received.
	importAgainstSites := func(remoteVersion uint64, thirdVersion int) []string {
		capacity := uint64(10 << 30)
		remoteID := strings.Repeat("e", 64)
		var writes []string
		// A minimal local Garage: staging is observable and Apply commits it.
		var mu sync.Mutex
		localLayout := garage.ClusterLayout{Version: 0}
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
		remoteLayout := garage.ClusterLayout{Version: remoteVersion}
		if remoteVersion > 0 {
			remoteLayout.Roles = []garage.LayoutNodeRole{{ID: remoteID, Zone: testZoneRemote, Capacity: &capacity}}
		}
		remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == pathGetClusterLayout {
				_ = json.NewEncoder(w).Encode(remoteLayout)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer remote.Close()

		if thirdVersion >= 0 {
			thirdLayout := garage.ClusterLayout{Version: uint64(thirdVersion)}
			if thirdVersion > 0 {
				thirdLayout.Roles = []garage.LayoutNodeRole{{ID: strings.Repeat("f", 64), Zone: "zone-third", Capacity: &capacity}}
			}
			third := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == pathGetClusterLayout {
					_ = json.NewEncoder(w).Encode(thirdLayout)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer third.Close()
			secretName := "third-site-token"
			_ = k8sClient.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: testNamespace},
				Data:       map[string][]byte{"admin-token": []byte(adminToken)},
			})
			cluster.Spec.RemoteClusters = []garagev1beta2.RemoteClusterConfig{{
				Name: "third", Zone: "zone-third",
				Connection: garagev1beta2.RemoteClusterConnection{
					AdminAPIEndpoint: third.URL,
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: secretName}, Key: "admin-token",
					},
				},
			}}
		}

		remoteStatus := &garage.ClusterStatus{Nodes: []garage.NodeInfo{{
			ID: remoteID, IsUp: true,
			Role: &garage.NodeAssignedRole{Zone: testZoneRemote, Capacity: &capacity, Tags: []string{
				"cluster:garage/remote-ns", "cluster-uid:remote-site-uid", testTierStorageTag,
			}},
		}}}
		err := reconciler.addRemoteNodesToLayout(ctx, cluster,
			garage.NewClient(local.URL, adminToken), garage.NewClient(remote.URL, adminToken),
			remoteStatus, &garage.ClusterStatus{},
			garagev1beta2.RemoteClusterConfig{Name: testTagRemoteCluster, Zone: testZoneRemote})
		Expect(err).NotTo(HaveOccurred())
		return writes
	}

	importAgainst := func(remoteVersion uint64) []string { return importAgainstSites(remoteVersion, -1) }

	It("does not commit a layout of its own while the remote site has a committed one", func() {
		// Committing here would create a second, different layout version 1;
		// Garage would report inconsistent layout histories on every process.
		Expect(importAgainst(3)).To(BeEmpty())
	})

	It("still imports remote roles when every site is bootstrapping at version 0", func() {
		Expect(importAgainst(0)).To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})

	It("does not commit by importing from another fresh site while a third site is committed", func() {
		// Two sites joining at once: importing the other joiner's staged roles
		// at version 0 would commit a version 1 that conflicts with the
		// committed site's history.
		Expect(importAgainstSites(0, 5)).To(BeEmpty())
	})

	It("still bootstraps together when every configured site is at version 0", func() {
		Expect(importAgainstSites(0, 0)).To(Equal([]string{pathUpdateLayout, pathApplyLayout}))
	})
})
