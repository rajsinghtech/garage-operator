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

package v1beta1

// Conversion-parity suite for the GarageCluster validating webhooks.
//
// Both webhook configurations use the admissionregistration/v1 default
// matchPolicy (Equivalent), so the API server sends every GarageCluster
// request to BOTH the v1beta2 and the v1beta1 validator, converting the object
// to each webhook's version first. A request is admitted only if both allow it.
// Any rule one version enforces and the other does not therefore shows up as
// either a false rejection (valid v1beta2 change denied by the v1beta1 view)
// or a protection that only one entry point enforces. This suite runs a matrix
// of v1beta2 creates and updates through the same pipeline the API server
// uses and asserts that the two validators agree on allow vs deny.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
	"sigs.k8s.io/yaml"

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/storagecontract"
)

const parityClusterName = "parity"

func parityRequestContext(version string, op admissionv1.Operation) context.Context {
	return admission.NewContextWithRequest(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Operation: op,
			Kind:      metav1.GroupVersionKind{Group: GroupVersion.Group, Version: GroupVersion.Version, Kind: "GarageCluster"},
			RequestKind: &metav1.GroupVersionKind{
				Group: GroupVersion.Group, Version: version, Kind: "GarageCluster",
			},
		},
	})
}

func parityQuantity(value string) *resource.Quantity {
	q := resource.MustParse(value)
	return &q
}

func parityAdmin() *v1beta2.AdminConfig {
	return &v1beta2.AdminConfig{AdminTokenSecretRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "garage-admin-token"},
		Key:                  "token",
	}}
}

func parityNodeLocalPool(name string) v1beta2.NodeLocalPoolSpec {
	return v1beta2.NodeLocalPoolSpec{
		Name:     name,
		Selector: metav1.LabelSelector{MatchLabels: map[string]string{"storage.example.com/garage-pool": name}},
		Capacity: parityQuantity("500Gi"),
		Metadata: &v1beta2.HostPathVolumeConfig{HostPath: "/var/lib/garage/" + name + "/meta"},
		Data:     &v1beta2.HostPathVolumeConfig{HostPath: "/var/lib/garage/" + name + "/data"},
	}
}

// parityStorageHub is a plain Auto storage cluster that both versions accept.
func parityStorageHub() *v1beta2.GarageCluster {
	return &v1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: parityClusterName, Namespace: testNS, Generation: 1},
		Spec: v1beta2.GarageClusterSpec{
			Storage: &v1beta2.StorageSpec{
				Replicas: 3,
				Metadata: &v1beta2.VolumeConfig{Size: parityQuantity(test10Gi)},
				Data:     &v1beta2.VolumeConfig{Size: parityQuantity("100Gi")},
			},
			Replication: &v1beta2.ReplicationConfig{Factor: 3},
			Admin:       parityAdmin(),
		},
	}
}

func parityUnifiedHub() *v1beta2.GarageCluster {
	hub := parityStorageHub()
	hub.Spec.Gateway = &v1beta2.GatewaySpec{Replicas: 2}
	return hub
}

func parityNodeLocalOnlyHub() *v1beta2.GarageCluster {
	hub := parityStorageHub()
	hub.Spec.Storage.Replicas = 0
	hub.Spec.Storage.Metadata = nil
	hub.Spec.Storage.Data = nil
	hub.Spec.Storage.NodeLocalPools = []v1beta2.NodeLocalPoolSpec{parityNodeLocalPool("local-a")}
	return hub
}

func parityMixedHub() *v1beta2.GarageCluster {
	hub := parityStorageHub()
	hub.Spec.Storage.NodeLocalPools = []v1beta2.NodeLocalPoolSpec{parityNodeLocalPool("local-a")}
	return hub
}

func parityEdgeGatewayHub() *v1beta2.GarageCluster {
	return &v1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: parityClusterName, Namespace: testNS, Generation: 1},
		Spec: v1beta2.GarageClusterSpec{
			Gateway:     &v1beta2.GatewaySpec{Replicas: 2},
			ConnectTo:   &v1beta2.ConnectToConfig{ClusterRef: &v1beta2.ClusterReference{Name: "store"}},
			Replication: &v1beta2.ReplicationConfig{Factor: 3},
			Admin:       parityAdmin(),
		},
	}
}

func parityHandleHub() *v1beta2.GarageCluster {
	return &v1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: parityClusterName, Namespace: testNS, Generation: 1},
		Spec: v1beta2.GarageClusterSpec{
			ConnectTo: &v1beta2.ConnectToConfig{ClusterRef: &v1beta2.ClusterReference{Name: "store"}},
			Admin:     parityAdmin(),
		},
	}
}

func parityFederatedHub() *v1beta2.GarageCluster {
	hub := parityStorageHub()
	hub.Spec.Zone = "site-a"
	hub.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "garage-rpc"}, Key: "rpc-secret",
	}
	hub.Spec.RemoteClusters = []v1beta2.RemoteClusterConfig{{
		Name: "site-b", Zone: "site-b",
		Connection: v1beta2.RemoteClusterConnection{AdminAPIEndpoint: "http://garage.site-b.example.net:3903"},
	}}
	return hub
}

// markParityDrainReady makes the stored object look fully converged so the
// positive-capacity removal gates can be exercised.
func markParityDrainReady(hub *v1beta2.GarageCluster) {
	hub.Status.Conditions = []metav1.Condition{{
		Type: "StorageRolloutReady", Status: metav1.ConditionTrue,
		Reason: "Converged", ObservedGeneration: hub.Generation,
	}}
	hub.Status.Health = &v1beta2.ClusterHealth{
		Status: healthStatusHealthy, Healthy: true, Available: true,
		StorageNodes: 3, StorageNodesOK: 3,
		Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 256,
	}
}

// parityMutate runs an incoming v1beta2 object through both mutating webhooks
// in the order the API server does under matchPolicy: Equivalent: the v1beta2
// defaulter on the hub, then the v1beta1 defaulter on the converted view,
// converted back to the hub.
func parityMutate(t *testing.T, hub *v1beta2.GarageCluster) *v1beta2.GarageCluster {
	t.Helper()
	out := hub.DeepCopy()
	if err := (&v1beta2.GarageClusterDefaulter{}).Default(context.Background(), out); err != nil {
		t.Fatalf("v1beta2 Default: %v", err)
	}
	view := &GarageCluster{}
	if err := view.ConvertFrom(out); err != nil {
		t.Fatalf("ConvertFrom for v1beta1 defaulting: %v", err)
	}
	if err := (&GarageClusterDefaulter{}).Default(context.Background(), view); err != nil {
		t.Fatalf("v1beta1 Default: %v", err)
	}
	back := &v1beta2.GarageCluster{}
	if err := view.ConvertTo(back); err != nil {
		t.Fatalf("ConvertTo after v1beta1 defaulting: %v", err)
	}
	return back
}

func parityView(t *testing.T, hub *v1beta2.GarageCluster) *GarageCluster {
	t.Helper()
	view := &GarageCluster{}
	if err := view.ConvertFrom(hub.DeepCopy()); err != nil {
		t.Fatalf("ConvertFrom: %v", err)
	}
	return view
}

type parityVerdict struct {
	v1beta2Err error
	v1beta1Err error
}

func (v parityVerdict) String() string {
	return fmt.Sprintf("v1beta2=%s v1beta1=%s", verdictString(v.v1beta2Err), verdictString(v.v1beta1Err))
}

func verdictString(err error) string {
	if err == nil {
		return "allow"
	}
	return "deny(" + err.Error() + ")"
}

func parityCreate(t *testing.T, incoming *v1beta2.GarageCluster) parityVerdict {
	t.Helper()
	hub := parityMutate(t, incoming)
	_, v2Err := (&v1beta2.GarageClusterValidator{}).ValidateCreate(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Create), hub.DeepCopy())
	_, v1Err := (&GarageClusterValidator{}).ValidateCreate(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Create), parityView(t, hub))
	return parityVerdict{v1beta2Err: v2Err, v1beta1Err: v1Err}
}

// parityUpdate validates stored -> incoming where stored is what etcd holds
// (already defaulted) and incoming is the client's v1beta2 PUT body.
func parityUpdate(t *testing.T, stored, incoming *v1beta2.GarageCluster) parityVerdict {
	t.Helper()
	newHub := parityMutate(t, incoming)
	_, v2Err := (&v1beta2.GarageClusterValidator{}).ValidateUpdate(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Update), stored.DeepCopy(), newHub.DeepCopy())
	_, v1Err := (&GarageClusterValidator{}).ValidateUpdate(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Update), parityView(t, stored), parityView(t, newHub))
	return parityVerdict{v1beta2Err: v2Err, v1beta1Err: v1Err}
}

// storedParityHub returns a base object as it would sit in etcd after a
// successful create through both webhooks.
func storedParityHub(t *testing.T, base func() *v1beta2.GarageCluster, prepare func(*v1beta2.GarageCluster)) *v1beta2.GarageCluster {
	t.Helper()
	hub := base()
	if prepare != nil {
		prepare(hub)
	}
	verdict := parityCreate(t, hub)
	if verdict.v1beta2Err != nil || verdict.v1beta1Err != nil {
		t.Fatalf("stored fixture is not admissible: %s", verdict)
	}
	stored := parityMutate(t, hub)
	markParityDrainReady(stored)
	return stored
}

type parityCreateCase struct {
	name      string
	base      func() *v1beta2.GarageCluster
	mutate    func(*v1beta2.GarageCluster)
	wantAllow bool
}

func TestGarageClusterWebhookParity_Create(t *testing.T) {
	cases := []parityCreateCase{
		{name: "storage Auto", base: parityStorageHub, wantAllow: true},
		{name: "storage Manual cluster", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "top-level Auto + storage.layoutPolicy Manual", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual }},
		{name: "storage.layoutPolicy Manual without default volumes", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			}},
		{name: "Auto storage missing data volume", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Data = nil }},
		{name: "unified storage + gateway Auto", base: parityUnifiedHub, wantAllow: true},
		{name: "unified, cluster Manual (gateway Manual)", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "unified, storage Manual + gateway Auto", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual }},
		{name: "unified, gateway replicas 0", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 0 }},
		{name: "unified, gateway over replica bound", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 51 }},
		{name: "unified, long name overflows gateway GarageNode", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Name = strings.Repeat("g", 52) }},
		{name: "edge gateway", base: parityEdgeGatewayHub, wantAllow: true},
		{name: "edge gateway Manual", base: parityEdgeGatewayHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "management handle", base: parityHandleHub, wantAllow: true},
		{name: "node-local-only replicas 0", base: parityNodeLocalOnlyHub, wantAllow: true},
		{name: "node-local-only, storage Manual", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual }},
		{name: "node-local-only, cluster Manual", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "node-local-only + gateway", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway = &v1beta2.GatewaySpec{Replicas: 1} }},
		{name: "mixed default pool + node-local", base: parityMixedHub, wantAllow: true},
		{name: "mixed, storage Manual default pool + node-local", base: parityMixedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			}},
		{name: "federated site", base: parityFederatedHub, wantAllow: true},
		{name: "federated node-local-only site", base: parityFederatedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 0
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
				h.Spec.Storage.NodeLocalPools = []v1beta2.NodeLocalPoolSpec{parityNodeLocalPool("local-a")}
			}},
		{name: "federated Drain without AssumeConsistent", base: parityFederatedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.DeletionPolicy = v1beta2.DeletionPolicyDrain }},
		{name: "federated Drain with AssumeConsistent", base: parityFederatedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.DeletionPolicy = v1beta2.DeletionPolicyDrain
				h.Spec.LayoutManagement = &v1beta2.LayoutManagementConfig{Drain: &v1beta2.StorageDrainConfig{
					UnverifiedPeersPolicy: v1beta2.StorageDrainUnverifiedPeersAssumeConsistent,
				}}
			}},
		{name: "database engine sqlite", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Database = &v1beta2.DatabaseConfig{Engine: "sqlite"} }},
		{name: "replication factor 1", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Replication.Factor = 1 }},
		{name: "consistency dangerous", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Replication.ConsistencyMode = "dangerous" }},
		{name: "storage over replica bound", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 51 }},
		{name: "invalid DNS name", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Name = "Parity_Bad" }},
		{name: "storage replicas 0 Auto without volumes or pools", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 0
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			}},
		{name: "storage replicas 0 Auto keeping volumes", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 0 }},
		{name: "zoneFrom valid label", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ZoneFrom = &v1beta2.ZoneSource{NodeLabel: "topology.kubernetes.io/zone"}
			}},
		{name: "zoneFrom invalid label key", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.ZoneFrom = &v1beta2.ZoneSource{NodeLabel: "not a label!"} }},
		{name: "node-local-only with publicEndpoint", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.PublicEndpoint = &v1beta2.PublicEndpointConfig{Type: "LoadBalancer"}
			}},
		{name: "node-local pools without admin token", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Admin = nil }},
		{name: "federated node-local pools with zoneFrom", base: parityFederatedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ZoneFrom = &v1beta2.ZoneSource{NodeLabel: "topology.kubernetes.io/zone"}
				h.Spec.Storage.NodeLocalPools = []v1beta2.NodeLocalPoolSpec{parityNodeLocalPool("local-a")}
			}},
		{name: "unified, gateway metadata PVC", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			}},
		{name: "unified, gateway metadata under cluster Manual", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.LayoutPolicy = layoutPolicyManual
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			}},
		{name: "unified, gateway metadata under storage-only Manual", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			}},
		{name: "unified, gateway metadata paths", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{
					Size:  parityQuantity("1Gi"),
					Paths: []v1beta2.DataPath{{Path: "/data/a", Capacity: parityQuantity("1Gi")}},
				}
			}},
		{name: "unified, gateway reserved env", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Env = []corev1.EnvVar{{Name: "GARAGE_RPC_SECRET", Value: "x"}}
			}},
		{name: "unified, gateway reserved pod label", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.PodLabels = map[string]string{"app.kubernetes.io/instance": "other"}
			}},
		{name: "node-local pool reserved env", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools[0].PodTemplate = &v1beta2.NodeLocalPoolPodTemplate{
					Env: []corev1.EnvVar{{Name: "GARAGE_RPC_SECRET", Value: "x"}},
				}
			}},
		{name: "storage + connectTo", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ConnectTo = &v1beta2.ConnectToConfig{ClusterRef: &v1beta2.ClusterReference{Name: "store"}}
			}},
		{name: "edge gateway with adminApiEndpoint only", base: parityEdgeGatewayHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ConnectTo = &v1beta2.ConnectToConfig{AdminAPIEndpoint: "http://garage.example.net:3903"}
			}},
		{name: "edge gateway cross-namespace clusterRef", base: parityEdgeGatewayHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.ConnectTo.ClusterRef.Namespace = "other" }},
		{name: "handle with rpcSecretRef only", base: parityHandleHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ConnectTo = &v1beta2.ConnectToConfig{RPCSecretRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "rpc"}, Key: "rpc-secret",
				}}
			}},
		{name: "handle with adminApiEndpoint and token", base: parityHandleHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ConnectTo = &v1beta2.ConnectToConfig{
					AdminAPIEndpoint: "http://garage.example.net:3903",
					AdminTokenSecretRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "admin"}, Key: "token",
					},
				}
			}},
		{name: "zone redundancy AtLeast above factor", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				n := 4
				h.Spec.Replication.ZoneRedundancyMode = "AtLeast"
				h.Spec.Replication.ZoneRedundancyMinZones = &n
			}},
		{name: "storage PDB", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.PodDisruptionBudget = &v1beta2.PodDisruptionBudgetConfig{Enabled: true}
			}},
		{name: "s3 api custom region", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.S3API = &v1beta2.S3APIConfig{Region: "eu-west-1"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := tc.base()
			if tc.mutate != nil {
				tc.mutate(hub)
			}
			verdict := parityCreate(t, hub)
			assertParity(t, verdict, tc.wantAllow)
		})
	}
}

type parityUpdateCase struct {
	name    string
	base    func() *v1beta2.GarageCluster
	prepare func(*v1beta2.GarageCluster)
	// legacy is applied to the stored object after admission, for state that a
	// released operator version wrote and current create validation refuses.
	legacy    func(*v1beta2.GarageCluster)
	mutate    func(*v1beta2.GarageCluster)
	wantAllow bool
}

func TestGarageClusterWebhookParity_Update(t *testing.T) {
	consistent := func(h *v1beta2.GarageCluster) { h.Spec.Replication.ConsistencyMode = consistencyModeConsistent }
	cases := []parityUpdateCase{
		{name: "no-op metadata update", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Finalizers = []string{"example.test/cleanup"} }},
		{name: "scale up storage", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 4 }},
		{name: "scale down Auto storage", base: parityStorageHub, wantAllow: true, prepare: consistent,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 2 }},
		{name: "scale down Auto storage with config change", base: parityStorageHub, wantAllow: false, prepare: consistent,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 2
				h.Spec.Image = "dxflrs/garage:v2.1.0"
			}},
		{name: "storage replicas 0 under storage Manual", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 0 }},
		{name: "storage replicas change under storage Manual with config change", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 1
				h.Spec.Image = "dxflrs/garage:v2.1.0"
			}},
		{name: "storage Manual without default volumes: image change", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Image = "dxflrs/garage:v2.1.0" }},
		{name: "cluster Manual without default volumes: image change", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.LayoutPolicy = layoutPolicyManual
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Image = "dxflrs/garage:v2.1.0" }},
		{name: "cluster Auto -> Manual", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "cluster Manual -> Auto", base: parityStorageHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyAuto }},
		{name: "storage Auto -> Manual override", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual }},
		{name: "storage Manual override -> Auto", base: parityStorageHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyAuto }},
		{name: "storage Manual override cleared (inherits Auto)", base: parityStorageHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = "" }},
		{name: "unified: add gateway tier (Storage -> Unified)", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway = &v1beta2.GatewaySpec{Replicas: 1} }},
		{name: "unified: scale gateway", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 3 }},
		{name: "unified: remove gateway tier (Unified -> Storage)", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway = nil }},
		{name: "unified storage Manual: gateway scale", base: parityUnifiedHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 4 }},
		{name: "unified: cluster Auto -> Manual (gateway Manual)", base: parityUnifiedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "node-local-only: add pool", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools = append(h.Spec.Storage.NodeLocalPools, parityNodeLocalPool("local-b"))
			}},
		{name: "node-local-only: change pool capacity", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.NodeLocalPools[0].Capacity = parityQuantity("600Gi") }},
		{name: "node-local-only: change pool metadata hostPath", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools[0].Metadata.HostPath = "/var/lib/garage/other/meta"
			}},
		{name: "node-local-only: remove pool", base: parityNodeLocalOnlyHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools = append(h.Spec.Storage.NodeLocalPools, parityNodeLocalPool("local-b"))
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.NodeLocalPools = h.Spec.Storage.NodeLocalPools[:1] }},
		{name: "node-local-only: storage Manual -> Auto", base: parityNodeLocalOnlyHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyAuto }},
		// Retained PVCs from an earlier scale-down may still exist at replicas 0,
		// so volumes and replicas cannot appear in the same update.
		{name: "node-local-only: add default pool replicas and volumes at once", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 3
				h.Spec.Storage.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity(test10Gi)}
				h.Spec.Storage.Data = &v1beta2.VolumeConfig{Size: parityQuantity("100Gi")}
			}},
		{name: "node-local-only: add default pool volumes at replicas 0", base: parityNodeLocalOnlyHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity(test10Gi)}
				h.Spec.Storage.Data = &v1beta2.VolumeConfig{Size: parityQuantity("100Gi")}
			}},
		{name: "node-local-only with volumes: scale default pool up", base: parityNodeLocalOnlyHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity(test10Gi)}
				h.Spec.Storage.Data = &v1beta2.VolumeConfig{Size: parityQuantity("100Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 3 }},
		{name: "mixed: retire default pool to 0", base: parityMixedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 0 }},
		{name: "mixed storage Manual: change default replicas", base: parityMixedHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 0 }},
		{name: "federated: add remote", base: parityFederatedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.RemoteClusters = append(h.Spec.RemoteClusters, v1beta2.RemoteClusterConfig{
					Name: "site-c", Zone: "site-c",
					Connection: v1beta2.RemoteClusterConnection{AdminAPIEndpoint: "http://garage.site-c.example.net:3903"},
				})
			}},
		{name: "federated: scale down without AssumeConsistent", base: parityFederatedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 2 }},
		{name: "federated storage Manual: scale down", base: parityFederatedHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 2 }},
		{name: "database engine change", base: parityStorageHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Database = &v1beta2.DatabaseConfig{Engine: "lmdb"} },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Database.Engine = "sqlite" }},
		{name: "database engine set explicitly to default", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Database = &v1beta2.DatabaseConfig{Engine: "lmdb"} }},
		{name: "replication factor change without migration", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Replication.Factor = 2 }},
		{name: "consistency mode change", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Replication.ConsistencyMode = "degraded" }},
		{name: "image change", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Image = "dxflrs/garage:v2.1.0" }},
		{name: "metadata volume shrink", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Metadata.Size = parityQuantity("5Gi") }},
		{name: "storage Manual: metadata volume shrink", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual },
			mutate:  func(h *v1beta2.GarageCluster) { h.Spec.Storage.Metadata.Size = parityQuantity("5Gi") }},
		{name: "edge gateway: scale", base: parityEdgeGatewayHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 3 }},
		{name: "edge gateway: Auto -> Manual", base: parityEdgeGatewayHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual }},
		{name: "storage Auto at 0 replicas: drop volumes", base: parityStorageHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.Storage.Replicas = 0 },
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
			}},
		{name: "unified: gateway metadata topology change with live gateway", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			}},
		{name: "unified: gateway metadata shrink", base: parityUnifiedHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("2Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Metadata.Size = parityQuantity("1Gi") }},
		{name: "unified: gateway metadata grow", base: parityUnifiedHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Metadata.Size = parityQuantity("2Gi") }},
		{name: "unified: gateway over replica bound", base: parityUnifiedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 51 }},
		{name: "edge gateway: metadata change with live replicas", base: parityEdgeGatewayHub, wantAllow: false,
			prepare: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Metadata.Size = parityQuantity("2Gi") }},
		{name: "edge gateway Manual: drop legacy metadata", base: parityEdgeGatewayHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual },
			legacy: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Metadata = nil }},
		{name: "edge gateway Manual: legacy metadata unchanged, scale", base: parityEdgeGatewayHub, wantAllow: true,
			prepare: func(h *v1beta2.GarageCluster) { h.Spec.LayoutPolicy = layoutPolicyManual },
			legacy: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Metadata = &v1beta2.VolumeConfig{Size: parityQuantity("1Gi")}
			},
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Gateway.Replicas = 3 }},
		{name: "RPC secret source change", base: parityStorageHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "other-rpc"}, Key: "rpc-secret",
				}
			}},
		{name: "legacy GARAGE_RPC_SECRET migration staging", base: parityStorageHub, wantAllow: true,
			legacy: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Env = []corev1.EnvVar{{Name: "GARAGE_RPC_SECRET", Value: strings.Repeat("a", 64)}}
			},
			mutate: func(h *v1beta2.GarageCluster) {
				h.Annotations = map[string]string{"garage.rajsingh.info/migrate-legacy-rpc-secret": "true"}
				h.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "migrated-rpc"}, Key: "rpc-secret",
				}
			}},
		{name: "legacy GARAGE_RPC_SECRET migration on unified cluster", base: parityUnifiedHub, wantAllow: true,
			legacy: func(h *v1beta2.GarageCluster) {
				h.Spec.Gateway.Env = []corev1.EnvVar{{Name: "GARAGE_RPC_SECRET", Value: strings.Repeat("a", 64)}}
			},
			mutate: func(h *v1beta2.GarageCluster) {
				h.Annotations = map[string]string{"garage.rajsingh.info/migrate-legacy-rpc-secret": "true"}
				h.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "migrated-rpc"}, Key: "rpc-secret",
				}
			}},
		{name: "legacy GARAGE_RPC_SECRET migration with an extra change", base: parityStorageHub, wantAllow: false,
			legacy: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Env = []corev1.EnvVar{{Name: "GARAGE_RPC_SECRET", Value: strings.Repeat("a", 64)}}
			},
			mutate: func(h *v1beta2.GarageCluster) {
				h.Annotations = map[string]string{"garage.rajsingh.info/migrate-legacy-rpc-secret": "true"}
				h.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "migrated-rpc"}, Key: "rpc-secret",
				}
				h.Spec.Image = "dxflrs/garage:v2.1.0"
			}},
		{name: "zoneFrom add on Auto storage", base: parityStorageHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.ZoneFrom = &v1beta2.ZoneSource{NodeLabel: "topology.kubernetes.io/zone"}
			}},
		{name: "node-local-only: loosen metadata hostPathType", base: parityNodeLocalOnlyHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools[0].Metadata.HostPathType = corev1.HostPathDirectoryOrCreate
			}},
		{name: "node-local-only: change selector", base: parityNodeLocalOnlyHub, wantAllow: true, prepare: consistent,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.NodeLocalPools[0].Selector.MatchLabels["storage.example.com/garage-pool"] = "other"
			}},
		{name: "handle: attach admin endpoint", base: parityHandleHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.Image = "dxflrs/garage:v2.1.0" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := storedParityHub(t, tc.base, tc.prepare)
			if tc.legacy != nil {
				tc.legacy(stored)
			}
			incoming := stored.DeepCopy()
			incoming.Generation++
			tc.mutate(incoming)
			verdict := parityUpdate(t, stored, incoming)
			assertParity(t, verdict, tc.wantAllow)
		})
	}
}

func assertParity(t *testing.T, verdict parityVerdict, wantAllow bool) {
	t.Helper()
	v2Allow := verdict.v1beta2Err == nil
	v1Allow := verdict.v1beta1Err == nil
	if v2Allow != v1Allow {
		t.Fatalf("validators disagree under matchPolicy Equivalent: %s", verdict)
	}
	if v2Allow != wantAllow {
		t.Fatalf("both validators returned allow=%v, scenario expects allow=%v: %s", v2Allow, wantAllow, verdict)
	}
}

// parityCreateFromV1Beta1 runs a v1beta1 create through the Equivalent
// pipeline: both defaulters, then each validator on its own version's form.
func parityCreateFromV1Beta1(t *testing.T, incoming *GarageCluster) parityVerdict {
	t.Helper()
	view := incoming.DeepCopy()
	if err := (&GarageClusterDefaulter{}).Default(context.Background(), view); err != nil {
		t.Fatalf("v1beta1 Default: %v", err)
	}
	hub := &v1beta2.GarageCluster{}
	if err := view.DeepCopy().ConvertTo(hub); err != nil {
		t.Fatalf("ConvertTo: %v", err)
	}
	hub = parityMutate(t, hub)
	_, v2Err := (&v1beta2.GarageClusterValidator{}).ValidateCreate(
		parityRequestContext(GroupVersion.Version, admissionv1.Create), hub.DeepCopy())
	_, v1Err := (&GarageClusterValidator{}).ValidateCreate(
		parityRequestContext(GroupVersion.Version, admissionv1.Create), parityView(t, hub))
	return parityVerdict{v1beta2Err: v2Err, v1beta1Err: v1Err}
}

// TestGarageClusterWebhookParity_Samples admits every shipped GarageCluster
// sample, in either API version, through both validators. A sample that one
// version rejects is either a broken example or a parity bug.
func TestGarageClusterWebhookParity_Samples(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "garage_v1beta*_garagecluster*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no GarageCluster samples found")
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, doc := range strings.Split(string(raw), "\n---") {
			var meta metav1.TypeMeta
			if err := yaml.Unmarshal([]byte(doc), &meta); err != nil {
				t.Fatalf("%s[%d]: %v", path, i, err)
			}
			if meta.Kind != "GarageCluster" {
				continue
			}
			t.Run(fmt.Sprintf("%s[%d]", filepath.Base(path), i), func(t *testing.T) {
				var verdict parityVerdict
				switch meta.APIVersion {
				case GroupVersion.String():
					obj := &GarageCluster{}
					if err := yaml.UnmarshalStrict([]byte(doc), obj); err != nil {
						t.Fatalf("decode: %v", err)
					}
					verdict = parityCreateFromV1Beta1(t, obj)
				case v1beta2.GroupVersion.String():
					obj := &v1beta2.GarageCluster{}
					if err := yaml.UnmarshalStrict([]byte(doc), obj); err != nil {
						t.Fatalf("decode: %v", err)
					}
					verdict = parityCreate(t, obj)
				default:
					t.Skipf("unhandled apiVersion %q", meta.APIVersion)
				}
				assertParity(t, verdict, true)
			})
		}
	}
}

func parityDelete(t *testing.T, stored *v1beta2.GarageCluster) parityVerdict {
	t.Helper()
	_, v2Err := (&v1beta2.GarageClusterValidator{}).ValidateDelete(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Delete), stored.DeepCopy())
	_, v1Err := (&GarageClusterValidator{}).ValidateDelete(
		parityRequestContext(v1beta2.GroupVersion.Version, admissionv1.Delete), parityView(t, stored))
	return parityVerdict{v1beta2Err: v2Err, v1beta1Err: v1Err}
}

func parityPreparedDrainHub() *v1beta2.GarageCluster {
	hub := parityFederatedHub()
	hub.UID = "0f6c2a4e-1111-2222-3333-444455556666"
	hub.Annotations = map[string]string{"garage.rajsingh.info/drain": "true"}
	hub.Spec.DeletionPolicy = v1beta2.DeletionPolicyDrain
	hub.Spec.Replication.ConsistencyMode = consistencyModeConsistent
	hub.Spec.LayoutManagement = &v1beta2.LayoutManagementConfig{Drain: &v1beta2.StorageDrainConfig{
		UnverifiedPeersPolicy: v1beta2.StorageDrainUnverifiedPeersAssumeConsistent,
	}}
	started := metav1.NewTime(metav1.Now().Add(-time.Hour))
	completed := metav1.Now()
	hub.Status.StorageDrain = &v1beta2.StorageDrainStatus{
		Actor: v1beta2.StorageDrainActorStatus{
			APIVersion: v1beta2.GroupVersion.String(), Kind: "GarageCluster",
			Namespace: hub.Namespace, Name: hub.Name, UID: string(hub.UID),
		},
		TransactionID:         "txn-1",
		TargetHash:            storagecontract.TargetHash([]string{}, []string{}),
		StartedAt:             started,
		CompletedAt:           &completed,
		RoleRemovalNodeIDs:    []string{},
		RemovedStorageNodeIDs: []string{},
	}
	return hub
}

func TestGarageClusterWebhookParity_Delete(t *testing.T) {
	cases := []struct {
		name      string
		hub       func() *v1beta2.GarageCluster
		mutate    func(*v1beta2.GarageCluster)
		wantAllow bool
	}{
		{name: "standalone storage", hub: parityStorageHub, wantAllow: true},
		{name: "unified storage + gateway", hub: parityUnifiedHub, wantAllow: true},
		{name: "node-local-only", hub: parityNodeLocalOnlyHub, wantAllow: true},
		{name: "edge gateway", hub: parityEdgeGatewayHub, wantAllow: true},
		{name: "management handle", hub: parityHandleHub, wantAllow: true},
		{name: "federated without deletionPolicy", hub: parityFederatedHub, wantAllow: false},
		{name: "federated Destroy", hub: parityFederatedHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.DeletionPolicy = v1beta2.DeletionPolicyDestroy }},
		{name: "federated Drain unprepared", hub: parityFederatedHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Spec.DeletionPolicy = v1beta2.DeletionPolicyDrain }},
		{name: "federated Drain prepared and completed", hub: parityPreparedDrainHub, wantAllow: true},
		{name: "federated node-local-only Drain prepared and completed", hub: parityPreparedDrainHub, wantAllow: true,
			mutate: func(h *v1beta2.GarageCluster) {
				h.Spec.Storage.Replicas = 0
				h.Spec.Storage.Metadata = nil
				h.Spec.Storage.Data = nil
				h.Spec.Storage.NodeLocalPools = []v1beta2.NodeLocalPoolSpec{parityNodeLocalPool("local-a")}
			}},
		{name: "federated Drain token from another apiVersion", hub: parityPreparedDrainHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Status.StorageDrain.Actor.APIVersion = GroupVersion.String() }},
		{name: "federated Drain token not completed", hub: parityPreparedDrainHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Status.StorageDrain.CompletedAt = nil }},
		{name: "federated Drain token for another incarnation", hub: parityPreparedDrainHub, wantAllow: false,
			mutate: func(h *v1beta2.GarageCluster) { h.Status.StorageDrain.Actor.UID = "other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := parityMutate(t, tc.hub())
			if tc.mutate != nil {
				tc.mutate(hub)
			}
			assertParity(t, parityDelete(t, hub), tc.wantAllow)
		})
	}
}
