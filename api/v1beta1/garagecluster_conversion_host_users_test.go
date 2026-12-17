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

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

func hostUsersEqual(a, b *bool) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// TestConvert_HostUsersRoundTrip checks that hostUsers (#755) survives a
// v1beta2 -> v1beta1 -> v1beta2 conversion for storage, edge gateway, unified
// clusters (gateway tier carried in the conversion annotation) and node-local
// pools, and that a v1beta1 write maps spec.hostUsers onto the active tier.
func TestConvert_HostUsersRoundTrip(t *testing.T) {
	f := ptrBool(false)
	tr := ptrBool(true)

	roundTrip := func(t *testing.T, hub *v1beta2.GarageCluster) *v1beta2.GarageCluster {
		t.Helper()
		view := &GarageCluster{}
		if err := view.ConvertFrom(hub); err != nil {
			t.Fatalf("ConvertFrom: %v", err)
		}
		back := &v1beta2.GarageCluster{}
		if err := view.ConvertTo(back); err != nil {
			t.Fatalf("ConvertTo: %v", err)
		}
		return back
	}

	t.Run("storage", func(t *testing.T) {
		hub := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "s"},
			Spec: v1beta2.GarageClusterSpec{Storage: &v1beta2.StorageSpec{
				Replicas: 1, PodTemplate: v1beta2.PodTemplate{HostUsers: f},
			}},
		}
		view := &GarageCluster{}
		if err := view.ConvertFrom(hub); err != nil {
			t.Fatal(err)
		}
		if !hostUsersEqual(view.Spec.HostUsers, f) {
			t.Fatalf("v1beta1 spec.hostUsers = %v, want false", view.Spec.HostUsers)
		}
		back := roundTrip(t, hub)
		if back.Spec.Storage == nil || !hostUsersEqual(back.Spec.Storage.HostUsers, f) {
			t.Fatalf("storage.hostUsers lost: %+v", back.Spec.Storage)
		}
	})

	t.Run("edge gateway", func(t *testing.T) {
		hub := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "g"},
			Spec: v1beta2.GarageClusterSpec{
				ConnectTo: &v1beta2.ConnectToConfig{BootstrapPeers: []string{"x:3901"}},
				Gateway: &v1beta2.GatewaySpec{
					Replicas: 1, PodTemplate: v1beta2.PodTemplate{HostUsers: f},
				},
			},
		}
		back := roundTrip(t, hub)
		if back.Spec.Gateway == nil || !hostUsersEqual(back.Spec.Gateway.HostUsers, f) {
			t.Fatalf("gateway.hostUsers lost: %+v", back.Spec.Gateway)
		}
	})

	t.Run("unified", func(t *testing.T) {
		hub := &v1beta2.GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "u"},
			Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 1, PodTemplate: v1beta2.PodTemplate{HostUsers: f}},
				Gateway: &v1beta2.GatewaySpec{Replicas: 1, PodTemplate: v1beta2.PodTemplate{HostUsers: tr}},
			},
		}
		back := roundTrip(t, hub)
		if back.Spec.Storage == nil || !hostUsersEqual(back.Spec.Storage.HostUsers, f) {
			t.Fatalf("storage.hostUsers lost: %+v", back.Spec.Storage)
		}
		if back.Spec.Gateway == nil || !hostUsersEqual(back.Spec.Gateway.HostUsers, tr) {
			t.Fatalf("gateway.hostUsers lost: %+v", back.Spec.Gateway)
		}
	})

	t.Run("node-local pool", func(t *testing.T) {
		hub := nodeLocalPoolHub()
		hub.Spec.Storage.NodeLocalPools[0].PodTemplate = &v1beta2.NodeLocalPoolPodTemplate{HostUsers: f}
		back := roundTrip(t, hub)
		pools := back.Spec.Storage.NodeLocalPools
		if len(pools) != 1 || pools[0].PodTemplate == nil || !hostUsersEqual(pools[0].PodTemplate.HostUsers, f) {
			t.Fatalf("nodeLocalPools[].podTemplate.hostUsers lost: %+v", pools)
		}
	})

	t.Run("v1beta1 write", func(t *testing.T) {
		src := &GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: "w"}}
		src.Spec.HostUsers = f
		dst := &v1beta2.GarageCluster{}
		if err := src.ConvertTo(dst); err != nil {
			t.Fatal(err)
		}
		if dst.Spec.Storage == nil || !hostUsersEqual(dst.Spec.Storage.HostUsers, f) {
			t.Fatalf("v1beta1 spec.hostUsers not mapped to storage: %+v", dst.Spec.Storage)
		}
	})
}
