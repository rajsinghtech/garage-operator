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

// TestConvert_HostUsersRoundTrip checks that the top-level hostUsers (#755)
// maps 1:1 between v1beta1 spec.hostUsers and v1beta2 spec.hostUsers for
// storage, edge gateway, unified and node-local pool clusters.
func TestConvert_HostUsersRoundTrip(t *testing.T) {
	shapes := map[string]func() *v1beta2.GarageCluster{
		"storage": func() *v1beta2.GarageCluster {
			return &v1beta2.GarageCluster{Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 1},
			}}
		},
		"edge gateway": func() *v1beta2.GarageCluster {
			return &v1beta2.GarageCluster{Spec: v1beta2.GarageClusterSpec{
				ConnectTo: &v1beta2.ConnectToConfig{BootstrapPeers: []string{"x:3901"}},
				Gateway:   &v1beta2.GatewaySpec{Replicas: 1},
			}}
		},
		"unified": func() *v1beta2.GarageCluster {
			return &v1beta2.GarageCluster{Spec: v1beta2.GarageClusterSpec{
				Storage: &v1beta2.StorageSpec{Replicas: 1},
				Gateway: &v1beta2.GatewaySpec{Replicas: 1},
			}}
		},
		"node-local pool": func() *v1beta2.GarageCluster { return nodeLocalPoolHub() },
	}
	values := map[string]*bool{"unset": nil, "true": ptrBool(true), "false": ptrBool(false)}

	for shape, makeHub := range shapes {
		for name, v := range values {
			t.Run(shape+"/"+name, func(t *testing.T) {
				hub := makeHub()
				hub.ObjectMeta = metav1.ObjectMeta{Name: "c"}
				hub.Spec.HostUsers = v

				view := &GarageCluster{}
				if err := view.ConvertFrom(hub); err != nil {
					t.Fatalf("ConvertFrom: %v", err)
				}
				if !hostUsersEqual(view.Spec.HostUsers, v) {
					t.Fatalf("v1beta1 spec.hostUsers = %v, want %v", view.Spec.HostUsers, v)
				}
				back := &v1beta2.GarageCluster{}
				if err := view.ConvertTo(back); err != nil {
					t.Fatalf("ConvertTo: %v", err)
				}
				if !hostUsersEqual(back.Spec.HostUsers, v) {
					t.Fatalf("v1beta2 spec.hostUsers = %v after round trip, want %v", back.Spec.HostUsers, v)
				}
			})
		}
	}
}
