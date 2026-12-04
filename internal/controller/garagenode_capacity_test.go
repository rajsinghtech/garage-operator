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
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

// uint64 of a negative Quantity wraps to ~1.8e19, which passes Garage's only
// check (capacity >= 1024, garage v2.6.0 src/api/admin/layout.rs:197-199).
func TestDesiredGarageNodeRoleChange_RejectsNonPositiveCapacity(t *testing.T) {
	r := &GarageNodeReconciler{}
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"}}
	for _, capacity := range []string{"-1Gi", "-1", "0", "1023"} {
		q := resource.MustParse(capacity)
		node := &garagev1beta1.GarageNode{
			ObjectMeta: metav1.ObjectMeta{Name: "n", Namespace: "ns"},
			Spec:       garagev1beta1.GarageNodeSpec{Zone: "z", Capacity: &q},
		}
		change, err := r.desiredGarageNodeRoleChange(context.Background(), node, cluster, "id")
		if err == nil || !strings.Contains(err.Error(), "at least 1024 bytes") {
			t.Fatalf("capacity %s produced role change %+v (capacity %v), err %v", capacity, change, change.Capacity, err)
		}
	}
}
