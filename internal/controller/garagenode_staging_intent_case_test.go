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
	"k8s.io/apimachinery/pkg/runtime"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage reports staged role IDs as lowercase hex (src/api/admin/layout.rs:29-63)
// while a sibling's spec.nodeId may still hold uppercase hex. The staging
// intent must still recognize that sibling's staged role as its own instead
// of blocking every layout write with "not an assignable live GarageNode".
func TestGarageNodeStagingIntentMatchesUppercaseSiblingSpecNodeID(t *testing.T) {
	t.Parallel()
	cluster := &garagev1beta2.GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "garage", Namespace: fbNamespace, UID: "uid-case"},
	}
	siblingID := strings.Repeat("ab", 32)
	capacity := resource.MustParse("10Gi")
	sibling := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "manual-1", Namespace: fbNamespace},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name},
			NodeID:     strings.ToUpper(siblingID),
			Zone:       "zone-a",
			Capacity:   &capacity,
		},
	}
	local := &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "manual-0", Namespace: fbNamespace},
		Spec:       garagev1beta1.GarageNodeSpec{ClusterRef: garagev1beta1.ClusterReference{Name: cluster.Name}},
		Status:     garagev1beta1.GarageNodeStatus{NodeID: fbLocalID},
	}
	scheme := runtime.NewScheme()
	if err := garagev1beta1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := garagev1beta2.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, local, sibling).Build()
	r := &GarageNodeReconciler{Client: kube, APIReader: kube}
	ctx := context.Background()

	staged, err := r.desiredGarageNodeRoleChange(ctx, sibling, cluster, siblingID)
	if err != nil {
		t.Fatal(err)
	}
	desired := fbRole(fbLocalID, fbLocalZone, string(cluster.UID))
	layout := &garage.ClusterLayout{Version: 3, StagedRoleChanges: []garage.NodeRoleChange{staged}}

	intended, err := r.garageNodeStagingIntent(ctx, cluster, layout, desired, nil)
	if err != nil {
		t.Fatalf("staging intent refused a sibling's own staged role because of ID case: %v", err)
	}
	if len(intended) != 2 || !sameStagedRoleChange(intended[1], staged) {
		t.Fatalf("intended = %+v, want [local desired, sibling staged]", intended)
	}
}
