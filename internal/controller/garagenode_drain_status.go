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
	"fmt"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

// garageNodeDrainSuspendedBy names the suspension that freezes this node's
// layout reconciliation, or returns "" when none applies. It mirrors the
// maintenance gate in Reconcile so drain preparation (which removes the
// node's Garage role) honors the same contract (#696).
func garageNodeDrainSuspendedBy(node *garagev1beta1.GarageNode, cluster *garagev1beta2.GarageCluster) string {
	if node == nil {
		return ""
	}
	if node.Spec.Maintenance != nil && node.Spec.Maintenance.Suspended {
		return "spec.maintenance.suspended is true"
	}
	if cluster != nil && cluster.Spec.Maintenance != nil && cluster.Spec.Maintenance.Suspended {
		return "the parent GarageCluster spec.maintenance.suspended is true"
	}
	if op, ok := node.Annotations[garagev1beta1.AnnotationOperatorSuspended]; ok {
		return fmt.Sprintf("operation %q has suspended this node", op)
	}
	return ""
}
