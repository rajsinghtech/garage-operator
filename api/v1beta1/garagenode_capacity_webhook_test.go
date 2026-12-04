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
	"strings"
	"testing"
)

// Garage rejects storage roles below 1 KiB (garage v2.6.0
// src/api/admin/layout.rs:197-199); a negative value wraps when converted.
func TestGarageNodeValidator_RejectsStorageCapacityBelowGarageMinimum(t *testing.T) {
	for _, capacity := range []string{"-1Gi", "0", "1000"} {
		node := vacNode(nil)
		node.Spec.Capacity = mustQty(capacity)
		if _, err := node.validateGarageNode(); err == nil || !strings.Contains(err.Error(), "minimum storage role capacity") {
			t.Fatalf("capacity %s accepted at admission: %v", capacity, err)
		}
		// An unchanged spec (finalizer removal, annotations) must stay updatable.
		if _, err := node.validateGarageNode(true); err != nil && strings.Contains(err.Error(), "minimum storage role capacity") {
			t.Fatalf("unchanged legacy capacity %s blocked an update: %v", capacity, err)
		}
	}
	ok := vacNode(nil)
	ok.Spec.Capacity = mustQty("1Ki")
	if _, err := ok.validateGarageNode(); err != nil {
		t.Fatalf("1Ki rejected: %v", err)
	}
	gw := vacNode(nil)
	gw.Spec.Gateway = true
	gw.Spec.Capacity = mustQty("-1")
	if _, err := gw.validateGarageNode(); err != nil && strings.Contains(err.Error(), "minimum storage role capacity") {
		t.Fatalf("gateway capacity (ignored) rejected: %v", err)
	}
}
