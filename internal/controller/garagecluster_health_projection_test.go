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
	"strings"
	"testing"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage v2.6.0 answers GetClusterHealth with all-zero counts and status
// "unavailable" while it has no usable layout (src/rpc/system.rs:476-490).
func TestProjectClusterHealth_LayoutNotReadyIsNeitherHealthyNorAvailable(t *testing.T) {
	got := projectClusterHealth(&garage.ClusterHealth{
		Status: "unavailable", KnownNodes: 3, ConnectedNodes: 3,
	})
	if got.Healthy {
		t.Fatalf("Healthy = true for a Garage with no layout; Garage says %q", got.Status)
	}
	if got.Available {
		t.Fatalf("Available = true for a Garage with no layout; Garage says %q", got.Status)
	}
	msg := clusterHealthNotReadyMessage(got)
	if !strings.Contains(msg, "no usable cluster layout") {
		t.Fatalf("Ready message does not explain the missing layout: %q", msg)
	}
}

func TestProjectClusterHealth_MatchesGarageVerdicts(t *testing.T) {
	cases := []struct {
		name               string
		in                 garage.ClusterHealth
		healthy, available bool
	}{
		{"healthy", garage.ClusterHealth{Status: "healthy", StorageNodes: 3, StorageNodesUp: 3, Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 256}, true, true},
		{"degraded one node down", garage.ClusterHealth{Status: "degraded", StorageNodes: 3, StorageNodesUp: 2, Partitions: 256, PartitionsQuorum: 256, PartitionsAllOK: 0}, false, true},
		{"unavailable quorum lost", garage.ClusterHealth{Status: "unavailable", StorageNodes: 3, StorageNodesUp: 1, Partitions: 256, PartitionsQuorum: 0}, false, false},
		{"empty role set", garage.ClusterHealth{Status: "unavailable", StorageNodes: 0, StorageNodesUp: 0, Partitions: 256}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := projectClusterHealth(&tc.in)
			if got.Healthy != tc.healthy || got.Available != tc.available {
				t.Fatalf("Healthy/Available = %v/%v, want %v/%v", got.Healthy, got.Available, tc.healthy, tc.available)
			}
			if got.StorageNodesOK != tc.in.StorageNodesUp || got.Partitions != tc.in.Partitions {
				t.Fatalf("counts not copied: %+v", got)
			}
		})
	}
}
