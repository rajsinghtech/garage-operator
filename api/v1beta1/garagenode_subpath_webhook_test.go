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

func sharedClaimNode(meta, data NodeVolumeConfig) *GarageNode {
	node := vacNode(nil)
	node.Spec.Storage.Metadata = &meta
	node.Spec.Storage.Data = &data
	return node
}

func TestGarageNodeValidator_StorageSubPath(t *testing.T) {
	cases := []struct {
		name    string
		node    *GarageNode
		wantErr string
	}{
		{
			name: "metadata and data share one claim with distinct subPaths",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
			),
		},
		{
			name: "subPath on a single existingClaim volume",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "meta", SubPath: "garage/meta"},
				NodeVolumeConfig{ExistingClaim: "data"},
			),
		},
		{
			name: "same subPath on different claims is fine",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "meta", SubPath: "garage"},
				NodeVolumeConfig{ExistingClaim: "data", SubPath: "garage"},
			),
		},
		{
			name: "no subPath keeps existing behavior",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "meta"},
				NodeVolumeConfig{ExistingClaim: "data"},
			),
		},
		{
			name: "subPath without existingClaim on a dynamic PVC",
			node: sharedClaimNode(
				NodeVolumeConfig{Size: mustQty("1Gi"), SubPath: "metadata"},
				NodeVolumeConfig{Size: mustQty("10Gi")},
			),
			wantErr: "subPath is only valid with existingClaim",
		},
		{
			name: "subPath on EmptyDir",
			node: sharedClaimNode(
				NodeVolumeConfig{Type: VolumeTypeEmptyDir, SubPath: "metadata"},
				NodeVolumeConfig{Size: mustQty("10Gi")},
			),
			wantErr: "subPath is only valid with existingClaim",
		},
		{
			name: "shared claim without subPaths",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage"},
				NodeVolumeConfig{ExistingClaim: "garage"},
			),
			wantErr: "both use existingClaim",
		},
		{
			name: "shared claim with only one subPath",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
				NodeVolumeConfig{ExistingClaim: "garage"},
			),
			wantErr: "both use existingClaim",
		},
		{
			name: "shared claim with identical subPaths",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store"},
			),
			wantErr: "distinct, non-nested",
		},
		{
			name: "shared claim with nested subPaths",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store/data"},
			),
			wantErr: "distinct, non-nested",
		},
		{
			name: "sibling names sharing a prefix are not nested",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "store-data"},
			),
		},
		{
			name: "absolute subPath",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "/metadata"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
			),
			wantErr: "clean relative path",
		},
		{
			name: "parent traversal",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "../metadata"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
			),
			wantErr: "clean relative path",
		},
		{
			name: "trailing slash",
			node: sharedClaimNode(
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata/"},
				NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
			),
			wantErr: "clean relative path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.node.validateGarageNode()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected rejection: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestGarageNodeValidator_StorageSubPathMultiHDD(t *testing.T) {
	node := vacNode(nil)
	node.Spec.Storage.Metadata = &NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"}
	node.Spec.Storage.Data = nil
	node.Spec.Storage.DataPaths = []NodeVolumeConfig{
		{Path: "/data/data-0", ExistingClaim: "garage", SubPath: "data0"},
		{Path: "/data/data-1", ExistingClaim: "garage", SubPath: "data1"},
	}
	if _, err := node.validateGarageNode(); err != nil {
		t.Fatalf("multi-HDD shared claim rejected: %v", err)
	}
	node.Spec.Storage.DataPaths[1].SubPath = "metadata/db"
	if _, err := node.validateGarageNode(); err == nil || !strings.Contains(err.Error(), "distinct, non-nested") {
		t.Fatalf("dataPaths nested under metadata subPath accepted: %v", err)
	}
	node.Spec.Storage.DataPaths[1].SubPath = "data0"
	if _, err := node.validateGarageNode(); err == nil || !strings.Contains(err.Error(), "distinct, non-nested") {
		t.Fatalf("duplicate dataPaths subPath accepted: %v", err)
	}
}

func TestGarageNodeValidator_StorageSubPathImmutable(t *testing.T) {
	oldNode := sharedClaimNode(
		NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
		NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
	)
	newNode := oldNode.DeepCopy()
	if err := validateGarageNodeStorageUpdate(oldNode, newNode); err != nil {
		t.Fatalf("unchanged subPath rejected: %v", err)
	}
	newNode.Spec.Storage.Data.SubPath = "blocks"
	if err := validateGarageNodeStorageUpdate(oldNode, newNode); err == nil {
		t.Fatal("changing subPath on a live GarageNode was accepted")
	}
}
