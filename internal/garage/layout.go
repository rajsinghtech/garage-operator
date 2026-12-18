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

package garage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// ClusterLayout represents the Garage cluster layout
type ClusterLayout struct {
	Version           uint64            `json:"version"`
	Roles             []LayoutNodeRole  `json:"roles"`
	Parameters        *LayoutParameters `json:"parameters,omitempty"`
	PartitionSize     uint64            `json:"partitionSize"`
	StagedRoleChanges []NodeRoleChange  `json:"stagedRoleChanges"`
	StagedParameters  *LayoutParameters `json:"stagedParameters,omitempty"`
}

// LayoutNodeRole represents a node's role in the current layout
type LayoutNodeRole struct {
	ID               string   `json:"id"`
	Zone             string   `json:"zone"`
	Tags             []string `json:"tags"`
	Capacity         *uint64  `json:"capacity,omitempty"`
	StoredPartitions *uint64  `json:"storedPartitions,omitempty"`
	UsableCapacity   *uint64  `json:"usableCapacity,omitempty"`
}

// LayoutRole is an alias for backward compatibility with controllers
type LayoutRole = LayoutNodeRole

// GetClusterLayout returns the current cluster layout
func (c *Client) GetClusterLayout(ctx context.Context) (*ClusterLayout, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/GetClusterLayout", nil)
	if err != nil {
		recordClusterLayout(ctx, nil, err)
		return nil, err
	}

	var layout ClusterLayout
	if err := json.Unmarshal(resp, &layout); err != nil {
		err = fmt.Errorf("failed to unmarshal response: %w", err)
		recordClusterLayout(ctx, nil, err)
		return nil, err
	}
	recordClusterLayout(ctx, &layout, nil)

	return &layout, nil
}

// NodeRoleChange represents a change to a node's role in the layout
// Uses untagged enum: either {id, remove: true} or {id, zone, tags, capacity}
// Note: Tags must NOT have omitempty because Garage's untagged enum requires
// the tags field to be present to match the "assign role" variant.
type NodeRoleChange struct {
	ID       string   `json:"id"`
	Zone     string   `json:"zone,omitempty"`
	Capacity *uint64  `json:"capacity,omitempty"`
	Tags     []string `json:"tags"` // No omitempty - Garage requires tags field for enum matching
	Remove   bool     `json:"remove,omitempty"`
}

// UpdateClusterLayoutRequest is the request body for UpdateClusterLayout
type UpdateClusterLayoutRequest struct {
	Roles      []NodeRoleChange  `json:"roles,omitempty"`
	Parameters *LayoutParameters `json:"parameters,omitempty"`
}

// LayoutParameters represents layout computation parameters
type LayoutParameters struct {
	ZoneRedundancy *ZoneRedundancy `json:"zoneRedundancy,omitempty"`
}

// ZoneRedundancy represents zone redundancy settings
// Serializes as either "Maximum" or {"atLeast": n}
type ZoneRedundancy struct {
	Maximum bool
	AtLeast *int
}

// MarshalJSON implements custom JSON marshaling for ZoneRedundancy
// Garage uses camelCase serialization, so Maximum becomes "maximum"
func (z ZoneRedundancy) MarshalJSON() ([]byte, error) {
	if z.Maximum {
		return json.Marshal("maximum")
	}
	if z.AtLeast != nil {
		return json.Marshal(map[string]int{"atLeast": *z.AtLeast})
	}
	return json.Marshal(nil)
}

// UnmarshalJSON implements custom JSON unmarshaling for ZoneRedundancy
// Garage uses lowercase "maximum" in JSON serialization (via serde rename_all = "camelCase")
func (z *ZoneRedundancy) UnmarshalJSON(data []byte) error {
	// Handle null value
	if string(data) == workerStateNull {
		return nil
	}

	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		// Garage only outputs lowercase "maximum" - be strict to match upstream exactly
		if s == "maximum" {
			z.Maximum = true
			return nil
		}
		return fmt.Errorf("invalid ZoneRedundancy string value: %q (expected 'maximum')", s)
	}
	var obj map[string]int
	if err := json.Unmarshal(data, &obj); err == nil {
		if v, ok := obj["atLeast"]; ok {
			// Basic sanity check - Garage API also validates atLeast <= replication_factor
			// (see src/api/admin/layout.rs:217-227)
			if v < 1 {
				return fmt.Errorf("invalid ZoneRedundancy atLeast value: %d (must be >= 1)", v)
			}
			z.AtLeast = &v
			return nil
		}
		return fmt.Errorf("invalid ZoneRedundancy object: missing 'atLeast' key")
	}
	return fmt.Errorf("invalid ZoneRedundancy format: expected string 'maximum' or object {\"atLeast\": n}")
}

// UpdateClusterLayout stages layout changes
func (c *Client) UpdateClusterLayout(ctx context.Context, roles []NodeRoleChange) error {
	if err := guardLayoutWrite(ctx, LayoutOpUpdate); err != nil {
		return err
	}
	req := UpdateClusterLayoutRequest{Roles: roles}
	_, err := c.doRequest(ctx, http.MethodPost, "/v2/UpdateClusterLayout", req)
	return err
}

// UpdateClusterLayoutWithParams stages layout changes with parameters
func (c *Client) UpdateClusterLayoutWithParams(ctx context.Context, req UpdateClusterLayoutRequest) error {
	if err := guardLayoutWrite(ctx, LayoutOpUpdateParams); err != nil {
		return err
	}
	_, err := c.doRequest(ctx, http.MethodPost, "/v2/UpdateClusterLayout", req)
	return err
}

// ApplyLayoutRequest is the request to apply staged layout changes
type ApplyLayoutRequest struct {
	Version uint64 `json:"version"`
}

// ApplyClusterLayout applies staged layout changes
func (c *Client) ApplyClusterLayout(ctx context.Context, version uint64) error {
	if err := guardLayoutWrite(ctx, LayoutOpApply); err != nil {
		return err
	}
	// Even a failed apply may have committed; drop any recorded layout.
	invalidateRecordedClusterLayout(ctx)
	_, err := c.doRequest(ctx, http.MethodPost, "/v2/ApplyClusterLayout", ApplyLayoutRequest{Version: version})
	invalidateRecordedClusterLayout(ctx)
	return err
}

// ApplyStagedLayoutChanges commits whatever layout changes are currently staged.
// Callers must hold the per-GarageCluster layout mutation coordinator across
// staging and this apply.
//
// Two upstream facts make a naive `ApplyClusterLayout(version+1)` wrong (verified
// against Garage v2.3.0):
//
//  1. ApplyClusterLayout ALWAYS increments the version with no no-op
//     short-circuit (src/rpc/layout/version.rs:290-303). Applying when nothing
//     is staged churns the version + layout gossip pointlessly. So we read the
//     layout first and return early when nothing is staged.
//
// A version-mismatch rejection is a generic HTTP 500 rather than a conflict.
// We intentionally return it. Seeing a newer version is not proof that this
// caller's requested role mutation was included in that version; the caller
// must re-read roles on its next coordinated reconcile.
func (c *Client) ApplyStagedLayoutChanges(ctx context.Context) error {
	if err := guardLayoutWrite(ctx, LayoutOpApplyStaged); err != nil {
		return err
	}
	layout, err := c.GetClusterLayout(ctx)
	if err != nil {
		return err
	}
	if len(layout.StagedRoleChanges) == 0 && layout.StagedParameters == nil {
		// Nothing to apply — do not bump the version.
		return nil
	}
	target := layout.Version + 1
	return c.ApplyClusterLayout(ctx, target)
}

// RevertClusterLayout reverts staged layout changes
func (c *Client) RevertClusterLayout(ctx context.Context) error {
	if err := guardLayoutWrite(ctx, LayoutOpRevert); err != nil {
		return err
	}
	_, err := c.doRequest(ctx, http.MethodPost, "/v2/RevertClusterLayout", nil)
	return err
}

// SkipDeadNodesRequest is the request to skip dead nodes in draining layout versions
type SkipDeadNodesRequest struct {
	// Version is the layout version to assume is up-to-date (usually current version)
	Version uint64 `json:"version"`
	// AllowMissingData allows skipping even if quorum is missing (may cause data loss)
	AllowMissingData bool `json:"allowMissingData"`
}

// SkipDeadNodesResponse is the response from ClusterLayoutSkipDeadNodes
type SkipDeadNodesResponse struct {
	// AckUpdated contains node IDs whose ACK tracker was updated
	AckUpdated []string `json:"ackUpdated"`
	// SyncUpdated contains node IDs whose SYNC tracker was updated (only if AllowMissingData)
	SyncUpdated []string `json:"syncUpdated"`
}

// ClusterLayoutSkipDeadNodes marks dead/removed nodes as synced to unblock draining layout versions.
// This is useful when nodes are permanently removed and will never acknowledge syncing.
// AllowMissingData is global to the referenced layout version. Callers must
// reserve true for an explicit administrator acknowledgement; even when the
// intended target is a gateway it can force unrelated storage trackers synced.
func (c *Client) ClusterLayoutSkipDeadNodes(ctx context.Context, req SkipDeadNodesRequest) (*SkipDeadNodesResponse, error) {
	if err := guardLayoutWrite(ctx, LayoutOpSkipDeadNodes); err != nil {
		return nil, err
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/ClusterLayoutSkipDeadNodes", req)
	if err != nil {
		return nil, err
	}

	var result SkipDeadNodesResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &result, nil
}

// LayoutVersionStatus represents the status of a layout version
type LayoutVersionStatus string

const (
	LayoutVersionStatusCurrent    LayoutVersionStatus = "Current"
	LayoutVersionStatusDraining   LayoutVersionStatus = "Draining"
	LayoutVersionStatusHistorical LayoutVersionStatus = "Historical"
)

// LayoutVersion represents a version in the layout history
type LayoutVersion struct {
	Version      uint64              `json:"version"`
	Status       LayoutVersionStatus `json:"status"`
	StorageNodes int                 `json:"storageNodes"`
	GatewayNodes int                 `json:"gatewayNodes"`
}

// NodeUpdateTrackers contains the update tracker values for a node
type NodeUpdateTrackers struct {
	Ack     uint64 `json:"ack"`
	Sync    uint64 `json:"sync"`
	SyncAck uint64 `json:"syncAck"`
}

// LayoutHistoryResponse is the response from GetClusterLayoutHistory
type LayoutHistoryResponse struct {
	CurrentVersion uint64                        `json:"currentVersion"`
	MinAck         uint64                        `json:"minAck"`
	Versions       []LayoutVersion               `json:"versions"`
	UpdateTrackers map[string]NodeUpdateTrackers `json:"updateTrackers,omitempty"`
}

// GetClusterLayoutHistory returns the layout version history including draining status
func (c *Client) GetClusterLayoutHistory(ctx context.Context) (*LayoutHistoryResponse, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/GetClusterLayoutHistory", nil)
	if err != nil {
		return nil, err
	}

	var history LayoutHistoryResponse
	if err := json.Unmarshal(resp, &history); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &history, nil
}

// DataMigrationSettled reports whether every node Garage is tracking has
// completed a full table sync at the current layout version — i.e. the data
// movement a draining version exists to cover is finished, and only Garage's
// internal bookkeeping still trails.
//
// The distinction matters because "Draining" does not mean "still moving data".
// Upstream retires a version when sync_ack_map advances past it
// (LayoutHistory::cleanup_old_versions), and sync_ack_map is only ever written by
// LayoutHelper::update_update_trackers, which runs at startup and on merging a
// peer advertisement — nothing else. sync_table_until sets sync_map and
// broadcasts, but does not update sync_ack_map locally. A cluster with no peers
// therefore has no trigger: on a single-node cluster in `consistent` mode the
// previous version reports Draining until the process restarts, forever, even
// with an empty dataset. Multi-node clusters escape only because each peer's
// broadcast drives the others' merge path.
//
// sync_map is the honest progress signal: sync_table_until advances it to
// ack_map_min once every table's full sync completes (src/table/sync.rs), so
// Sync >= CurrentVersion means each tracked node holds what the current layout
// assigns it. A node that is gone never advances, so a genuinely dead peer still
// reports unsettled and still requires the explicit skip-dead-nodes recovery.
func (h *LayoutHistoryResponse) DataMigrationSettled() bool {
	// Garage attaches the trackers iff more than one version is live, and a
	// Draining entry is by definition a live non-current version, so any caller
	// that got here has them. Silence from an unexpected Garage proves nothing —
	// stay conservative rather than read it as done. Reading tracker absence as
	// a per-node verdict is what wedged the node cycle in #304.
	if len(h.UpdateTrackers) == 0 {
		return false
	}
	for _, t := range h.UpdateTrackers {
		if t.Sync < h.CurrentVersion {
			return false
		}
	}
	return true
}

// GetDrainingVersions returns all layout versions currently in Draining status
func (h *LayoutHistoryResponse) GetDrainingVersions() []LayoutVersion {
	var draining []LayoutVersion
	for _, v := range h.Versions {
		if v.Status == LayoutVersionStatusDraining {
			draining = append(draining, v)
		}
	}
	return draining
}
