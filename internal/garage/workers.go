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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Worker state constants
const (
	WorkerStateThrottled = "throttled"
	workerStateBusy      = "busy"
	workerStateIdle      = "idle"
	workerStateDone      = "done"
	workerStateNull      = "null"
	workerNodeKey        = "node"
	workerNodeSelf       = "self"
)

// WorkerState represents the state of a background worker
// Garage serializes this as an untagged enum: "busy", "idle", "done", or {"throttled": {"durationSecs": N}}
type WorkerState struct {
	State        string   // "busy", "idle", "done", "throttled"
	DurationSecs *float32 // Only set when State is "throttled"
}

// UnmarshalJSON implements custom JSON unmarshaling for WorkerState
func (w *WorkerState) UnmarshalJSON(data []byte) error {
	// Try string first (busy, idle, done)
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		w.State = s
		w.DurationSecs = nil
		return nil
	}

	// Try object for throttled state: {"throttled": {"durationSecs": N}}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return fmt.Errorf("invalid worker state: %s", string(data))
	}

	if throttledData, ok := obj[WorkerStateThrottled]; ok {
		w.State = WorkerStateThrottled
		var throttled struct {
			DurationSecs float32 `json:"durationSecs"`
		}
		if err := json.Unmarshal(throttledData, &throttled); err != nil {
			return fmt.Errorf("invalid throttled state: %w", err)
		}
		w.DurationSecs = &throttled.DurationSecs
		return nil
	}

	return fmt.Errorf("unknown worker state format: %s", string(data))
}

// MarshalJSON implements custom JSON marshaling for WorkerState
func (w WorkerState) MarshalJSON() ([]byte, error) {
	if w.State == WorkerStateThrottled && w.DurationSecs != nil {
		return json.Marshal(map[string]any{
			WorkerStateThrottled: map[string]float32{"durationSecs": *w.DurationSecs},
		})
	}
	return json.Marshal(w.State)
}

// IsBusy returns true if the worker is in busy state
func (w WorkerState) IsBusy() bool { return w.State == workerStateBusy }

// IsIdle returns true if the worker is in idle state
func (w WorkerState) IsIdle() bool { return w.State == workerStateIdle }

// IsDone returns true if the worker is in done state
func (w WorkerState) IsDone() bool { return w.State == workerStateDone }

// IsThrottled returns true if the worker is in throttled state
func (w WorkerState) IsThrottled() bool { return w.State == WorkerStateThrottled }

// WorkerLastError represents the last error from a worker
type WorkerLastError struct {
	Message string `json:"message"`
	SecsAgo uint64 `json:"secsAgo"`
}

// WorkerInfo represents information about a background worker
// Matches Garage's WorkerInfoResp from src/api/admin/api.rs
type WorkerInfo struct {
	ID                uint64           `json:"id"`
	Name              string           `json:"name"`
	State             WorkerState      `json:"state"`
	Errors            uint64           `json:"errors"`            // Total error count
	ConsecutiveErrors uint64           `json:"consecutiveErrors"` // Errors since last success
	LastError         *WorkerLastError `json:"lastError,omitempty"`
	Tranquility       *uint32          `json:"tranquility,omitempty"`
	Progress          *string          `json:"progress,omitempty"`
	QueueLength       *uint64          `json:"queueLength,omitempty"`
	PersistentErrors  *uint64          `json:"persistentErrors,omitempty"`
	Freeform          []string         `json:"freeform"`
}

// ListWorkersResponse preserves Garage's MultiResponse payload. The success
// map is keyed by node ID; the error map contains per-node dispatch failures.
type ListWorkersResponse struct {
	Success map[string][]WorkerInfo `json:"success"`
	Error   map[string]string       `json:"error"`
}

// BlockError is one persistent block-resync error reported by Garage.
type BlockError struct {
	BlockHash      string `json:"blockHash"`
	Refcount       uint64 `json:"refcount"`
	ErrorCount     uint64 `json:"errorCount"`
	LastTrySecsAgo uint64 `json:"lastTrySecsAgo"`
	NextTryInSecs  uint64 `json:"nextTryInSecs"`
}

// ListBlockErrorsResponse preserves Garage's per-node result so callers can
// fail closed when one verification process cannot read its error database.
type ListBlockErrorsResponse struct {
	Success map[string][]BlockError `json:"success"`
	Error   map[string]string       `json:"error"`

	// Counts is never decoded from Garage. The operator sets it, with an
	// empty Success, when the error set was too large to list and each
	// node's count came from its block resync worker instead (#604).
	Counts map[string]uint64 `json:"-"`
}

// ListWorkers returns structured background-worker state for one node, all
// nodes ("*"), or the responding node ("self"). Block resync workers have
// exposed queueLength and persistentErrors since Garage v2.0, making this the
// version-compatible data-drain signal.
func (c *Client) ListWorkers(ctx context.Context, nodeID string, busyOnly, errorOnly bool) (*ListWorkersResponse, error) {
	query := map[string]string{workerNodeKey: nodeID}
	body := struct {
		BusyOnly  bool `json:"busyOnly"`
		ErrorOnly bool `json:"errorOnly"`
	}{BusyOnly: busyOnly, ErrorOnly: errorOnly}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/ListWorkers", query, body)
	if err != nil {
		return nil, err
	}
	var workers ListWorkersResponse
	if err := json.Unmarshal(resp, &workers); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if workers.Success == nil {
		workers.Success = make(map[string][]WorkerInfo)
	}
	if workers.Error == nil {
		workers.Error = make(map[string]string)
	}
	return &workers, nil
}

// ListBlockErrors returns persistent block-resync errors from one node, every
// node ("*"), or the responding node ("self").
func (c *Client) ListBlockErrors(ctx context.Context, nodeID string) (*ListBlockErrorsResponse, error) {
	resp, err := c.doRequestWithQuery(ctx, http.MethodGet, "/v2/ListBlockErrors", map[string]string{workerNodeKey: nodeID}, nil)
	if err != nil {
		return nil, err
	}
	var result ListBlockErrorsResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal block-error response: %w", err)
	}
	if result.Success == nil {
		result.Success = make(map[string][]BlockError)
	}
	if result.Error == nil {
		result.Error = make(map[string]string)
	}
	return &result, nil
}

// SetWorkerVariableRequest sets a worker configuration variable
type SetWorkerVariableRequest struct {
	Variable string `json:"variable"`
	Value    string `json:"value"`
}

// SetWorkerVariable sets a worker configuration variable on a node
func (c *Client) SetWorkerVariable(ctx context.Context, nodeID, variable, value string) error {
	query := map[string]string{workerNodeKey: nodeID}
	req := SetWorkerVariableRequest{Variable: variable, Value: value}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/SetWorkerVariable", query, req)
	if err != nil {
		return err
	}
	return validateMultiNodeCommandResponse(resp, nodeID, "SetWorkerVariable")
}

// LaunchRepairRequest is the request to launch a repair operation
type LaunchRepairRequest struct {
	RepairType string `json:"repairType"` // Tables, Blocks, Versions, Rebalance, Scrub, etc.
}

// LaunchRepair starts a repair operation on a node.
// The annotation accepts PascalCase values (e.g. "Blocks") matching the operator
// constants, but the Garage v2 API expects camelCase (e.g. "blocks"). This function
// lowercases the first character before sending.
func (c *Client) LaunchRepair(ctx context.Context, nodeID, repairType string) error {
	query := map[string]string{workerNodeKey: nodeID}
	apiType := repairType
	if len(apiType) > 0 {
		apiType = strings.ToLower(apiType[:1]) + apiType[1:]
	}
	req := LaunchRepairRequest{RepairType: apiType}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/LaunchRepairOperation", query, req)
	if err != nil {
		return err
	}
	return validateMultiNodeCommandResponse(resp, nodeID, "LaunchRepairOperation")
}

// LaunchScrubCommand sends a scrub control command to nodes.
// The Garage API encodes scrub as {"repairType": {"scrub": "<command>"}} —
// a nested object, unlike other repair types which use a plain string.
// Valid commands: start, pause, resume, cancel.
func (c *Client) LaunchScrubCommand(ctx context.Context, nodeID, command string) error {
	type scrubType struct {
		Scrub string `json:"scrub"`
	}
	type scrubRequest struct {
		RepairType scrubType `json:"repairType"`
	}
	query := map[string]string{workerNodeKey: nodeID}
	req := scrubRequest{RepairType: scrubType{Scrub: command}}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/LaunchRepairOperation", query, req)
	if err != nil {
		return err
	}
	return validateMultiNodeCommandResponse(resp, nodeID, "LaunchRepairOperation")
}

// CreateMetadataSnapshot triggers a metadata snapshot on a node
func (c *Client) CreateMetadataSnapshot(ctx context.Context, nodeID string) error {
	query := map[string]string{workerNodeKey: nodeID}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/CreateMetadataSnapshot", query, nil)
	if err != nil {
		return err
	}
	return validateMultiNodeCommandResponse(resp, nodeID, "CreateMetadataSnapshot")
}

// RetryBlockResyncResult is the per-node response payload from RetryBlockResync.
type RetryBlockResyncResult struct {
	Count uint64 `json:"count"`
}

// RetryBlockResync clears the resync backoff for blocks, causing immediate retry.
// Pass all=true to retry all errored blocks, or provide specific block hashes.
// A wildcard retry of specific hashes is first partitioned by the nodes that
// currently report each error. Garage rejects a hash on every node where that
// hash is not errored, so sending the same hash list to node="*" cannot work in
// a healthy replicated cluster. Hashes that are no longer reported are treated
// as an idempotent no-op.
//
// Returns the count summed across all responding nodes; a per-node failure
// surfaces as a non-nil error (the HTTP status is always 200 for this endpoint).
func (c *Client) RetryBlockResync(ctx context.Context, nodeID string, all bool, hashes []string) (*RetryBlockResyncResult, error) {
	if nodeID == "*" && !all {
		return c.retryBlockResyncByErrorOwner(ctx, hashes)
	}

	query := map[string]string{"node": nodeID}
	var body any
	if all {
		body = map[string]bool{"all": true}
	} else {
		body = map[string][]string{"blockHashes": hashes}
	}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/RetryBlockResync", query, body)
	if err != nil {
		return nil, err
	}
	var multi multiNodeResponse[RetryBlockResyncResult]
	if err := json.Unmarshal(resp, &multi); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if err := validateMultiNodeSuccess(multi, nodeID, "RetryBlockResync"); err != nil {
		return nil, err
	}
	var agg RetryBlockResyncResult
	for _, r := range multi.Success {
		agg.Count += r.Count
	}
	return &agg, nil
}

// ErrListingBlockErrors wraps a failed ListBlockErrors call made by
// RetryBlockResync to find which nodes hold the requested hashes, so callers
// can tell it from a failed retry.
var ErrListingBlockErrors = errors.New("listing block errors before retry")

func (c *Client) retryBlockResyncByErrorOwner(ctx context.Context, hashes []string) (*RetryBlockResyncResult, error) {
	requested := make(map[string]struct{}, len(hashes))
	for _, hash := range hashes {
		canonical := strings.ToLower(strings.TrimSpace(hash))
		decoded, err := hex.DecodeString(canonical)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("invalid block hash %q: expected 64 hexadecimal characters", hash)
		}
		requested[canonical] = struct{}{}
	}
	if len(requested) == 0 {
		return nil, fmt.Errorf("at least one block hash is required")
	}

	blockErrors, err := c.ListBlockErrors(ctx, "*")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListingBlockErrors, err)
	}
	if err := aggregateNodeErrors(blockErrors.Error); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListingBlockErrors, err)
	}
	if len(blockErrors.Success) == 0 {
		return nil, fmt.Errorf("listing block errors before retry returned no successful nodes")
	}

	hashesByNode := make(map[string][]string)
	for nodeID, nodeErrors := range blockErrors.Success {
		seen := make(map[string]struct{})
		for _, blockErr := range nodeErrors {
			canonical := strings.ToLower(strings.TrimSpace(blockErr.BlockHash))
			if _, wanted := requested[canonical]; !wanted {
				continue
			}
			if _, duplicate := seen[canonical]; duplicate {
				continue
			}
			seen[canonical] = struct{}{}
			hashesByNode[nodeID] = append(hashesByNode[nodeID], canonical)
		}
	}

	nodeIDs := make([]string, 0, len(hashesByNode))
	for nodeID := range hashesByNode {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)

	var aggregate RetryBlockResyncResult
	for _, nodeID := range nodeIDs {
		nodeHashes := hashesByNode[nodeID]
		sort.Strings(nodeHashes)
		result, err := c.RetryBlockResync(ctx, nodeID, false, nodeHashes)
		if err != nil {
			return nil, fmt.Errorf("retrying block resync on node %s: %w", nodeID, err)
		}
		aggregate.Count += result.Count
	}
	return &aggregate, nil
}

// PurgeBlocksResult is the per-node response payload from PurgeBlocks.
type PurgeBlocksResult struct {
	BlocksPurged    uint64 `json:"blocksPurged"`
	BlockRefsPurged uint64 `json:"blockRefsPurged"`
	VersionsDeleted uint64 `json:"versionsDeleted"`
	ObjectsDeleted  uint64 `json:"objectsDeleted"`
	UploadsDeleted  uint64 `json:"uploadsDeleted"`
}

// PurgeBlocks permanently removes all S3 objects referencing the given block hashes.
// WARNING: This is irreversible and will delete object data.
// Counts are summed across all responding nodes; because Garage returns HTTP 200
// even when every node rejected the purge (e.g. an invalid hash), any per-node
// failure is surfaced as a non-nil error so the caller does not record a
// destructive no-op as a success.
func (c *Client) PurgeBlocks(ctx context.Context, nodeID string, hashes []string) (*PurgeBlocksResult, error) {
	query := map[string]string{"node": nodeID}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/PurgeBlocks", query, hashes)
	if err != nil {
		return nil, err
	}
	var multi multiNodeResponse[PurgeBlocksResult]
	if err := json.Unmarshal(resp, &multi); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}
	if err := validateMultiNodeSuccess(multi, nodeID, "PurgeBlocks"); err != nil {
		return nil, err
	}
	var agg PurgeBlocksResult
	for _, r := range multi.Success {
		agg.BlocksPurged += r.BlocksPurged
		agg.BlockRefsPurged += r.BlockRefsPurged
		agg.VersionsDeleted += r.VersionsDeleted
		agg.ObjectsDeleted += r.ObjectsDeleted
		agg.UploadsDeleted += r.UploadsDeleted
	}
	return &agg, nil
}
