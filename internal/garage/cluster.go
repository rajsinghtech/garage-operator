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
	"fmt"
	"net/http"
	"strings"
)

// ClusterStatus represents the Garage cluster status
// Matches Garage's GetClusterStatusResponse
type ClusterStatus struct {
	LayoutVersion uint64     `json:"layoutVersion"`
	Nodes         []NodeInfo `json:"nodes"`
}

// LocalNodeInfo is the identity-bearing subset of Garage's
// LocalGetNodeInfoResponse. The nodeId is read from garage.system.id by the
// daemon that serves the request; it is not inferred from cluster peer state.
type LocalNodeInfo struct {
	NodeID         string   `json:"nodeId"`
	DBEngine       string   `json:"dbEngine,omitempty"`
	GarageFeatures []string `json:"garageFeatures,omitempty"`
}

// NodeBuildInfo is the build subset of Garage's LocalGetNodeInfoResponse:
// the version string and the Cargo features the binary was compiled with
// (for example "webadmin" for the embedded web admin UI, Garage v2.6.0+
// official images).
type NodeBuildInfo struct {
	NodeID         string   `json:"nodeId"`
	GarageVersion  string   `json:"garageVersion"`
	DBEngine       string   `json:"dbEngine,omitempty"`
	GarageFeatures []string `json:"garageFeatures"`
}

// GetNodeBuildInfo queries /v2/GetNodeInfo for a single node ID.
func (c *Client) GetNodeBuildInfo(ctx context.Context, nodeID string) (*NodeBuildInfo, error) {
	targetID, err := canonicalGarageNodeID(nodeID)
	if err != nil {
		return nil, fmt.Errorf("invalid node ID %q: %w", nodeID, err)
	}
	resp, err := c.doRequestWithQuery(
		ctx,
		http.MethodGet,
		"/v2/GetNodeInfo",
		map[string]string{workerNodeKey: targetID},
		nil,
	)
	if err != nil {
		return nil, err
	}
	var result multiNodeResponse[NodeBuildInfo]
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal node-info response: %w", err)
	}
	if err := aggregateNodeErrors(result.Error); err != nil {
		return nil, err
	}
	for responseKey, info := range result.Success {
		keyID, keyErr := canonicalGarageNodeID(responseKey)
		if keyErr == nil && keyID == targetID {
			copyInfo := info
			return &copyInfo, nil
		}
	}
	return nil, fmt.Errorf("node-info response did not include node %s", targetID)
}

// GetAllNodesBuildInfo asks every node of the cluster (node=*) for its build
// information. It returns the successful answers keyed by node ID and the
// aggregated per-node dispatch errors (nodes that are down); a partial answer
// is returned together with a non-nil nodeErr. err is the request error.
func (c *Client) GetAllNodesBuildInfo(ctx context.Context) (infos map[string]NodeBuildInfo, nodeErr error, err error) {
	resp, err := c.doRequestWithQuery(
		ctx,
		http.MethodGet,
		"/v2/GetNodeInfo",
		map[string]string{workerNodeKey: "*"},
		nil,
	)
	if err != nil {
		return nil, nil, err
	}
	var result multiNodeResponse[NodeBuildInfo]
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, nil, fmt.Errorf("failed to unmarshal node-info response: %w", err)
	}
	return result.Success, aggregateNodeErrors(result.Error), nil
}

// NodeInfo represents information about a Garage node
// Matches Garage's NodeResp
type NodeInfo struct {
	ID                string            `json:"id"`
	GarageVersion     *string           `json:"garageVersion,omitempty"`
	Address           *string           `json:"addr,omitempty"`
	Hostname          *string           `json:"hostname,omitempty"`
	IsUp              bool              `json:"isUp"`
	LastSeenSecsAgo   *uint64           `json:"lastSeenSecsAgo,omitempty"`
	Role              *NodeAssignedRole `json:"role,omitempty"`
	Draining          bool              `json:"draining"`
	DataPartition     *FreeSpaceResp    `json:"dataPartition,omitempty"`
	MetadataPartition *FreeSpaceResp    `json:"metadataPartition,omitempty"`
}

// NodeAssignedRole represents a node's assigned role in the layout
type NodeAssignedRole struct {
	Zone     string   `json:"zone"`
	Tags     []string `json:"tags"`
	Capacity *uint64  `json:"capacity,omitempty"`
}

// FreeSpaceResp represents disk space information
type FreeSpaceResp struct {
	Available uint64 `json:"available"`
	Total     uint64 `json:"total"`
}

// GetClusterStatus returns the current cluster status
func (c *Client) GetClusterStatus(ctx context.Context) (*ClusterStatus, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/GetClusterStatus", nil)
	if err != nil {
		recordClusterStatus(ctx, nil, err)
		return nil, err
	}

	var status ClusterStatus
	if err := json.Unmarshal(resp, &status); err != nil {
		err = fmt.Errorf("failed to unmarshal response: %w", err)
		recordClusterStatus(ctx, nil, err)
		return nil, err
	}
	recordClusterStatus(ctx, &status, nil)

	return &status, nil
}

// GetSelfNodeInfo asks the daemon reached by this client for its own identity.
// Garage v2 returns local-node endpoints in a MultiResponse even for
// node=self, so a valid response has exactly one success, no dispatch errors,
// and a success-map key equal to the canonical nodeId in the response body.
func (c *Client) GetSelfNodeInfo(ctx context.Context) (*LocalNodeInfo, error) {
	resp, err := c.doRequestWithQuery(
		ctx,
		http.MethodGet,
		"/v2/GetNodeInfo",
		map[string]string{workerNodeKey: workerNodeSelf},
		nil,
	)
	if err != nil {
		return nil, err
	}
	var result multiNodeResponse[LocalNodeInfo]
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal self node-info response: %w", err)
	}
	if err := aggregateNodeErrors(result.Error); err != nil {
		return nil, fmt.Errorf("garage self node-info dispatch failed: %w", err)
	}
	if len(result.Success) != 1 {
		return nil, fmt.Errorf("garage self node-info returned %d successful nodes, expected exactly one", len(result.Success))
	}
	for responseKey, info := range result.Success {
		keyID, err := canonicalGarageNodeID(responseKey)
		if err != nil {
			return nil, fmt.Errorf("garage self node-info success key is invalid: %w", err)
		}
		bodyID, err := canonicalGarageNodeID(info.NodeID)
		if err != nil {
			return nil, fmt.Errorf("garage self node-info nodeId is invalid: %w", err)
		}
		if keyID != bodyID {
			return nil, fmt.Errorf("garage self node-info response key %s does not match body nodeId %s", keyID, bodyID)
		}
		info.NodeID = bodyID
		return &info, nil
	}
	return nil, fmt.Errorf("garage self node-info returned no successful node")
}

func canonicalGarageNodeID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	if len(id) != 64 {
		return "", fmt.Errorf("node ID must contain exactly 64 hexadecimal characters")
	}
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("node ID must contain exactly 64 hexadecimal characters")
	}
	return id, nil
}

// ClusterHealth represents the Garage cluster health
// Matches Garage's GetClusterHealthResponse
type ClusterHealth struct {
	Status           string `json:"status"`
	KnownNodes       int    `json:"knownNodes"`
	ConnectedNodes   int    `json:"connectedNodes"`
	StorageNodes     int    `json:"storageNodes"`
	StorageNodesUp   int    `json:"storageNodesUp"`
	Partitions       int    `json:"partitions"`
	PartitionsQuorum int    `json:"partitionsQuorum"`
	PartitionsAllOK  int    `json:"partitionsAllOk"`
}

// UnmarshalJSON accepts both Garage v2.0's storageNodesOk field and the
// storageNodesUp name introduced in v2.1. Presence-aware decoding prevents a
// dual-field response from silently selecting a contradictory value.
func (h *ClusterHealth) UnmarshalJSON(data []byte) error {
	type wireHealth struct {
		Status           string `json:"status"`
		KnownNodes       int    `json:"knownNodes"`
		ConnectedNodes   int    `json:"connectedNodes"`
		StorageNodes     int    `json:"storageNodes"`
		StorageNodesUp   *int   `json:"storageNodesUp"`
		StorageNodesOK   *int   `json:"storageNodesOk"`
		Partitions       int    `json:"partitions"`
		PartitionsQuorum int    `json:"partitionsQuorum"`
		PartitionsAllOK  int    `json:"partitionsAllOk"`
	}
	var wire wireHealth
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.StorageNodesUp != nil && wire.StorageNodesOK != nil && *wire.StorageNodesUp != *wire.StorageNodesOK {
		return fmt.Errorf("conflicting Garage health fields storageNodesUp=%d and storageNodesOk=%d", *wire.StorageNodesUp, *wire.StorageNodesOK)
	}
	storageNodesUp := 0
	if wire.StorageNodesUp != nil {
		storageNodesUp = *wire.StorageNodesUp
	} else if wire.StorageNodesOK != nil {
		storageNodesUp = *wire.StorageNodesOK
	}
	*h = ClusterHealth{
		Status: wire.Status, KnownNodes: wire.KnownNodes, ConnectedNodes: wire.ConnectedNodes,
		StorageNodes: wire.StorageNodes, StorageNodesUp: storageNodesUp,
		Partitions: wire.Partitions, PartitionsQuorum: wire.PartitionsQuorum, PartitionsAllOK: wire.PartitionsAllOK,
	}
	return nil
}

// GetClusterHealth returns the cluster health status
func (c *Client) GetClusterHealth(ctx context.Context) (*ClusterHealth, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/GetClusterHealth", nil)
	if err != nil {
		return nil, err
	}

	var health ClusterHealth
	if err := json.Unmarshal(resp, &health); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &health, nil
}

// CheckMetrics verifies that the configured bearer can scrape Garage's
// Prometheus endpoint. Dynamic tokens require the dedicated "Metrics" scope.
func (c *Client) CheckMetrics(ctx context.Context) error {
	_, err := c.doRequest(ctx, http.MethodGet, "/metrics", nil)
	return err
}

// ConnectNodeResult represents the result of a node connection attempt
type ConnectNodeResult struct {
	Success bool    `json:"success"`
	Error   *string `json:"error,omitempty"`
}

// ConnectNode attempts to connect to a new node
// nodeID is the full node ID (64 hex chars)
// address is the node's address in format "ip:port" or "hostname:port"
// Garage expects the format "nodeId@address"
// Returns the connection result with success status and any error message
func (c *Client) ConnectNode(ctx context.Context, nodeID, address string) (*ConnectNodeResult, error) {
	// Garage expects an array of connection strings in format "nodeId@address"
	connectionString := nodeID + "@" + address
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/ConnectClusterNodes", []string{connectionString})
	if err != nil {
		return nil, err
	}

	// Response is an array of results, one per connection string we sent
	var results []ConnectNodeResult
	if err := json.Unmarshal(resp, &results); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if len(results) == 0 {
		return nil, fmt.Errorf("empty response from ConnectClusterNodes")
	}

	if !results[0].Success {
		if results[0].Error != nil && *results[0].Error != "" {
			return &results[0], fmt.Errorf("ConnectClusterNodes failed: %s", *results[0].Error)
		}
		return &results[0], fmt.Errorf("ConnectClusterNodes failed")
	}

	return &results[0], nil
}
