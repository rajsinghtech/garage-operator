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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// APIError represents an error returned by the Garage Admin API
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("API error (status %d): %s", e.StatusCode, e.Message)
}

// GarageMessage returns the human-readable text of Garage's JSON error body
// ({"code":..., "message":..., "path":...}). When the body is not that JSON
// (a proxy page, or a body truncated at maxErrorLen) the raw text is returned.
func (e *APIError) GarageMessage() string {
	var body struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(e.Message), &body); err == nil && strings.TrimSpace(body.Message) != "" {
		return strings.TrimSpace(body.Message)
	}
	return strings.TrimSpace(e.Message)
}

// IsNotFound returns true if the error is a 404 Not Found error
func IsNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return false
}

// IsConflict returns true if the error is a 409 Conflict error
func IsConflict(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusConflict
	}
	return false
}

// IsBadRequest returns true if the error is a 400 Bad Request error
func IsBadRequest(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusBadRequest
	}
	return false
}

// IsForbidden returns true when Garage rejected the supplied Admin bearer
// token or its dynamic-token scope.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

// IsServiceUnavailable returns true if the error is a 503 Service Unavailable error.
// Garage maps transient quorum/timeout/remote-node failures to HTTP 503
// (GarageError::{Timeout, RemoteError, Quorum} -> SERVICE_UNAVAILABLE; see upstream
// src/api/common/common_error.rs http_status_code). These are retryable: the same
// request typically succeeds once a quorum of nodes is reachable again.
func IsServiceUnavailable(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusServiceUnavailable
	}
	return false
}

// IsBucketNotEmpty returns true if the error is a BucketNotEmpty error (409 Conflict with specific code)
func IsBucketNotEmpty(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		// Garage returns 409 Conflict for BucketNotEmpty
		// The error message JSON contains "BucketNotEmpty" code
		return apiErr.StatusCode == http.StatusConflict &&
			(strings.Contains(apiErr.Message, "BucketNotEmpty") || strings.Contains(apiErr.Message, "not empty"))
	}
	return false
}

// IsReplicationConstraint returns true if the error indicates that removing a node
// would violate the cluster's replication factor constraints. This happens when trying
// to remove a node that would leave fewer storage nodes than the replication factor.
//
// WARNING: VERSION-DEPENDENT ERROR MESSAGE DETECTION
// This detection relies on error message text patterns from Garage. If Garage
// changes its error messages, this function may break silently.
//
// Upstream references (verify these if upgrading Garage):
//   - src/rpc/layout/version.rs:328-334 - "positive capacity" / "replication factor"
//   - src/rpc/layout/version.rs:336-342 - "redundancy parameter" (not enough zones)
//   - src/api/admin/layout.rs:220-228 - "zone redundancy must be smaller or equal..."
//
// Last verified: Garage v2.0.0 through v2.6.0 (wording unchanged).
func IsReplicationConstraint(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}

	// Layout calculation failures are InternalError (500). The admin API
	// also rejects an invalid zoneRedundancy with BadRequest (400).
	if apiErr.StatusCode != http.StatusInternalServerError && apiErr.StatusCode != http.StatusBadRequest {
		return false
	}

	// Match the extracted Garage message and the raw body (code + message).
	msg := strings.ToLower(apiErr.GarageMessage() + "\n" + apiErr.Message)

	// src/rpc/layout/version.rs: "The number of nodes with positive
	// capacity (N) is smaller than the replication factor (M)."
	if strings.Contains(msg, "replication factor") || strings.Contains(msg, "positive capacity") {
		return true
	}

	// src/api/admin/layout.rs: "The zone redundancy must be smaller or equal
	// to the replication factor (N)." (also caught above)
	if strings.Contains(msg, "zone redundancy") {
		return true
	}

	// src/rpc/layout/version.rs, stable since v2.0.0: "The number of zones
	// with non-gateway nodes (N) is smaller than the redundancy parameter (M)".
	// This is the error for removing the last storage node in a zone when
	// zoneRedundancy still requires that zone — and it does not contain the
	// substring "zone redundancy".
	if strings.Contains(msg, "redundancy parameter") {
		return true
	}

	return false
}

// IsSingleLiveLayoutVersion reports Garage's 400 answer to
// ClusterLayoutSkipDeadNodes when only one layout version is live, the one
// 400 that means "nothing to skip". The same endpoint also answers 400 for a
// version outside min_stored+1..=current (Garage v2.6.0
// src/api/admin/layout.rs:331-335 vs :337-346), so callers must not treat
// every bad request as a no-op.
func IsSingleLiveLayoutVersion(err error) bool {
	return IsBadRequest(err) && strings.Contains(err.Error(), "only one live cluster layout version")
}

// IsMetadataDecodeError returns true if the error is a Garage internal error
// indicating table entry deserialization failure ("Unable to decode entry of key").
// This surfaces when key_table entries written by an older Garage version cannot
// be read by the running version. Recovery: trigger Repair:Tables on the cluster.
//
// Upstream reference: src/table/data.rs decode_entry() — TABLE_NAME="key"
// Last verified: Garage v2.3.0
func IsMetadataDecodeError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.StatusCode != http.StatusInternalServerError {
		return false
	}
	return strings.Contains(apiErr.Message, "Unable to decode entry of")
}

// Client is a client for the Garage Admin API v2
type Client struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

// NewClient creates a new Garage Admin API client
func NewClient(baseURL, adminToken string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		adminToken: adminToken,
		httpClient: &http.Client{
			Timeout: 90 * time.Second,
		},
	}
}

// BaseURL returns the Admin API endpoint the client dials. Useful for asserting
// which endpoint a client was built for (e.g. connectTo vs managed Service).
func (c *Client) BaseURL() string {
	return c.baseURL
}

// SetHTTPTimeout overrides the underlying http.Client.Timeout. Intended for
// tests that need a much shorter transport-level deadline than the 90s
// production default.
func (c *Client) SetHTTPTimeout(d time.Duration) {
	c.httpClient.Timeout = d
}

// doRequest performs an HTTP request to the Garage Admin API
func (c *Client) doRequest(ctx context.Context, method, path string, body any) ([]byte, error) {
	return c.doRequestWithQuery(ctx, method, path, nil, body)
}

// doRequestWithQuery performs an HTTP request with query parameters to the Garage Admin API
func (c *Client) doRequestWithQuery(ctx context.Context, method, path string, query map[string]string, body any) ([]byte, error) {
	var jsonBody []byte
	if body != nil {
		var err error
		jsonBody, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
	}
	respBody, err := c.doRequestOnce(ctx, method, path, query, jsonBody, body != nil)
	if isStaleConnectionTokenRejection(err) {
		// #696: the Admin client reaches Garage through a ClusterIP Service.
		// kube-proxy pins each pooled keep-alive TCP connection to the Pod it
		// was first DNAT'd to, so a connection opened before a Pod left the
		// Service (drain exclusion) keeps reaching that Pod. Once its role is
		// removed, Garage drops its local admin_token rows (upstream
		// src/table/sync.rs:107) and rejects the bearer token from that local
		// copy (src/api/admin/api_server.rs:297-300, Garage v2.6.0). The
		// rejection happens before the endpoint runs, so retrying any method
		// once on a fresh connection is safe and lands on a current endpoint.
		c.httpClient.CloseIdleConnections()
		respBody, err = c.doRequestOnce(ctx, method, path, query, jsonBody, body != nil)
	}
	return respBody, err
}

// isStaleConnectionTokenRejection matches Garage's "Invalid bearer token"
// 403, the answer a role-less node gives to a dynamic admin token. Upstream
// (Garage v2.6.0): message set in src/api/admin/api_server.rs:286, raised as
// CommonError::Forbidden ("Forbidden: {0}", src/api/common/common_error.rs:28-29,
// HTTP 403 at :107), and serialized into the JSON body's "message" field by
// src/api/admin/error.rs:98-101.
func isStaleConnectionTokenRejection(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden &&
		strings.Contains(apiErr.Message, "Invalid bearer token")
}

func (c *Client) doRequestOnce(ctx context.Context, method, path string, query map[string]string, jsonBody []byte, hasBody bool) ([]byte, error) {
	var bodyReader io.Reader
	if hasBody {
		bodyReader = bytes.NewReader(jsonBody)
	}

	fullURL := c.baseURL + path
	if len(query) > 0 {
		params := url.Values{}
		for k, v := range query {
			params.Set(k, v)
		}
		fullURL += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Limit response size to prevent memory issues with large responses.
	// Read one byte past the limit so an oversized body fails with an explicit
	// error instead of being silently truncated into a JSON decode error.
	limitedReader := io.LimitReader(resp.Body, maxAdminResponseSize+1)
	respBody, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Truncate error message to prevent memory issues and potential info leakage
		errMsg := string(respBody)
		const maxErrorLen = 500
		if len(errMsg) > maxErrorLen {
			errMsg = errMsg[:maxErrorLen] + "... (truncated)"
		}
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    errMsg,
		}
	}
	if int64(len(respBody)) > maxAdminResponseSize {
		return nil, fmt.Errorf("garage admin API response for %s %s exceeds %d bytes", method, path, maxAdminResponseSize)
	}

	return respBody, nil
}

// maxAdminResponseSize bounds a single admin API response body. 10 MiB is far
// above any paged list or single-object response.
const maxAdminResponseSize = 10 * 1024 * 1024

// adminListPageSize is the page size requested from Garage's paged list
// endpoints. It is below Garage's 10000-entry default so that a release
// which ignores limit (before v2.5.0) is recognisable by a longer answer.
const adminListPageSize = 1000

// maxAdminListPages bounds the paging loop so an unexpected server can never
// keep the reconciler busy forever.
const maxAdminListPages = 10000

// listAllPages pages through a Garage v2 List* endpoint. Garage's offset is
// inclusive ("ID of the first entry to return"), so each following page is
// requested from the last ID seen and its first entry is dropped when it
// repeats that ID.
func listAllPages[T any](ctx context.Context, c *Client, path string, id func(T) string) ([]T, error) {
	var all []T
	seen := make(map[string]struct{})
	offset := ""
	for page := 0; page < maxAdminListPages; page++ {
		query := map[string]string{"limit": strconv.Itoa(adminListPageSize)}
		if offset != "" {
			query["offset"] = offset
		}
		resp, err := c.doRequestWithQuery(ctx, http.MethodGet, path, query, nil)
		if err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(resp, &items); err != nil {
			return nil, fmt.Errorf("failed to unmarshal response: %w", err)
		}
		added := 0
		for _, item := range items {
			key := id(item)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			all = append(all, item)
			added++
		}
		// A short page is the last one. A page longer than requested comes from
		// a Garage that ignores limit/offset and has already sent everything it
		// will send. No new entry means the offset did not advance.
		if len(items) < adminListPageSize || len(items) > adminListPageSize || added == 0 {
			return all, nil
		}
		offset = id(items[len(items)-1])
	}
	return nil, fmt.Errorf("%s: more than %d pages, giving up", path, maxAdminListPages)
}

// Node-scoped ("local") admin endpoints dispatched with node="*" are fanned out
// to every node and ALWAYS return HTTP 200 — per-node outcomes are recorded in
// the success/error maps, NOT in the HTTP status. A flat decode of the bare
// local response therefore silently yields zero values and, worse, treats a
// run where every node failed as a success. Decode into this wrapper instead.
type multiNodeResponse[T any] struct {
	Success map[string]T      `json:"success"`
	Error   map[string]string `json:"error"`
}

// aggregateNodeErrors returns a deterministic aggregated error describing the
// per-node failures in a MultiResponse error map, or nil when there were none.
func aggregateNodeErrors(errs map[string]string) error {
	if len(errs) == 0 {
		return nil
	}
	parts := make([]string, 0, len(errs))
	for node, msg := range errs {
		parts = append(parts, fmt.Sprintf("%s: %s", node, msg))
	}
	sort.Strings(parts)
	return fmt.Errorf("%d node(s) reported errors: %s", len(errs), strings.Join(parts, "; "))
}

// validateMultiNodeSuccess checks the dispatch envelope used by Garage's
// node-scoped Admin API. These endpoints return HTTP 200 even when every node
// failed, so callers must validate both maps before recording an operation as
// successful.
func validateMultiNodeSuccess[T any](result multiNodeResponse[T], nodeID, operation string) error {
	if err := aggregateNodeErrors(result.Error); err != nil {
		return fmt.Errorf("%s failed: %w", operation, err)
	}
	if len(result.Success) == 0 {
		return fmt.Errorf("%s returned no successful nodes", operation)
	}
	if nodeID != "*" && nodeID != workerNodeSelf {
		if _, ok := result.Success[nodeID]; !ok {
			return fmt.Errorf("%s returned no success result for node %s", operation, nodeID)
		}
	}
	return nil
}

func validateMultiNodeCommandResponse(resp []byte, nodeID, operation string) error {
	var result multiNodeResponse[json.RawMessage]
	if err := json.Unmarshal(resp, &result); err != nil {
		return fmt.Errorf("failed to unmarshal %s response: %w", operation, err)
	}
	return validateMultiNodeSuccess(result, nodeID, operation)
}
