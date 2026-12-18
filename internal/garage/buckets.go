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

// AdminLifecycleRule is a lifecycle rule as returned/accepted by the Garage v2 Admin API.
// Field names use PascalCase to match the XML-derived serde serialization in Garage.
// Since v2.3.0, lifecycle can be managed via Admin API instead of S3 API.
type AdminLifecycleRule struct {
	ID                             *string                   `json:"ID,omitempty"`
	Status                         string                    `json:"Status"`
	Filter                         *AdminLifecycleFilter     `json:"Filter,omitempty"`
	Expiration                     *AdminLifecycleExpiration `json:"Expiration,omitempty"`
	AbortIncompleteMultipartUpload *AdminLifecycleAbort      `json:"AbortIncompleteMultipartUpload,omitempty"`
}

// AdminLifecycleFilter holds filter criteria for a lifecycle rule.
//
// Garage (src/api/common/xml/lifecycle.rs) requires that a filter with more
// than one condition wrap them in an <And> block: a flat multi-condition
// filter is rejected on write, and on read Garage nests any 2+-condition
// filter under And. The And field mirrors that so multi-condition filters
// round-trip; a single condition is emitted/read flat.
type AdminLifecycleFilter struct {
	And                   *AdminLifecycleFilter `json:"And,omitempty"`
	Prefix                *string               `json:"Prefix,omitempty"`
	ObjectSizeGreaterThan *int64                `json:"ObjectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64                `json:"ObjectSizeLessThan,omitempty"`
}

// AdminLifecycleExpiration holds the expiration action for a lifecycle rule.
type AdminLifecycleExpiration struct {
	Days *int32  `json:"Days,omitempty"`
	Date *string `json:"Date,omitempty"` // RFC3339, midnight UTC
}

// AdminLifecycleAbort triggers cleanup of incomplete multipart uploads.
type AdminLifecycleAbort struct {
	DaysAfterInitiation int32 `json:"DaysAfterInitiation"`
}

// Bucket represents a Garage bucket
// Matches Garage's GetBucketInfoResponse
// Note: Local aliases are embedded in each BucketKeyInfo.BucketLocalAliases, not at the top level
type Bucket struct {
	ID                             string          `json:"id"`
	Created                        string          `json:"created"`
	GlobalAliases                  []string        `json:"globalAliases"`
	WebsiteAccess                  bool            `json:"websiteAccess"`
	WebsiteConfig                  *WebsiteConfig  `json:"websiteConfig,omitempty"`
	Keys                           []BucketKeyInfo `json:"keys"`
	Objects                        int64           `json:"objects"`
	Bytes                          int64           `json:"bytes"`
	UnfinishedUploads              int64           `json:"unfinishedUploads"`
	UnfinishedMultipartUploads     int64           `json:"unfinishedMultipartUploads"`
	UnfinishedMultipartUploadParts int64           `json:"unfinishedMultipartUploadParts"`
	UnfinishedMultipartUploadBytes int64           `json:"unfinishedMultipartUploadBytes"`
	Quotas                         *BucketQuotas   `json:"quotas"`
	// Added in v2.3.0: Admin API now exposes these directly (previously S3-API-only)
	LifecycleRules []AdminLifecycleRule `json:"lifecycleRules,omitempty"`
	CORSRules      []json.RawMessage    `json:"corsRules,omitempty"`
}

// WebsiteConfig represents bucket website configuration returned by Admin API.
// NOTE: Garage Admin API only returns indexDocument and errorDocument.
// RedirectAll is S3-API-only and NOT returned here.
// RoutingRules are returned here since v2.3.0 (GetBucketInfoWebsiteResponse,
// src/api/admin/api.rs), not at the top level of GetBucketInfoResponse.
type WebsiteConfig struct {
	IndexDocument string            `json:"indexDocument"`
	ErrorDocument string            `json:"errorDocument,omitempty"`
	RoutingRules  []json.RawMessage `json:"routingRules,omitempty"`
}

// BucketKeyInfo represents key permissions on a bucket
type BucketKeyInfo struct {
	AccessKeyID        string         `json:"accessKeyId"`
	Name               string         `json:"name"`
	Permissions        BucketKeyPerms `json:"permissions"`
	BucketLocalAliases []string       `json:"bucketLocalAliases,omitempty"`
}

// BucketKeyPerms represents bucket key permissions
type BucketKeyPerms struct {
	Read  bool `json:"read"`
	Write bool `json:"write"`
	Owner bool `json:"owner"`
}

// BucketQuotas represents bucket quota settings
type BucketQuotas struct {
	MaxSize    *uint64 `json:"maxSize"`
	MaxObjects *uint64 `json:"maxObjects"`
}

// BucketListItem represents a bucket in the list response
// This is different from the full Bucket type returned by GetBucket
type BucketListItem struct {
	ID            string             `json:"id"`
	Created       string             `json:"created"`
	GlobalAliases []string           `json:"globalAliases"`
	LocalAliases  []BucketLocalAlias `json:"localAliases"`
}

// BucketLocalAlias represents a local alias with its owning key
type BucketLocalAlias struct {
	AccessKeyID string `json:"accessKeyId"`
	Alias       string `json:"alias"`
}

// ListBuckets returns all buckets (summary info only)
// Use GetBucket for full bucket details
//
// Garage caps one ListBuckets answer at 10000 entries. Since v2.5.0 it accepts
// offset/limit, so the listing is paged; older releases ignore both and return
// their single capped page, exactly as before.
func (c *Client) ListBuckets(ctx context.Context) ([]BucketListItem, error) {
	return listAllPages(ctx, c, "/v2/ListBuckets", func(b BucketListItem) string { return b.ID })
}

// GetBucketRequest identifies a bucket (uses query params, not JSON body)
type GetBucketRequest struct {
	ID          string // Exact bucket ID
	GlobalAlias string // Global alias
	Search      string // Partial ID or alias to search
}

// GetBucket returns information about a specific bucket
func (c *Client) GetBucket(ctx context.Context, req GetBucketRequest) (*Bucket, error) {
	query := make(map[string]string)
	if req.ID != "" {
		query["id"] = req.ID
	}
	if req.GlobalAlias != "" {
		query["globalAlias"] = req.GlobalAlias
	}
	if req.Search != "" {
		query["search"] = req.Search
	}

	resp, err := c.doRequestWithQuery(ctx, http.MethodGet, "/v2/GetBucketInfo", query, nil)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// CreateBucketLocalAlias specifies a local alias when creating a bucket
type CreateBucketLocalAlias struct {
	AccessKeyID string          `json:"accessKeyId"`
	Alias       string          `json:"alias"`
	Allow       *BucketKeyPerms `json:"allow,omitempty"` // Default permissions to grant (optional)
}

// CreateBucketRequest is the request to create a bucket
type CreateBucketRequest struct {
	GlobalAlias string                  `json:"globalAlias,omitempty"`
	LocalAlias  *CreateBucketLocalAlias `json:"localAlias,omitempty"`
}

// CreateBucket creates a new bucket
func (c *Client) CreateBucket(ctx context.Context, req CreateBucketRequest) (*Bucket, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/CreateBucket", req)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// DeleteBucket deletes a bucket (id passed as query param)
func (c *Client) DeleteBucket(ctx context.Context, id string) error {
	query := map[string]string{"id": id}
	_, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/DeleteBucket", query, nil)
	return err
}

// UpdateBucketWebsiteAccess represents website access settings for bucket update
// routingRules can also be set here since v2.3.0. The operator leaves it unset;
// Garage then keeps the bucket's existing routing rules (UpdateBucket in
// src/api/admin/bucket.rs), so rules set through the S3 API are preserved.
type UpdateBucketWebsiteAccess struct {
	Enabled       bool   `json:"enabled"`
	IndexDocument string `json:"indexDocument,omitempty"`
	ErrorDocument string `json:"errorDocument,omitempty"`
}

// UpdateBucketRequestBody is the JSON body for updating bucket settings.
// Since v2.3.0, corsRules and lifecycleRules can also be set here (previously
// S3-API-only). Lifecycle is written with a separate UpdateBucket body by
// SetBucketLifecycle.
type UpdateBucketRequestBody struct {
	WebsiteAccess *UpdateBucketWebsiteAccess `json:"websiteAccess,omitempty"`
	Quotas        *BucketQuotas              `json:"quotas,omitempty"`
}

// UpdateBucketRequest is the full request to update bucket settings
type UpdateBucketRequest struct {
	ID   string // Bucket ID (passed as query param)
	Body UpdateBucketRequestBody
}

// UpdateBucket updates bucket settings (id passed as query param, body as JSON)
func (c *Client) UpdateBucket(ctx context.Context, req UpdateBucketRequest) (*Bucket, error) {
	query := map[string]string{"id": req.ID}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/UpdateBucket", query, req.Body)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// GetBucketLifecycle returns the lifecycle rules for a bucket, or nil if none are set.
func (c *Client) GetBucketLifecycle(ctx context.Context, bucketID string) ([]AdminLifecycleRule, error) {
	bucket, err := c.GetBucket(ctx, GetBucketRequest{ID: bucketID})
	if err != nil {
		return nil, err
	}
	return bucket.LifecycleRules, nil
}

// setBucketLifecycleBody is used exclusively for SetBucketLifecycle to avoid
// touching other bucket fields.
type setBucketLifecycleBody struct {
	LifecycleRules []AdminLifecycleRule `json:"lifecycleRules"`
}

// SetBucketLifecycle replaces the lifecycle rules on a bucket.
// Pass an empty (non-nil) slice to clear all rules.
func (c *Client) SetBucketLifecycle(ctx context.Context, bucketID string, rules []AdminLifecycleRule) error {
	query := map[string]string{"id": bucketID}
	_, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/UpdateBucket", query, setBucketLifecycleBody{LifecycleRules: rules})
	return err
}

// AddBucketAliasRequest adds an alias to a bucket
// Garage uses #[serde(flatten)] with an untagged enum, so the alias fields
// are at the top level, not nested. Either use globalAlias OR (localAlias + accessKeyId).
type AddBucketAliasRequest struct {
	BucketID    string `json:"bucketId"`
	GlobalAlias string `json:"globalAlias,omitempty"` // For global aliases
	LocalAlias  string `json:"localAlias,omitempty"`  // For local aliases (requires accessKeyId)
	AccessKeyID string `json:"accessKeyId,omitempty"` // Required when using localAlias
}

// AddBucketAlias adds an alias to a bucket
func (c *Client) AddBucketAlias(ctx context.Context, req AddBucketAliasRequest) (*Bucket, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/AddBucketAlias", req)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// RemoveBucketAliasRequest removes an alias from a bucket
// Garage uses #[serde(flatten)] with an untagged enum, so the alias fields
// are at the top level, not nested. Either use globalAlias OR (localAlias + accessKeyId).
type RemoveBucketAliasRequest struct {
	BucketID    string `json:"bucketId"`
	GlobalAlias string `json:"globalAlias,omitempty"` // For global aliases
	LocalAlias  string `json:"localAlias,omitempty"`  // For local aliases (requires accessKeyId)
	AccessKeyID string `json:"accessKeyId,omitempty"` // Required when using localAlias
}

// RemoveBucketAlias removes an alias from a bucket
func (c *Client) RemoveBucketAlias(ctx context.Context, req RemoveBucketAliasRequest) (*Bucket, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/RemoveBucketAlias", req)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// CleanupIncompleteUploadsRequest is the request to clean up incomplete multipart uploads
type CleanupIncompleteUploadsRequest struct {
	BucketID      string `json:"bucketId"`
	OlderThanSecs uint64 `json:"olderThanSecs"`
}

// CleanupIncompleteUploadsResponse is the response from cleanup
type CleanupIncompleteUploadsResponse struct {
	UploadsDeleted uint64 `json:"uploadsDeleted"`
}

// CleanupIncompleteUploads removes incomplete multipart uploads older than the specified duration
func (c *Client) CleanupIncompleteUploads(ctx context.Context, bucketID string, olderThanSecs uint64) (*CleanupIncompleteUploadsResponse, error) {
	req := CleanupIncompleteUploadsRequest{
		BucketID:      bucketID,
		OlderThanSecs: olderThanSecs,
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/CleanupIncompleteUploads", req)
	if err != nil {
		return nil, err
	}

	var result CleanupIncompleteUploadsResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &result, nil
}
