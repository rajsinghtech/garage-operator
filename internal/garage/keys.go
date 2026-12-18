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

// Key represents a Garage access key
type Key struct {
	AccessKeyID     string         `json:"accessKeyId"`
	Created         *string        `json:"created,omitempty"` // RFC3339 timestamp
	Name            string         `json:"name"`
	Expiration      *string        `json:"expiration,omitempty"` // RFC3339 timestamp
	Expired         bool           `json:"expired"`
	SecretAccessKey string         `json:"secretAccessKey,omitempty"` // Only returned if showSecretKey=true
	Permissions     KeyPermissions `json:"permissions"`
	Buckets         []KeyBucket    `json:"buckets"`
}

// KeyPermissions represents key-level permissions
type KeyPermissions struct {
	CreateBucket bool `json:"createBucket"`
}

// KeyBucket represents a bucket accessible by a key
type KeyBucket struct {
	ID            string         `json:"id"`
	GlobalAliases []string       `json:"globalAliases"`
	LocalAliases  []string       `json:"localAliases"`
	Permissions   BucketKeyPerms `json:"permissions"`
}

// KeyListItem represents summary info for a key in the list response
// Note: This is different from full Key - Garage uses "id" instead of "accessKeyId" in list responses
type KeyListItem struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Created    *string `json:"created,omitempty"`
	Expiration *string `json:"expiration,omitempty"`
	Expired    bool    `json:"expired"`
}

// ListKeys returns all access keys (summary info only)
// Use GetKey for full key details
//
// Paged the same way as ListBuckets (Garage caps one answer at 10000 keys).
func (c *Client) ListKeys(ctx context.Context) ([]KeyListItem, error) {
	return listAllPages(ctx, c, "/v2/ListKeys", func(k KeyListItem) string { return k.ID })
}

// GetKeyRequest identifies a key (uses query params, not JSON body)
type GetKeyRequest struct {
	ID            string // Access key ID
	Search        string // Partial key ID or name to search
	ShowSecretKey bool   // Whether to return the secret access key
}

// GetKey returns information about a specific key
func (c *Client) GetKey(ctx context.Context, req GetKeyRequest) (*Key, error) {
	query := make(map[string]string)
	if req.ID != "" {
		query["id"] = req.ID
	}
	if req.Search != "" {
		query["search"] = req.Search
	}
	if req.ShowSecretKey {
		query["showSecretKey"] = "true"
	}

	resp, err := c.doRequestWithQuery(ctx, http.MethodGet, "/v2/GetKeyInfo", query, nil)
	if err != nil {
		return nil, err
	}

	var key Key
	if err := json.Unmarshal(resp, &key); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &key, nil
}

// CreateKeyRequest is the request to create a key.
// Garage's CreateKey API accepts the same fields as UpdateKey.
type CreateKeyRequest struct {
	Name         string          `json:"name,omitempty"`
	Expiration   *string         `json:"expiration,omitempty"` // RFC3339 timestamp
	NeverExpires bool            `json:"neverExpires,omitempty"`
	Allow        *KeyPermissions `json:"allow,omitempty"`
	Deny         *KeyPermissions `json:"deny,omitempty"`
}

// CreateKey creates a new access key
func (c *Client) CreateKey(ctx context.Context, name string) (*Key, error) {
	return c.CreateKeyWithOptions(ctx, CreateKeyRequest{Name: name})
}

// CreateKeyWithOptions creates a new access key with additional options like expiration and permissions
func (c *Client) CreateKeyWithOptions(ctx context.Context, req CreateKeyRequest) (*Key, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/CreateKey", req)
	if err != nil {
		return nil, err
	}

	var key Key
	if err := json.Unmarshal(resp, &key); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &key, nil
}

// ImportKeyRequest is the request to import an existing key
type ImportKeyRequest struct {
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
	Name            string `json:"name,omitempty"`
}

// ImportKey imports an existing access key
func (c *Client) ImportKey(ctx context.Context, req ImportKeyRequest) (*Key, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/ImportKey", req)
	if err != nil {
		return nil, err
	}

	var key Key
	if err := json.Unmarshal(resp, &key); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &key, nil
}

// UpdateKeyRequestBody is the JSON body for updating a key
type UpdateKeyRequestBody struct {
	Name         string          `json:"name,omitempty"`
	Expiration   *string         `json:"expiration,omitempty"` // RFC3339 timestamp or null
	NeverExpires bool            `json:"neverExpires,omitempty"`
	Allow        *KeyPermissions `json:"allow,omitempty"`
	Deny         *KeyPermissions `json:"deny,omitempty"`
}

// UpdateKeyRequest is the full request to update a key
type UpdateKeyRequest struct {
	ID   string // Access key ID (passed as query param)
	Body UpdateKeyRequestBody
}

// UpdateKey updates a key's name or permissions (id passed as query param, body as JSON)
func (c *Client) UpdateKey(ctx context.Context, req UpdateKeyRequest) (*Key, error) {
	query := map[string]string{"id": req.ID}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/UpdateKey", query, req.Body)
	if err != nil {
		return nil, err
	}

	var key Key
	if err := json.Unmarshal(resp, &key); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &key, nil
}

// DeleteKey deletes an access key (id passed as query param)
func (c *Client) DeleteKey(ctx context.Context, accessKeyID string) error {
	query := map[string]string{"id": accessKeyID}
	_, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/DeleteKey", query, nil)
	return err
}

// AllowBucketKeyRequest grants a key access to a bucket
type AllowBucketKeyRequest struct {
	BucketID    string         `json:"bucketId"`
	AccessKeyID string         `json:"accessKeyId"`
	Permissions BucketKeyPerms `json:"permissions"`
}

// AllowBucketKey grants a key access to a bucket
func (c *Client) AllowBucketKey(ctx context.Context, req AllowBucketKeyRequest) (*Bucket, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/AllowBucketKey", req)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}

// DenyBucketKeyRequest revokes a key's access to a bucket
// Note: Garage uses the same BucketKeyPermChangeRequest structure for both Allow and Deny.
// The Permissions field specifies WHICH permissions to deny (those set to true will be revoked).
type DenyBucketKeyRequest struct {
	BucketID    string         `json:"bucketId"`
	AccessKeyID string         `json:"accessKeyId"`
	Permissions BucketKeyPerms `json:"permissions"`
}

// DenyBucketKey revokes a key's access to a bucket
func (c *Client) DenyBucketKey(ctx context.Context, req DenyBucketKeyRequest) (*Bucket, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/DenyBucketKey", req)
	if err != nil {
		return nil, err
	}

	var bucket Bucket
	if err := json.Unmarshal(resp, &bucket); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &bucket, nil
}
