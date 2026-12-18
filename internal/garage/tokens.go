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
	"time"
)

// AdminTokenInfo is Garage v2's metadata for a dynamic Admin API token. Static
// configured admin/metrics pseudo-entries returned by ListAdminTokens have a
// nil ID and cannot be updated or deleted through the table API.
type AdminTokenInfo struct {
	ID         *string    `json:"id"`
	Created    *time.Time `json:"created"`
	Name       string     `json:"name"`
	Expiration *time.Time `json:"expiration"`
	Expired    bool       `json:"expired"`
	Scope      []string   `json:"scope"`
}

// AdminTokenUpdate is accepted by CreateAdminToken and UpdateAdminToken.
type AdminTokenUpdate struct {
	Name         *string    `json:"name,omitempty"`
	Expiration   *time.Time `json:"expiration,omitempty"`
	NeverExpires bool       `json:"neverExpires,omitempty"`
	Scope        *[]string  `json:"scope,omitempty"`
}

// CreateAdminTokenResponse contains the one-time bearer secret plus flattened
// token metadata.
type CreateAdminTokenResponse struct {
	SecretToken string `json:"secretToken"`
	AdminTokenInfo
}

// ListAdminTokens returns dynamic table entries and Garage's static configured
// pseudo-entries (the latter have ID=nil).
func (c *Client) ListAdminTokens(ctx context.Context) ([]AdminTokenInfo, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/ListAdminTokens", nil)
	if err != nil {
		return nil, err
	}
	var tokens []AdminTokenInfo
	if err := json.Unmarshal(resp, &tokens); err != nil {
		return nil, fmt.Errorf("failed to unmarshal admin token list: %w", err)
	}
	return tokens, nil
}

// GetAdminTokenInfo retrieves exactly one dynamic token by full ID or unique
// search string. Exactly one of id and search must be non-empty.
func (c *Client) GetAdminTokenInfo(ctx context.Context, id, search string) (*AdminTokenInfo, error) {
	if (id == "") == (search == "") {
		return nil, fmt.Errorf("exactly one of admin token id or search must be provided")
	}
	query := map[string]string{}
	if id != "" {
		query["id"] = id
	} else {
		query["search"] = search
	}
	resp, err := c.doRequestWithQuery(ctx, http.MethodGet, "/v2/GetAdminTokenInfo", query, nil)
	if err != nil {
		return nil, err
	}
	var info AdminTokenInfo
	if err := json.Unmarshal(resp, &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal admin token info: %w", err)
	}
	return &info, nil
}

// CreateAdminToken creates a table-backed token. SecretToken is returned by
// Garage only once and must be durably persisted by the caller.
func (c *Client) CreateAdminToken(ctx context.Context, update AdminTokenUpdate) (*CreateAdminTokenResponse, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, "/v2/CreateAdminToken", update)
	if err != nil {
		return nil, err
	}
	var created CreateAdminTokenResponse
	if err := json.Unmarshal(resp, &created); err != nil {
		return nil, fmt.Errorf("failed to unmarshal created admin token: %w", err)
	}
	if created.ID == nil || *created.ID == "" || created.SecretToken == "" {
		return nil, fmt.Errorf("garage returned an incomplete dynamic admin token")
	}
	return &created, nil
}

// UpdateAdminToken changes metadata, expiry, or scope for a dynamic token.
func (c *Client) UpdateAdminToken(ctx context.Context, id string, update AdminTokenUpdate) (*AdminTokenInfo, error) {
	if id == "" {
		return nil, fmt.Errorf("admin token id must not be empty")
	}
	resp, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/UpdateAdminToken", map[string]string{"id": id}, update)
	if err != nil {
		return nil, err
	}
	var info AdminTokenInfo
	if err := json.Unmarshal(resp, &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal updated admin token: %w", err)
	}
	return &info, nil
}

// DeleteAdminToken tombstones a dynamic token. Garage uses POST rather than
// HTTP DELETE for this v2 endpoint.
func (c *Client) DeleteAdminToken(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("admin token id must not be empty")
	}
	_, err := c.doRequestWithQuery(ctx, http.MethodPost, "/v2/DeleteAdminToken", map[string]string{"id": id}, nil)
	return err
}

// GetCurrentAdminTokenInfo verifies the client's own bearer against the
// endpoint and returns its effective dynamic/static metadata.
func (c *Client) GetCurrentAdminTokenInfo(ctx context.Context) (*AdminTokenInfo, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/v2/GetCurrentAdminTokenInfo", nil)
	if err != nil {
		return nil, err
	}
	var info AdminTokenInfo
	if err := json.Unmarshal(resp, &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal current admin token info: %w", err)
	}
	return &info, nil
}
