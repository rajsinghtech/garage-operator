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
	"testing"

	"k8s.io/utils/ptr"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage rejects indexDocument/errorDocument when disabling website access
// (src/api/admin/bucket.rs:374-378) and requires indexDocument when enabling
// (bucket.rs:364-366).
func TestBuildWebsiteAccess(t *testing.T) {
	on := &garage.Bucket{WebsiteAccess: true, WebsiteConfig: &garage.WebsiteConfig{IndexDocument: "index.html"}}
	off := &garage.Bucket{}
	tests := []struct {
		name     string
		spec     *garagev1beta1.WebsiteConfig
		existing *garage.Bucket
		want     *garage.UpdateBucketWebsiteAccess
	}{
		{"nil spec, on", nil, on, &garage.UpdateBucketWebsiteAccess{}},
		{"nil spec, off", nil, off, nil},
		{"disable with defaulted index (#731)", &garagev1beta1.WebsiteConfig{Enabled: ptr.To(false), IndexDocument: "index.html", ErrorDocument: "e.html"}, on, &garage.UpdateBucketWebsiteAccess{}},
		{"enabled unset with defaulted index, on", &garagev1beta1.WebsiteConfig{IndexDocument: "index.html"}, on, &garage.UpdateBucketWebsiteAccess{}},
		{"disabled, already off", &garagev1beta1.WebsiteConfig{Enabled: ptr.To(false), IndexDocument: "index.html"}, off, nil},
		{"enable defaults index", &garagev1beta1.WebsiteConfig{Enabled: ptr.To(true)}, off, &garage.UpdateBucketWebsiteAccess{Enabled: true, IndexDocument: "index.html"}},
		{"enable, in sync", &garagev1beta1.WebsiteConfig{Enabled: ptr.To(true), IndexDocument: "index.html"}, on, nil},
		{"enable, error doc changed", &garagev1beta1.WebsiteConfig{Enabled: ptr.To(true), IndexDocument: "index.html", ErrorDocument: "e.html"}, on, &garage.UpdateBucketWebsiteAccess{Enabled: true, IndexDocument: "index.html", ErrorDocument: "e.html"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildWebsiteAccess(tt.spec, tt.existing)
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
