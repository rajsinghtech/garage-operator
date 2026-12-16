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

package utils

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestIsTransientCertManagerDownloadErr(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("download cert-manager manifest: %w", context.DeadlineExceeded), true},
		{fmt.Errorf("download cert-manager manifest: HTTP 503 Service Unavailable"), true},
		{fmt.Errorf("download cert-manager manifest: HTTP 404 Not Found"), false},
		{errors.New("cert-manager manifest sha256 mismatch"), false},
	} {
		if got := isTransientCertManagerDownloadErr(tc.err); got != tc.want {
			t.Errorf("isTransientCertManagerDownloadErr(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
