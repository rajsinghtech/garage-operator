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
	"math"
	"testing"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// Garage accepts a quota below current usage (src/api/admin/bucket.rs:383-388)
// and quotas are u64 (src/api/admin/api.rs:980-986), so status must saturate
// rather than wrap negative.
func TestProjectBucketQuotaUsageSaturates(t *testing.T) {
	t.Parallel()
	oneByte := uint64(1)
	huge := uint64(math.MaxUint64)
	usage := projectBucketQuotaUsage(&garage.Bucket{
		Bytes:   100 << 30,
		Objects: 5,
		Quotas:  &garage.BucketQuotas{MaxSize: &oneByte, MaxObjects: &huge},
	})
	if usage.SizePercent != math.MaxInt32 {
		t.Fatalf("SizePercent = %d, want saturated %d", usage.SizePercent, int32(math.MaxInt32))
	}
	if usage.SizeLimit != 1 {
		t.Fatalf("SizeLimit = %d, want 1", usage.SizeLimit)
	}
	if usage.ObjectLimit != math.MaxInt64 || usage.ObjectPercent != 0 {
		t.Fatalf("ObjectLimit = %d ObjectPercent = %d, want saturated MaxInt64 and 0", usage.ObjectLimit, usage.ObjectPercent)
	}

	half := uint64(200)
	usage = projectBucketQuotaUsage(&garage.Bucket{Bytes: 100, Quotas: &garage.BucketQuotas{MaxSize: &half}})
	if usage.SizePercent != 50 || usage.SizeLimit != 200 || usage.ObjectLimit != 0 {
		t.Fatalf("ordinary usage = %+v, want 50%% of 200", usage)
	}
	if usage := projectBucketQuotaUsage(&garage.Bucket{Bytes: 7}); usage.SizeBytes != 7 || usage.SizeLimit != 0 || usage.SizePercent != 0 {
		t.Fatalf("no-quota usage = %+v", usage)
	}
}
