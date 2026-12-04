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
	"sync"
)

// ObservationRecorder remembers the GetClusterLayout and GetClusterStatus
// responses one controller pass already fetched, so an end-of-pass status
// observation can reuse them instead of issuing its own Admin API calls.
//
// A recorded layout is dropped once ApplyClusterLayout is attempted in the same
// pass: apply replaces the current layout version whose roles GetClusterLayout
// reports (Garage v2.6.0 src/api/admin/layout.rs:270-292 and :29-48), so an
// earlier read no longer describes committed membership. UpdateClusterLayout
// and RevertClusterLayout only touch the staging area, which GetClusterLayout
// reports separately from roles (src/api/admin/layout.rs:50-71).
type ObservationRecorder struct {
	mu           sync.Mutex
	layout       *ClusterLayout
	layoutFailed bool
	status       *ClusterStatus
	statusFailed bool
}

type observationRecorderKey struct{}

// WithObservationRecorder attaches recorder to ctx. Every Client call made
// with the returned context records into it.
func WithObservationRecorder(ctx context.Context, recorder *ObservationRecorder) context.Context {
	if recorder == nil {
		return ctx
	}
	return context.WithValue(ctx, observationRecorderKey{}, recorder)
}

func observationRecorderFrom(ctx context.Context) *ObservationRecorder {
	if ctx == nil {
		return nil
	}
	recorder, _ := ctx.Value(observationRecorderKey{}).(*ObservationRecorder)
	return recorder
}

// ClusterLayout returns the last layout read in this pass. attempted reports
// whether a read was attempted (and failed) after the last invalidation, so
// the caller does not repeat a request that just failed.
func (r *ObservationRecorder) ClusterLayout() (layout *ClusterLayout, attempted bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.layout, r.layout != nil || r.layoutFailed
}

// ClusterStatus returns the last cluster status read in this pass, with the
// same attempted semantics as ClusterLayout.
func (r *ObservationRecorder) ClusterStatus() (status *ClusterStatus, attempted bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status, r.status != nil || r.statusFailed
}

func recordClusterLayout(ctx context.Context, layout *ClusterLayout, err error) {
	r := observationRecorderFrom(ctx)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.layoutFailed = r.layout == nil
		return
	}
	copied := *layout
	r.layout, r.layoutFailed = &copied, false
}

func recordClusterStatus(ctx context.Context, status *ClusterStatus, err error) {
	r := observationRecorderFrom(ctx)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.statusFailed = r.status == nil
		return
	}
	copied := *status
	r.status, r.statusFailed = &copied, false
}

func invalidateRecordedClusterLayout(ctx context.Context) {
	r := observationRecorderFrom(ctx)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.layout, r.layoutFailed = nil, false
}

// ObservationRecorderFrom returns the recorder attached to ctx, or nil. A nil
// recorder reports nothing recorded.
func ObservationRecorderFrom(ctx context.Context) *ObservationRecorder {
	return observationRecorderFrom(ctx)
}
