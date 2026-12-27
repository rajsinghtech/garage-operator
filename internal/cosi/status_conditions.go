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

package cosi

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cosiv1alpha2 "sigs.k8s.io/container-object-storage-interface/client/apis/objectstorage/v1alpha2"
)

// COSI status moved from readyToUse/error to a Provisioned condition
// (kubernetes-sigs/container-object-storage-interface#442 added conditions on
// 2026-11-30; #473 made the BucketClaim controller wait for Bucket
// Provisioned=True on 2026-12-17; #475 removed readyToUse and error on
// 2026-12-21). The pinned COSI client module predates status.conditions, so
// status is read and written as unstructured data. That lets one write carry
// both the legacy fields and the condition: a CRD prunes whichever of them its
// schema does not define, and a typed Status().Update through the pinned
// client would otherwise drop status.conditions entirely.
const (
	cosiProvisionedCondition = "Provisioned"

	cosiReasonSucceeded             = "Succeeded"
	cosiReasonRetryableDriverError  = "RetryableDriverError"
	cosiReasonNonRetryableDriverErr = "NonRetryableDriverError"
	cosiReasonResourcesInvalid      = "ResourcesInvalid"
	cosiConditionStatusTrue         = "True"
	cosiConditionStatusFalse        = "False"
	cosiConditionStatusUnknown      = "Unknown"
	cosiConditionMessageMaxRunes    = 32767
	cosiBucketProvisionedMessage    = "Bucket provisioning succeeded"
	cosiBucketAccessProvisionedMsg  = "BucketAccess provisioning succeeded"
	cosiStatusField                 = "status"
)

// cosiProvisionedState is the Provisioned condition the driver reports.
type cosiProvisionedState struct {
	status  string
	reason  string
	message string
}

func cosiProvisionedSucceeded(message string) cosiProvisionedState {
	return cosiProvisionedState{status: cosiConditionStatusTrue, reason: cosiReasonSucceeded, message: message}
}

// cosiProvisionedFailed mirrors the upstream sidecar: a retryable failure is
// Provisioned=Unknown (it may still succeed), a failure that cannot succeed
// without a spec or configuration change is Provisioned=False
// (sidecar/pkg/reconciler/bucket.go:119-141 and bucketaccess.go:98-120 at
// upstream 08ba68b).
func cosiProvisionedFailed(message string, terminal bool) cosiProvisionedState {
	if terminal {
		return cosiProvisionedState{status: cosiConditionStatusFalse, reason: cosiReasonNonRetryableDriverErr, message: message}
	}
	return cosiProvisionedState{status: cosiConditionStatusUnknown, reason: cosiReasonRetryableDriverError, message: message}
}

func cosiProvisionedInvalid(message string) cosiProvisionedState {
	return cosiProvisionedState{status: cosiConditionStatusFalse, reason: cosiReasonResourcesInvalid, message: message}
}

func unstructuredCOSIObject(kind string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   cosiv1alpha2.GroupVersion.Group,
		Version: cosiv1alpha2.GroupVersion.Version,
		Kind:    kind,
	})
	return u
}

// updateCOSIStatus re-reads obj as unstructured data, applies mutate to its
// status map, and writes the status back when it changed. Conflicts are
// retried against a fresh read. The object must still be the incarnation the
// caller reconciled.
func updateCOSIStatus(
	ctx context.Context, c client.Client, obj client.Object, kind string, mutate func(status map[string]any),
) error {
	key := client.ObjectKeyFromObject(obj)
	uid := obj.GetUID()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		u := unstructuredCOSIObject(kind)
		if err := c.Get(ctx, key, u); err != nil {
			return err
		}
		if uid != "" && u.GetUID() != uid {
			return fmt.Errorf("%s %s was recreated (UID %s, reconciled %s); retrying", kind, key, u.GetUID(), uid)
		}
		status, _, err := unstructured.NestedMap(u.Object, cosiStatusField)
		if err != nil {
			return fmt.Errorf("read %s %s status: %w", kind, key, err)
		}
		if status == nil {
			status = map[string]any{}
		}
		before := unstructured.Unstructured{Object: map[string]any{cosiStatusField: runtimeDeepCopyMap(status)}}
		mutate(status)
		after := unstructured.Unstructured{Object: map[string]any{cosiStatusField: status}}
		if equality.Semantic.DeepEqual(before.Object, after.Object) {
			return nil
		}
		if err := unstructured.SetNestedMap(u.Object, status, cosiStatusField); err != nil {
			return fmt.Errorf("set %s %s status: %w", kind, key, err)
		}
		return c.Status().Update(ctx, u)
	})
}

func runtimeDeepCopyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch t := v.(type) {
		case map[string]any:
			out[k] = runtimeDeepCopyMap(t)
		case []any:
			cp := make([]any, len(t))
			for i, item := range t {
				if m, ok := item.(map[string]any); ok {
					cp[i] = runtimeDeepCopyMap(m)
				} else {
					cp[i] = item
				}
			}
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

// setCOSIProvisionedCondition sets the Provisioned condition, keeping every
// other condition and preserving lastTransitionTime while the status is
// unchanged. Like the upstream helper it never moves Provisioned=True to
// another status except through deletion, which upstream owns, and it leaves
// observedGeneration unset because COSI does not manage it
// (internal/conditions/conditions.go:35-52, 72-90 at upstream 08ba68b).
func setCOSIProvisionedCondition(status map[string]any, want cosiProvisionedState) {
	conditions, _, _ := unstructured.NestedSlice(status, "conditions")
	idx := -1
	var existing map[string]any
	for i, raw := range conditions {
		cond, ok := raw.(map[string]any)
		if ok && cond["type"] == cosiProvisionedCondition {
			idx, existing = i, cond
			break
		}
	}
	if existing != nil && existing["status"] == cosiConditionStatusTrue && want.status != cosiConditionStatusTrue {
		return
	}
	message := want.message
	if runes := []rune(message); len(runes) > cosiConditionMessageMaxRunes {
		message = string(runes[:cosiConditionMessageMaxRunes])
	}
	transition := metav1.Now().UTC().Format(time.RFC3339)
	if existing != nil && existing["status"] == want.status {
		if prev, ok := existing["lastTransitionTime"].(string); ok && prev != "" {
			transition = prev
		}
	}
	next := map[string]any{
		"type":               cosiProvisionedCondition,
		"status":             want.status,
		"reason":             want.reason,
		"message":            message,
		"lastTransitionTime": transition,
	}
	if existing != nil && reflect.DeepEqual(existing, next) {
		return
	}
	if idx >= 0 {
		conditions[idx] = next
	} else {
		conditions = append(conditions, next)
	}
	_ = unstructured.SetNestedSlice(status, conditions, "conditions")
}

// setLegacyCOSIReadiness writes readyToUse and error for COSI CRDs that still
// define them. Newer CRDs prune both fields.
func setLegacyCOSIReadiness(status map[string]any, ready bool, message string) {
	status["readyToUse"] = ready
	if ready || message == "" {
		delete(status, "error")
		return
	}
	status["error"] = map[string]any{
		"time":    metav1.Now().UTC().Format(time.RFC3339),
		"message": message,
	}
}

func cosiStatusConditions(status map[string]any) []map[string]any {
	conditions, _, _ := unstructured.NestedSlice(status, "conditions")
	out := make([]map[string]any, 0, len(conditions))
	for _, raw := range conditions {
		if cond, ok := raw.(map[string]any); ok {
			out = append(out, cond)
		}
	}
	return out
}

func cosiProvisionedStatus(status map[string]any) string {
	for _, cond := range cosiStatusConditions(status) {
		if cond["type"] == cosiProvisionedCondition {
			s, _ := cond["status"].(string)
			return s
		}
	}
	return ""
}

// cosiUnstructuredValue converts a typed status value into the plain JSON
// types an unstructured object stores.
func cosiUnstructuredValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// bucketProvisionFailure classifies a Bucket reconcile error the way the
// upstream sidecar classifies driver errors. Requests Garage can never serve
// are Provisioned=False; everything else is retried and reported as
// Provisioned=Unknown.
func bucketProvisionFailure(bucket *cosiv1alpha2.Bucket, err error) cosiProvisionedState {
	msg := err.Error()
	switch {
	case bucket.Spec.ExistingBucketID != "" && strings.Contains(msg, "static provisioning not supported"):
		return cosiProvisionedFailed(msg, true)
	case strings.HasPrefix(msg, "garage requires exactly one bucket protocol"):
		return cosiProvisionedInvalid(msg)
	case strings.HasPrefix(msg, "dynamic provisioning requires bucketClaimRef"):
		return cosiProvisionedInvalid(msg)
	case strings.HasPrefix(msg, "parse parameters:"):
		return cosiProvisionedInvalid(msg)
	default:
		return cosiProvisionedFailed(msg, false)
	}
}

// accessProvisionFailure classifies a BucketAccess reconcile error.
func accessProvisionFailure(err error) cosiProvisionedState {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "ServiceAccount auth not supported"):
		return cosiProvisionedFailed(msg, true)
	case strings.HasPrefix(msg, "garage supports only the S3 protocol"):
		return cosiProvisionedInvalid(msg)
	case strings.HasPrefix(msg, "parse params:"):
		return cosiProvisionedInvalid(msg)
	case strings.Contains(msg, "same accessSecretName"):
		return cosiProvisionedInvalid(msg)
	case strings.Contains(msg, "is shared by multiple same-name BucketAccesses"):
		return cosiProvisionedFailed(msg, true)
	default:
		return cosiProvisionedFailed(msg, false)
	}
}
