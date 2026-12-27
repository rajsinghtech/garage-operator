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
	"testing"

	"github.com/stretchr/testify/require"
)

func provisionedCondition(t *testing.T, status map[string]any) map[string]any {
	t.Helper()
	for _, cond := range cosiStatusConditions(status) {
		if cond["type"] == cosiProvisionedCondition {
			return cond
		}
	}
	t.Fatal("Provisioned condition missing")
	return nil
}

func TestSetCOSIProvisionedConditionLifecycle(t *testing.T) {
	status := map[string]any{
		"conditions": []any{
			map[string]any{
				"type":               "ResourcesValidated",
				"status":             "True",
				"reason":             "ResourcesValid",
				"message":            "ok",
				"lastTransitionTime": "2026-12-01T00:00:00Z",
			},
		},
	}

	setCOSIProvisionedCondition(status, cosiProvisionedFailed("backend unavailable", false))
	cond := provisionedCondition(t, status)
	require.Equal(t, cosiConditionStatusUnknown, cond["status"])
	require.Equal(t, cosiReasonRetryableDriverError, cond["reason"])
	require.Equal(t, "backend unavailable", cond["message"])
	require.NotEmpty(t, cond["lastTransitionTime"])
	_, hasObserved := cond["observedGeneration"]
	require.False(t, hasObserved, "COSI does not manage observedGeneration")
	firstTransition := cond["lastTransitionTime"]

	// Same status: lastTransitionTime is preserved even if the message changes.
	for _, raw := range status["conditions"].([]any) {
		c := raw.(map[string]any)
		if c["type"] == cosiProvisionedCondition {
			c["lastTransitionTime"] = "2026-12-02T00:00:00Z"
		}
	}
	setCOSIProvisionedCondition(status, cosiProvisionedFailed("still unavailable", false))
	cond = provisionedCondition(t, status)
	require.Equal(t, "2026-12-02T00:00:00Z", cond["lastTransitionTime"])
	require.Equal(t, "still unavailable", cond["message"])
	_ = firstTransition

	// Transition to True updates lastTransitionTime and keeps other conditions.
	setCOSIProvisionedCondition(status, cosiProvisionedSucceeded(cosiBucketProvisionedMessage))
	cond = provisionedCondition(t, status)
	require.Equal(t, cosiConditionStatusTrue, cond["status"])
	require.Equal(t, cosiReasonSucceeded, cond["reason"])
	require.Equal(t, cosiBucketProvisionedMessage, cond["message"])
	require.NotEqual(t, "2026-12-02T00:00:00Z", cond["lastTransitionTime"])
	trueTransition := cond["lastTransitionTime"]

	setCOSIProvisionedCondition(status, cosiProvisionedSucceeded(cosiBucketProvisionedMessage))
	cond = provisionedCondition(t, status)
	require.Equal(t, trueTransition, cond["lastTransitionTime"])

	// Provisioned=True is monotonic.
	setCOSIProvisionedCondition(status, cosiProvisionedFailed("later error", false))
	setCOSIProvisionedCondition(status, cosiProvisionedInvalid("invalid"))
	cond = provisionedCondition(t, status)
	require.Equal(t, cosiConditionStatusTrue, cond["status"])
	require.Equal(t, trueTransition, cond["lastTransitionTime"])

	require.Len(t, cosiStatusConditions(status), 2)
	require.Equal(t, "ResourcesValidated", cosiStatusConditions(status)[0]["type"])
}

func TestSetCOSIProvisionedConditionTerminalFailure(t *testing.T) {
	status := map[string]any{}
	setCOSIProvisionedCondition(status, cosiProvisionedFailed("static provisioning not supported", true))
	cond := provisionedCondition(t, status)
	require.Equal(t, cosiConditionStatusFalse, cond["status"])
	require.Equal(t, cosiReasonNonRetryableDriverErr, cond["reason"])

	setLegacyCOSIReadiness(status, false, "static provisioning not supported")
	require.Equal(t, false, status["readyToUse"])
	errObj, ok := status["error"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "static provisioning not supported", errObj["message"])

	setLegacyCOSIReadiness(status, true, "")
	require.Equal(t, true, status["readyToUse"])
	_, hasErr := status["error"]
	require.False(t, hasErr)
}

func TestBucketProvisionFailureClassification(t *testing.T) {
	require.Equal(t, cosiReasonRetryableDriverError, cosiProvisionedFailed("x", false).reason)
	require.Equal(t, cosiConditionStatusFalse, cosiProvisionedInvalid("x").status)
	require.Equal(t, cosiReasonResourcesInvalid, cosiProvisionedInvalid("x").reason)
}
