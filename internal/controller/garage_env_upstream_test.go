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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

// garageServerEnvVars lists every GARAGE_* environment variable the Garage
// server binary reads, verified against upstream Garage v2.6.0 and main-v2:
//   - GARAGE_CONFIG_FILE: src/garage/main.rs:57
//   - GARAGE_LOG_TO_SYSLOG: src/garage/main.rs:206
//   - GARAGE_LOG_TO_JOURNALD: src/garage/main.rs:241
//   - GARAGE_LOG_FORMAT: src/garage/main.rs:278
//   - GARAGE_ALLOW_WORLD_READABLE_SECRETS: src/garage/secrets.rs:16
//   - GARAGE_RPC_SECRET / GARAGE_RPC_SECRET_FILE: src/garage/secrets.rs:25,32
//   - GARAGE_ADMIN_TOKEN / GARAGE_ADMIN_TOKEN_FILE: src/garage/secrets.rs:39,46
//   - GARAGE_METRICS_TOKEN / GARAGE_METRICS_TOKEN_FILE: src/garage/secrets.rs:53,60
//
// GARAGE_RPC_HOST (src/garage/main.rs:47) is a CLI client option, and the
// GARAGE_DEFAULT_* / GARAGE_TEST_* / GARAGE_CAUSALITY_TOKEN / GARAGE_WEBADMIN_DIST
// variables belong to the CLI, integration tests, k2v-client, or build time.
// GARAGE_NODE_HOST is not read anywhere upstream.
var garageServerEnvVars = map[string]struct{}{
	"GARAGE_CONFIG_FILE":                  {},
	"GARAGE_LOG_TO_SYSLOG":                {},
	"GARAGE_LOG_TO_JOURNALD":              {},
	"GARAGE_LOG_FORMAT":                   {},
	"GARAGE_ALLOW_WORLD_READABLE_SECRETS": {},
	envGarageRPCSecret:                    {},
	envGarageRPCSecretFile:                {},
	envGarageAdminToken:                   {},
	envGarageAdminTokenFile:               {},
	envGarageMetricsToken:                 {},
	envGarageMetricsTokenFile:             {},
}

func secretVolume(name string) corev1.Volume {
	return corev1.Volume{
		Name: name,
		VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{SecretName: name + "-abc123"},
		},
	}
}

// TestBuildGaragePodSpec_OnlyUpstreamGarageEnvVars ensures the operator never
// injects a GARAGE_* variable that Garage does not read (such as the former
// GARAGE_NODE_HOST downward-API entry).
func TestBuildGaragePodSpec_OnlyUpstreamGarageEnvVars(t *testing.T) {
	volumes := []corev1.Volume{
		secretVolume(RPCSecretKey),
		secretVolume(DefaultAdminTokenKey),
		secretVolume(metricsTokenVolumeName),
	}
	spec := buildGaragePodSpec(PodSpecConfig{
		Image: defaultGarageImage,
		Logging: &garagev1beta2.LoggingConfig{
			Level:    "garage=debug",
			Syslog:   true,
			Journald: true,
		},
	}, volumes, nil, nil)
	if len(spec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(spec.Containers))
	}

	got := map[string]bool{}
	for _, e := range spec.Containers[0].Env {
		got[e.Name] = true
		if strings.HasPrefix(e.Name, "GARAGE_") {
			if _, ok := garageServerEnvVars[e.Name]; !ok {
				t.Errorf("operator injects %s, which Garage does not read", e.Name)
			}
		}
		if e.ValueFrom != nil && e.ValueFrom.FieldRef != nil {
			t.Errorf("unexpected downward-API env %s from %s", e.Name, e.ValueFrom.FieldRef.FieldPath)
		}
	}
	for _, want := range []string{
		"RUST_LOG",
		"GARAGE_LOG_TO_SYSLOG",
		"GARAGE_LOG_TO_JOURNALD",
		envGarageRPCSecret,
		envGarageAdminToken,
		envGarageMetricsToken,
		envGarageConfigFile,
	} {
		if !got[want] {
			t.Errorf("expected built-in env %s, got %v", want, spec.Containers[0].Env)
		}
	}
	if got["GARAGE_NODE_HOST"] {
		t.Errorf("GARAGE_NODE_HOST is not read by Garage and must not be injected")
	}
	// GARAGE_CONFIG_FILE must stay last so nothing rendered earlier can shadow it.
	env := spec.Containers[0].Env
	if env[len(env)-1].Name != envGarageConfigFile {
		t.Errorf("expected %s last, got %s", envGarageConfigFile, env[len(env)-1].Name)
	}
}
