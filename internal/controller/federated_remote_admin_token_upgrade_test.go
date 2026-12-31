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
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garageconfig"
)

// TestRemoteClusterMissingTokenRefReportsCondition covers the upgrade case: a
// stored remoteClusters entry without connection.adminTokenSecretRef is no
// longer contacted, and RemoteClustersHealthy says so immediately, even when
// the remote was seen recently.
func TestRemoteClusterMissingTokenRefReportsCondition(t *testing.T) {
	t.Parallel()

	recent := metav1.Now()
	cluster := remoteTokenSecurityCluster("http://remote.example:3903")
	cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef = nil
	cluster.Status.RemoteClusters = []garagev1beta2.RemoteClusterStatus{{
		Name: cluster.Spec.RemoteClusters[1].Name, Connected: false, LastSeen: &recent,
	}}
	setClusterHealthConditions(cluster)
	cond := meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionRemoteClustersHealthy)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != garagev1beta1.ReasonAdminTokenMissing {
		t.Fatalf("RemoteClustersHealthy = %+v, want False/%s", cond, garagev1beta1.ReasonAdminTokenMissing)
	}
	if !strings.Contains(cond.Message, "adminTokenSecretRef") || !strings.Contains(cond.Message, cluster.Spec.RemoteClusters[1].Name) {
		t.Fatalf("message %q does not name the remote and adminTokenSecretRef", cond.Message)
	}

	// The self entry (same zone) is never contacted, so it is not reported.
	cluster.Spec.RemoteClusters[1].Connection.AdminTokenSecretRef = remoteTokenSecurityRef(federatedBootstrapTokenSecret)
	cluster.Spec.RemoteClusters[0].Connection.AdminTokenSecretRef = nil
	if missing := remoteClustersMissingAdminTokenRef(cluster); len(missing) != 0 {
		t.Fatalf("self entry reported as missing a token reference: %v", missing)
	}
	cluster.Status.RemoteClusters[0].Connected = true
	setClusterHealthConditions(cluster)
	cond = meta.FindStatusCondition(cluster.Status.Conditions, garagev1beta1.ConditionRemoteClustersHealthy)
	if cond == nil || cond.Reason == garagev1beta1.ReasonAdminTokenMissing {
		t.Fatalf("RemoteClustersHealthy = %+v, want no AdminTokenMissing once every remote has a reference", cond)
	}
}

// TestRemoteAdminEndpointAcceptedForms checks that the controller-side endpoint
// check keeps accepting the forms users legitimately configure.
func TestRemoteAdminEndpointAcceptedForms(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{
		"http://host:3903",
		"https://host",
		"http://[fd00::1]:3903",
		"https://[2001:db8::1]",
		"http://192.0.2.10:3903",
		"https://garage-eu-admin.example.net:3903/garage",
	} {
		cluster := remoteTokenSecurityCluster(endpoint)
		token, err := remoteClusterAdminToken(
			context.Background(), remoteTokenSecurityClient(t, cluster), cluster, cluster.Spec.RemoteClusters[1],
		)
		if err != nil || token != federatedBootstrapRemoteToken {
			t.Errorf("endpoint %q: token resolved = %v, err = %v", endpoint, token != "", err)
		}
	}
	for _, endpoint := range []string{
		"http://user@remote.example:3903",
		"https://user:pass@[fd00::1]:3903",
		"http://host:3903?x=1",
		"http://host:0",
	} {
		if err := garageconfig.ValidateAdminAPIEndpoint(endpoint, "endpoint"); err == nil {
			t.Errorf("endpoint %q was accepted", endpoint)
		}
		cluster := remoteTokenSecurityCluster(endpoint)
		if _, err := remoteClusterAdminToken(
			context.Background(), remoteTokenSecurityClient(t, cluster), cluster, cluster.Spec.RemoteClusters[1],
		); err == nil {
			t.Errorf("endpoint %q was accepted for remote admin credentials", endpoint)
		}
	}
}
