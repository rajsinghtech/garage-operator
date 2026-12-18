//go:build e2e
// +build e2e

/*
Copyright 2026 Raj Singh.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package e2e

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/rajsinghtech/garage-operator/test/utils"
)

// stripKubectlWarnings drops any line beginning with "Warning:" (kubectl emits
// deprecation warnings on stderr, but utils.Run combines stderr+stdout).
func stripKubectlWarnings(s string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Warning:") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

// These specs cover GarageCluster v1beta2 API behavior and v1beta1 retirement:
//
//  1. Unserved v1beta1 GarageCluster manifests are rejected by the apiserver
//  2. v1beta2 unified cluster (storage + gateway in one CR, defaulted role: Unified)
//  3. v1beta2 edge gateway with connectTo (defaulted role: EdgeGateway)
//  4. Tombstone cleanup on gateway scale up/down
//  5. Persistent gateway identity survives pod replacement
//
// The suite assumes the operator is already deployed by the main e2e suite's
// BeforeAll. We share its namespace and admin token where convenient and create
// scoped CRs per scenario.

var _ = Describe("Dual API Version", Ordered, Label("dual-version"), func() {
	const (
		testNS            = "garage-dualver"
		adminTokenSecret  = "garage-admin-token-dv"
		adminTokenValue   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		v2Unified         = "v2-unified"
		v2EdgeGateway     = "v2-edge-gateway"
		v2ScaleCluster    = "v2-scale"
		v2RotationCluster = "v2-rotation"
	)
	type gatewayTopologySnapshot struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Status struct {
			ObservedGeneration   int64 `json:"observedGeneration"`
			GatewayReplicas      int   `json:"gatewayReplicas"`
			GatewayReadyReplicas int   `json:"gatewayReadyReplicas"`
			StorageDrain         *struct {
				TransactionID string `json:"transactionId"`
			} `json:"storageDrain"`
		} `json:"status"`
	}
	type gatewayNodeList struct {
		Items []struct {
			Metadata struct {
				Name              string  `json:"name"`
				DeletionTimestamp *string `json:"deletionTimestamp"`
			} `json:"metadata"`
		} `json:"items"`
	}
	gatewayRoleIDs := func(layout garageLayoutSnapshot) []string {
		ids := make([]string, 0)
		for _, role := range layout.Roles {
			gatewayTag := false
			for _, tag := range role.Tags {
				if tag == "tier:gateway" {
					gatewayTag = true
					break
				}
			}
			if gatewayTag && role.Capacity == nil && role.ID != "" {
				ids = append(ids, role.ID)
			}
		}
		return ids
	}
	applyManifest := func(manifest, description string) {
		GinkgoHelper()
		Eventually(func(g Gomega) {
			apply := exec.Command("kubectl", "apply", "-f", "-")
			apply.Stdin = strings.NewReader(manifest)
			out, err := utils.Run(apply)
			g.Expect(err).NotTo(HaveOccurred(), "%s: %s", description, out)
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
	}

	gatewayTopologyConverged := func(g Gomega, replicas int) {
		out, err := utils.Run(exec.Command("kubectl", "get", "garageclusters.v1beta2.garage.rajsingh.info", v2ScaleCluster, "-n", testNS, "-o", "json"))
		g.Expect(err).NotTo(HaveOccurred())
		var snapshot gatewayTopologySnapshot
		g.Expect(json.Unmarshal([]byte(out), &snapshot)).To(Succeed())
		g.Expect(snapshot.Status.ObservedGeneration).To(Equal(snapshot.Metadata.Generation),
			"cluster status has not observed the current scale generation")
		g.Expect(snapshot.Status.GatewayReplicas).To(Equal(replicas))
		g.Expect(snapshot.Status.GatewayReadyReplicas).To(Equal(replicas))
		g.Expect(snapshot.Status.StorageDrain).To(BeNil(),
			"the prior exact gateway drain actor must complete before another topology mutation")

		out, err = utils.Run(exec.Command("kubectl", "get", "garagenodes.garage.rajsingh.info", "-n", testNS,
			"-l", "garage.rajsingh.info/cluster="+v2ScaleCluster+",garage.rajsingh.info/tier=gateway", "-o", "json"))
		g.Expect(err).NotTo(HaveOccurred())
		var nodes gatewayNodeList
		g.Expect(json.Unmarshal([]byte(out), &nodes)).To(Succeed())
		g.Expect(nodes.Items).To(HaveLen(replicas),
			"all serialized gateway retirements or admissions must finish before reversing direction")
		for _, node := range nodes.Items {
			g.Expect(node.Metadata.DeletionTimestamp).To(BeNil(),
				"gateway GarageNode %s is still retiring", node.Metadata.Name)
		}

		layout, history := readGarageLayoutSnapshot(
			g, testNS, "dual-version-gateway-topology", v2ScaleCluster, adminTokenValue,
		)
		g.Expect(layout.StagedRoleChanges).To(BeEmpty(),
			"Garage's live global staging area must be empty before reversing scale direction")
		g.Expect(history.CurrentVersion).To(BeNumerically(">", 0))
		g.Expect(history.MinAck).To(BeNumerically(">=", history.CurrentVersion),
			"every Garage node must acknowledge the current layout before the next topology mutation")

		currentEntries := 0
		for _, version := range history.Versions {
			g.Expect(version.Status).NotTo(Equal("Draining"),
				"another topology mutation must not begin while Garage still drains layout version %d", version.Version)
			if version.Status == "Current" && version.Version == history.CurrentVersion {
				currentEntries++
				g.Expect(version.GatewayNodes).To(Equal(replicas),
					"Garage's live current layout does not contain the requested gateway membership")
			}
		}
		g.Expect(currentEntries).To(Equal(1), "expected one live current layout-history entry")
	}

	BeforeAll(func() {
		By("creating dual-version test namespace")
		Expect(createE2ETestNamespace(testNS)).To(Succeed())

		By("labeling namespace with restricted PSA")
		cmd := exec.Command("kubectl", "label", "--overwrite", "ns", testNS,
			"pod-security.kubernetes.io/enforce=restricted")
		output, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to label dual-version namespace: %s", output)

		By("creating admin token secret")
		yaml := fmt.Sprintf(`
apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: %s
type: Opaque
stringData:
  admin-token: "%s"
`, adminTokenSecret, testNS, adminTokenValue)
		cmd = exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(yaml)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterAll(func() {
		// Delete edge-gateway CRs before the storage CRs they reference so
		// gateway finalizers can remove their roles cleanly while the storage
		// clusters are still live.
		_, _ = utils.Run(exec.Command("kubectl", "delete", "garagecluster", v2EdgeGateway, "-n", testNS,
			"--ignore-not-found", "--wait=false"))
		_ = waitForE2EResourceDeleted("garagecluster", v2EdgeGateway, testNS, time.Minute)
		cleanupAuto190(testNS, nil)
	})

	// Scenario 1: GarageCluster v1beta1 is retired (served: false) in v0.10.0.
	It("rejects unserved v1beta1 GarageCluster manifests", func() {
		yaml := fmt.Sprintf(`
apiVersion: garage.rajsingh.info/v1beta1
kind: GarageCluster
metadata:
  name: v1-retired
  namespace: %s
spec:
  replicas: 1
`, testNS)
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(yaml)
		out, err := utils.Run(apply)
		Expect(err).To(HaveOccurred(), "expected v1beta1 GarageCluster to be rejected as unserved; output: %s", out)
	})

	// Scenario 3: v1beta2 unified cluster (storage + gateway in one CR).
	It("reconciles a v1beta2 unified cluster (storage + gateway tiers in one CR)", func() {
		// Storage must become layout-ready before the gateway topology is
		// materialized. Give both tiers restricted-compliant pod templates so
		// this scenario exercises that complete transition instead of merely
		// observing StatefulSet objects whose pods cannot be admitted.
		yaml := fmt.Sprintf(`
apiVersion: garage.rajsingh.info/v1beta2
kind: GarageCluster
metadata:
  name: %s
  namespace: %s
spec:
  replication: {factor: 1}
  storage:
    replicas: 1
    metadata: {size: 1Gi}
    data:     {size: 1Gi}
    resources: {limits: {memory: 256Mi}, requests: {memory: 128Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  gateway:
    replicas: 1
    resources: {limits: {memory: 256Mi}, requests: {memory: 64Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  admin:
    adminTokenSecretRef:
      name: %s
      key: admin-token
  security:
    allowInsecureSecretPermissions: true
`, v2Unified, testNS, adminTokenSecret)

		applyManifest(yaml, "apply v1beta2 unified")

		By("expecting per-node storage AND per-node gateway StatefulSets")
		// Post-#190 storage is per-GarageNode (<cluster>-storage-N). Post-#209 the
		// gateway tier of a UNIFIED cluster is ALSO per-GarageNode
		// (<cluster>-gateway-N) — not a single cluster-level <cluster>-gateway STS.
		Eventually(func(g Gomega) {
			get := exec.Command("kubectl", "get", "statefulset", v2Unified+"-storage-0", "-n", testNS)
			_, err := utils.Run(get)
			g.Expect(err).NotTo(HaveOccurred())
		}, 3*time.Minute, 5*time.Second).Should(Succeed())
		Eventually(func(g Gomega) {
			get := exec.Command("kubectl", "get", "statefulset", v2Unified+"-gateway-0", "-n", testNS)
			_, err := utils.Run(get)
			g.Expect(err).NotTo(HaveOccurred())
		}, 3*time.Minute, 5*time.Second).Should(Succeed())
		By("expecting NO legacy cluster-level gateway StatefulSet")
		Consistently(func(g Gomega) {
			get := exec.Command("kubectl", "get", "statefulset", v2Unified+"-gateway", "-n", testNS, "--ignore-not-found", "-o", "jsonpath={.metadata.name}")
			out, err := utils.Run(get)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(strings.TrimSpace(out)).To(BeEmpty())
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
	})

	// Scenario 4: v1beta2 edge gateway with connectTo.adminApiEndpoint.
	// We can't construct a fully external admin endpoint in a kind cluster easily,
	// so we exercise the same code path by pointing connectTo.clusterRef at an
	// in-cluster storage CR (functionally edge gateway -- different CR; controller
	// uses local admin client).
	It("reconciles a v1beta2 edge gateway CR (gateway-only + connectTo)", func() {
		yaml := fmt.Sprintf(`
apiVersion: garage.rajsingh.info/v1beta2
kind: GarageCluster
metadata:
  name: %s
  namespace: %s
spec:
  gateway:
    replicas: 1
  connectTo:
    clusterRef:
      name: %s
  admin:
    adminTokenSecretRef:
      name: %s
      key: admin-token
  security:
    allowInsecureSecretPermissions: true
`, v2EdgeGateway, testNS, v2Unified, adminTokenSecret)

		applyManifest(yaml, "apply v1beta2 edge gateway")

		By("expecting a StatefulSet for the gateway tier")
		Eventually(func(g Gomega) {
			get := exec.Command("kubectl", "get", "statefulset", v2EdgeGateway+"-gateway", "-n", testNS)
			_, err := utils.Run(get)
			g.Expect(err).NotTo(HaveOccurred())
		}, 3*time.Minute, 5*time.Second).Should(Succeed())

		By("expecting no storage-tier StatefulSet (no storage tier on this CR)")
		Consistently(func(g Gomega) {
			get := exec.Command("kubectl", "get", "statefulset", v2EdgeGateway, "-n", testNS)
			_, err := utils.Run(get)
			g.Expect(err).To(HaveOccurred())
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
	})

	// Scenario 10: tombstone cleanup on gateway scale up/down.
	It("cleans up stale layout entries when the gateway tier scales down, and adds new ones on scale up", func() {
		// securityContext blocks are required because the namespace is labeled
		// pod-security.kubernetes.io/enforce=restricted. Earlier v1beta2 specs
		// only assert object existence, so a missing securityContext never
		// surfaced as a failure — but this spec waits on actual pod readiness.
		yaml := fmt.Sprintf(`
apiVersion: garage.rajsingh.info/v1beta2
kind: GarageCluster
metadata:
  name: %s
  namespace: %s
spec:
  replication: {factor: 1}
  storage:
    replicas: 1
    metadata: {size: 1Gi}
    data:     {size: 1Gi}
    resources: {limits: {memory: 256Mi}, requests: {memory: 128Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  gateway:
    replicas: 3
    resources: {limits: {memory: 256Mi}, requests: {memory: 64Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  layoutManagement:
    autoApply: true
  admin:
    adminTokenSecretRef: {name: %s, key: admin-token}
  security: {allowInsecureSecretPermissions: true}
`, v2ScaleCluster, testNS, adminTokenSecret)
		applyManifest(yaml, "apply gateway topology fixture")
		var err error

		// Scenarios 1-8 leave their clusters running in this namespace (they
		// only assert initial reconcile, not full readiness, and there is no
		// per-spec cleanup). By the time this spec runs there are ~6 garage
		// clusters scheduling on a single-node kind cluster, so initial pod
		// startup for v2-scale plus the 3 gateway pods can take well over the
		// usual 5 minutes. Allow plenty of headroom.
		By("waiting for 3 gateway pods to register in the layout")
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "garageclusters.v1beta2.garage.rajsingh.info", v2ScaleCluster, "-n", testNS,
				"-o", "jsonpath={.status.gatewayReadyReplicas}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("3"), "expected 3 gateway-ready replicas, got %q", out)
		}, 10*time.Minute, 10*time.Second).Should(Succeed())

		By("scaling gateway tier from 3 -> 1")
		_, err = utils.Run(exec.Command("kubectl", "patch", "garageclusters.v1beta2.garage.rajsingh.info", v2ScaleCluster, "-n", testNS,
			"--type=merge", "-p", `{"spec":{"gateway":{"replicas":1}}}`))
		Expect(err).NotTo(HaveOccurred())

		By("waiting for both serialized gateway drains and Garage layout history to settle")
		Eventually(func(g Gomega) {
			gatewayTopologyConverged(g, 1)
		}, 15*time.Minute, 10*time.Second).Should(Succeed())

		By("scaling gateway tier back from 1 -> 3")
		_, err = utils.Run(exec.Command("kubectl", "patch", "garageclusters.v1beta2.garage.rajsingh.info", v2ScaleCluster, "-n", testNS,
			"--type=merge", "-p", `{"spec":{"gateway":{"replicas":3}}}`))
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			gatewayTopologyConverged(g, 3)
		}, 10*time.Minute, 10*time.Second).Should(Succeed())
	})

	// Scenario 11: persistent identity preservation on gateway pod replacement
	// (v0.5.6+). The metadata PVC pinned to the StatefulSet replica re-mounts
	// when the pod is replaced, so Garage keeps the same node_key and the
	// cluster layout does not gain a new entry.
	It("preserves the gateway node ID across pod restart (no layout churn)", func() {
		// See scenario 8: PSA restricted requires explicit securityContext.
		yaml := fmt.Sprintf(`
apiVersion: garage.rajsingh.info/v1beta2
kind: GarageCluster
metadata:
  name: %s
  namespace: %s
spec:
  replication: {factor: 1}
  storage:
    replicas: 1
    metadata: {size: 1Gi}
    data:     {size: 1Gi}
    resources: {limits: {memory: 256Mi}, requests: {memory: 128Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  gateway:
    replicas: 1
    resources: {limits: {memory: 256Mi}, requests: {memory: 64Mi}}
    securityContext:
      runAsNonRoot: true
      runAsUser: 1000
      fsGroup: 1000
      seccompProfile: {type: RuntimeDefault}
    containerSecurityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 1000
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
  layoutManagement:
    autoApply: true
  admin:
    adminTokenSecretRef: {name: %s, key: admin-token}
  security: {allowInsecureSecretPermissions: true}
`, v2RotationCluster, testNS, adminTokenSecret)
		applyManifest(yaml, "apply gateway rotation fixture")
		var err error

		By("waiting for the initial gateway pod to register and capturing its exact layout identity")
		var initialID string
		var initialLayoutVersion uint64
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "garageclusters.v1beta2.garage.rajsingh.info", v2RotationCluster, "-n", testNS,
				"-o", "jsonpath={.status.gatewayReadyReplicas}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("1"))

			layout, history := readGarageLayoutSnapshot(
				g, testNS, "dual-version-rotation-layout", v2RotationCluster, adminTokenValue,
			)
			gatewayIDs := gatewayRoleIDs(layout)
			g.Expect(gatewayIDs).To(HaveLen(1),
				"expected one committed gateway role, got %v", gatewayIDs)
			g.Expect(layout.StagedRoleChanges).To(BeEmpty(),
				"initial gateway layout still has staged changes")
			g.Expect(history.MinAck).To(BeNumerically(">=", history.CurrentVersion),
				"initial gateway layout is not acknowledged by every node")
			for _, version := range history.Versions {
				g.Expect(version.Status).NotTo(Equal("Draining"),
					"initial gateway layout version %d is still draining", version.Version)
			}
			initialID = gatewayIDs[0]
			initialLayoutVersion = layout.Version
		}, garageLayoutSyncBound, 5*time.Second).Should(Succeed())

		Expect(initialID).NotTo(BeEmpty())
		var gatewayPodName string
		gatewaySelector := "app.kubernetes.io/instance=" + v2RotationCluster + ",garage.rajsingh.info/tier=gateway"
		Eventually(func(g Gomega) {
			var err error
			gatewayPodName, err = e2ePodName(testNS, gatewaySelector, true)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(gatewayPodName).NotTo(BeEmpty())
		}, 3*time.Minute, 5*time.Second).Should(Succeed())

		By("deleting the exact gateway pod to trigger a replacement")
		_, err = utils.Run(exec.Command("kubectl", "delete", "pod", gatewayPodName, "-n", testNS,
			"--wait=true", "--timeout=2m"))
		Expect(err).NotTo(HaveOccurred())

		By("expecting the replacement pod to reuse the same layout identity without churn")
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "garageclusters.v1beta2.garage.rajsingh.info", v2RotationCluster, "-n", testNS,
				"-o", "jsonpath={.status.pendingGatewayTombstones}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Or(Equal(""), Equal("[]")), "unexpected gateway tombstone, got %q", out)

			replacementPod, err := e2ePodName(testNS, gatewaySelector, true)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(replacementPod).To(Equal(gatewayPodName),
				"StatefulSet replacement did not restore the same ordinal Pod")
			out, err = utils.Run(exec.Command("kubectl", "get", "garageclusters.v1beta2.garage.rajsingh.info", v2RotationCluster, "-n", testNS,
				"-o", "jsonpath={.status.gatewayReadyReplicas}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("1"))

			layout, history := readGarageLayoutSnapshot(
				g, testNS, "dual-version-rotation-layout", v2RotationCluster, adminTokenValue,
			)
			gatewayIDs := gatewayRoleIDs(layout)
			g.Expect(gatewayIDs).To(Equal([]string{initialID}),
				"gateway layout identity changed across restart")
			g.Expect(layout.Version).To(Equal(initialLayoutVersion),
				"gateway restart caused an unnecessary layout version")
			g.Expect(history.CurrentVersion).To(Equal(initialLayoutVersion))
			g.Expect(history.MinAck).To(BeNumerically(">=", history.CurrentVersion),
				"replacement gateway has not acknowledged the current layout")
			g.Expect(layout.StagedRoleChanges).To(BeEmpty(),
				"gateway restart left a staged layout change")
		}, 5*time.Minute, 10*time.Second).Should(Succeed())
	})

})
