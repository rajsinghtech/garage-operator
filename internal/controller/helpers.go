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
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// findNodeByIPs returns the node ID whose RPC address matches any of the given pod IPs.
// Handles both IPv4 and IPv6 address formats in the cluster status.
func findNodeByIPs(nodes []garage.NodeInfo, podIPs []string) (string, bool) {
	ipSet := make(map[string]bool, len(podIPs))
	for _, ip := range podIPs {
		ipSet[ip] = true
	}
	// Prefer is_up nodes over stale/dead ones when multiple nodes share an IP (e.g.
	// after an in-place identity change: old dead node still cached at the same address).
	var deadMatch string
	for _, n := range nodes {
		if n.Address != nil && ipSet[extractIPFromAddress(*n.Address)] {
			if n.IsUp {
				return n.ID, true
			}
			if deadMatch == "" {
				deadMatch = n.ID
			}
		}
	}
	if deadMatch != "" {
		return deadMatch, true
	}
	return "", false
}

func adminEndpoint(ip string, port int32) string {
	return "http://" + net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

func rpcAddr(ip string, port int32) string {
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

// Common status phases
const (
	PhaseReady    = "Ready"
	PhasePending  = "Pending"
	PhaseRunning  = "Running"
	PhaseFailed   = "Failed"
	PhaseUnknown  = "Unknown"
	PhaseDeleting = "Deleting"
	PhaseExpired  = "Expired"
)

const nodeClusterUIDTagPrefix = "cluster-uid:"

// capabilityAll drops every Linux capability from a container.
const capabilityAll corev1.Capability = "ALL"

const (
	kindGarageCluster         = "GarageCluster"
	kindGarageNode            = "GarageNode"
	kindGarageAdminToken      = "GarageAdminToken"
	kindStatefulSet           = "StatefulSet"
	consistencyModeConsistent = "consistent"
	consistencyModeDangerous  = "dangerous"
	annotationPodSpecHash     = "garage.rajsingh.info/pod-spec-hash"
	annotationConfigHash      = "garage.rajsingh.info/config-hash"
)

var operatorManagedNodeLayoutTagPrefixes = []string{
	"cluster:",
	nodeClusterUIDTagPrefix,
	"tier:",
	"rpc-address:",
	"node-local-pool:",
	"kubernetes-node:",
}

func isOperatorManagedNodeLayoutTag(tag string) bool {
	for _, prefix := range operatorManagedNodeLayoutTagPrefixes {
		if strings.HasPrefix(tag, prefix) {
			return true
		}
	}
	return false
}

// userNodeLayoutTags returns only tags users are allowed to own. Keep this
// filter at every controller-generated spec/layout boundary as defense in
// depth for objects persisted before reserved-prefix admission was introduced.
func userNodeLayoutTags(tags []string) []string {
	userTags := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !isOperatorManagedNodeLayoutTag(tag) {
			userTags = append(userTags, tag)
		}
	}
	return userTags
}

// Layout policy constants
const (
	LayoutPolicyManual = "Manual"
	LayoutPolicyAuto   = "Auto"
)

// effectiveStorageLayoutPolicy returns the layout policy governing the STORAGE
// tier: spec.storage.layoutPolicy when set, otherwise the cluster-level
// spec.layoutPolicy. This lets a cluster hand-manage storage GarageNodes
// (Manual) while the gateway tier follows the cluster policy (e.g. stays Auto).
func effectiveStorageLayoutPolicy(cluster *garagev1beta2.GarageCluster) string {
	return cluster.EffectiveStorageLayoutPolicy()
}

// Common secret keys
const (
	DefaultAdminTokenKey   = "admin-token"
	RPCSecretKey           = "rpc-secret"
	remoteAdminTokenKey    = "token"
	metricsTokenVolumeName = "metrics-token"
	consulAPICatalog       = "catalog"
)

// annotationTrue is the canonical value for boolean-style annotations.
const annotationTrue = "true"

// Kubernetes well-known label keys
const (
	labelAppName      = "app.kubernetes.io/name"
	labelAppInstance  = "app.kubernetes.io/instance"
	labelAppComponent = "app.kubernetes.io/component"
	labelAppManagedBy = "app.kubernetes.io/managed-by"
)

// labelBucketRef marks operator-generated bucket-scoped resources (website
// exposure Ingress/HTTPRoute) with the GarageBucket they belong to.
const labelBucketRef = "garage.rajsingh.info/bucket"

// labelServiceRole distinguishes operator-managed Services that share
// labelCluster so selectors can include or exclude a specific role.
const labelServiceRole = "garage.rajsingh.info/service-role"

// serviceRoleReadyAPI marks the ready-only <cr>-ready API Service. It
// selects the same pods and admin port as <cr>, so the cluster ServiceMonitor
// excludes this role to avoid double-scraping.
const serviceRoleReadyAPI = "ready-api"

// Volume and mount name constants
const (
	configVolumeName          = "config"
	dataPath                  = "/data/data"
	metadataPath              = "/data/metadata"
	configMountPath           = "/etc/garage"
	configFileName            = "garage.toml"
	rpcSecretMountPath        = "/secrets/rpc"
	adminSecretMountPath      = "/secrets/admin"
	metricsSecretMountPath    = "/secrets/metrics"
	consulCASecretMountPath   = "/secrets/consul/ca"
	consulClientCertMountPath = "/secrets/consul/client-cert"
	consulClientKeyMountPath  = "/secrets/consul/client-key"
	metadataVolName           = "metadata"
	dataVolName               = "data"
	rpcPortName               = "rpc"
	defaultZoneName           = "default"
	operatorName              = "garage-operator"
	msgWaitingForCluster      = "waiting for cluster to be reachable"
)

// publicEndpoint type string constants
const (
	publicEndpointTypeLoadBalancer = "LoadBalancer"
	publicEndpointTypeNodePort     = "NodePort"
)

// S3 endpoint URL schemes accepted by ResolveS3Endpoint.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

const (
	envGarageRPCSecret        = "GARAGE_RPC_SECRET"
	envGarageRPCSecretFile    = "GARAGE_RPC_SECRET_FILE"
	envGarageAdminToken       = "GARAGE_ADMIN_TOKEN"
	envGarageAdminTokenFile   = "GARAGE_ADMIN_TOKEN_FILE"
	envGarageMetricsToken     = "GARAGE_METRICS_TOKEN"
	envGarageMetricsTokenFile = "GARAGE_METRICS_TOKEN_FILE"
)

var operatorReservedGarageEnv = map[string]struct{}{
	envGarageConfigFile:       {},
	envGarageRPCSecret:        {},
	envGarageRPCSecretFile:    {},
	envGarageAdminToken:       {},
	envGarageAdminTokenFile:   {},
	envGarageMetricsToken:     {},
	envGarageMetricsTokenFile: {},
}

// Consul TLS volume name constants
const (
	consulCACertVolume     = "consul-ca-cert"
	consulClientCertVolume = "consul-client-cert"
	consulClientKeyVolume  = "consul-client-key"
	consulCACertKey        = "ca.crt"
	consulClientCertKey    = "tls.crt"
	consulClientKeyKey     = "tls.key"
)

// Secret key name constants for S3 credentials
const (
	defaultAccessKeyIDKey     = "access-key-id"
	defaultSecretAccessKeyKey = "secret-access-key"
	defaultEndpointKey        = "endpoint"
	defaultHostKey            = "host"
	defaultSchemeKey          = "scheme"
	defaultRegionKey          = "region"
	defaultBucketNameKey      = "bucket"
	defaultWebsiteURLKey      = "website-url"
	defaultCredentialsFileKey = "credentials"
	defaultCredentialsProfile = "default"
	garageKeyKind             = "GarageKey"
)

var validRepairTypes = map[string]bool{
	garagev1beta1.RepairTypeTables:           true,
	garagev1beta1.RepairTypeBlocks:           true,
	garagev1beta1.RepairTypeVersions:         true,
	garagev1beta1.RepairTypeMultipartUploads: true,
	garagev1beta1.RepairTypeBlockRefs:        true,
	garagev1beta1.RepairTypeBlockRc:          true,
	garagev1beta1.RepairTypeRebalance:        true,
	garagev1beta1.RepairTypeAliases:          true,
}

var validScrubCommands = map[string]bool{
	garagev1beta1.ScrubCommandStart:  true,
	garagev1beta1.ScrubCommandPause:  true,
	garagev1beta1.ScrubCommandResume: true,
	garagev1beta1.ScrubCommandCancel: true,
}

// extractIPFromAddress extracts the IP portion from a host:port or [ipv6]:port string.
// IPv6-mapped IPv4 addresses (::ffff:x.x.x.x) are normalized to plain IPv4 so that
// Garage nodes listening on dual-stack [::]  match their Kubernetes pod IP.
func extractIPFromAddress(addr string) string {
	var ip string
	if strings.HasPrefix(addr, "[") {
		if idx := strings.Index(addr, "]:"); idx != -1 {
			ip = addr[1:idx]
		} else if idx := strings.Index(addr, "]"); idx != -1 {
			ip = addr[1:idx]
		} else {
			ip = addr
		}
	} else if idx := strings.LastIndex(addr, ":"); idx != -1 {
		ip = addr[:idx]
	} else {
		ip = addr
	}
	// Normalize ::ffff:x.x.x.x → x.x.x.x
	if v4, ok := strings.CutPrefix(ip, "::ffff:"); ok {
		return v4
	}
	return ip
}

// nodeHasConfigOverrides returns true when a GarageNode has any per-node garage.toml
// overrides requiring a dedicated per-node ConfigMap. This is the canonical definition
// used for ConfigMap creation, volume selection, and config-hash annotation gating.
func nodeHasConfigOverrides(node *garagev1beta1.GarageNode) bool {
	// Gateway nodes always need a dedicated config so they never inherit the
	// storage tier's rpc_public_addr from the shared <cluster>-config. A gateway
	// advertising the storage LB hostname routes RPC peers to the wrong node ID
	// and breaks the handshake (the v0.5.3 cross-cluster outage). The per-node
	// renderer sets OmitClusterRPCPublicAddr for gateway nodes.
	if node.Spec.Gateway {
		return true
	}
	if node.Spec.Network != nil || node.Spec.PublicEndpoint != nil {
		return true
	}
	if node.Spec.Logging != nil {
		return true
	}
	if node.Spec.Storage != nil {
		s := node.Spec.Storage
		if s.MetadataFsync != nil || s.DataFsync != nil {
			return true
		}
		if s.MetadataSnapshotsDir != "" || s.MetadataAutoSnapshotInterval != "" {
			return true
		}
		if len(s.DataPaths) > 0 {
			return true
		}
	}
	return false
}

// isLikelyInternalAddr returns true when addr looks like a pod or service IP
// rather than an externally-routable address. Hostnames are assumed external.
// Used to detect when Garage is advertising a pod IP that is unreachable from
// an external cluster (i.e. rpc_public_addr was not set in the config).
func isLikelyInternalAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false // hostname — assume external
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// Default Garage ports
const (
	DefaultS3Port    = int32(3900)
	DefaultRPCPort   = int32(3901)
	DefaultWebPort   = int32(3902)
	DefaultAdminPort = int32(3903)
	DefaultK2VPort   = int32(3904)
)

// Reconciliation timing constants
const (
	// RequeueAfterError is the delay before requeuing after an error
	RequeueAfterError = 30 * time.Second
	// RequeueAfterUnhealthy is a fast delay for reconnecting unhealthy clusters
	RequeueAfterUnhealthy = 10 * time.Second
	// RequeueAfterPending is a fast retry for a layout mutation a later reconcile
	// must re-drive (coordinator hand-off, one Apply per critical section)
	RequeueAfterPending = 5 * time.Second
	// RequeueAfterShort is a short delay for periodic reconciliation
	RequeueAfterShort = 1 * time.Minute
	// RequeueAfterLong is a longer delay for stable resources
	RequeueAfterLong = 5 * time.Minute
	// RequeueAfterDrift is the interval for periodic credential drift checks on idle healthy resources
	RequeueAfterDrift = 5 * time.Minute
	// StatusUpdateMaxRetries is the maximum number of retries for status updates
	StatusUpdateMaxRetries = 3
)

// Finalization constants
const (
	// FinalizationRetryAnnotation records failures for diagnostics. Finalizers
	// are retained until cleanup succeeds; the count never authorizes a leak.
	FinalizationRetryAnnotation = "garage.rajsingh.info/finalization-retries"
	// finalizeRPCTimeout caps a single admin API call on the finalize hot path.
	// Generous compared to a healthy call, short enough that one wedged peer
	// (e.g. a bucket whose authorized_keys lookup never returns) cannot
	// monopolize the whole reconcile.
	finalizeRPCTimeout = 15 * time.Second
)

// FinalizationRetryDelay returns a bounded exponential delay for a cleanup
// retry. The retry count is persisted on the object so a controller restart
// does not reset a repeatedly failing finalizer to a hot loop. It is exported
// because the COSI reconcilers use the same cleanup protocol as native
// GarageBucket resources.
func FinalizationRetryDelay(retries int) time.Duration {
	if retries <= 1 {
		return RequeueAfterError
	}
	delay := RequeueAfterError
	for i := 1; i < retries; i++ {
		if delay >= RequeueAfterLong/2 {
			return RequeueAfterLong
		}
		delay *= 2
	}
	if delay > RequeueAfterLong {
		return RequeueAfterLong
	}
	return delay
}

// svcFQDN returns the FQDN for a Kubernetes service with port, using the given cluster domain.
// Example: svcFQDN("garage", "default", 3903, "cluster.local") → "garage.default.svc.cluster.local:3903"
func svcFQDN(name, namespace string, port int32, clusterDomain string) string {
	return fmt.Sprintf("%s.%s.svc.%s:%d", name, namespace, clusterDomain, port)
}

// The S3 endpoint is published on status.endpoints.s3: from the Service for
// managed clusters, from spec.connectTo for management handles, in two
// different formats. ResolveS3Endpoint turns either into a usable endpoint so
// callers do not have to care which kind of cluster they have.
func ResolveS3Endpoint(cluster *garagev1beta2.GarageCluster, clusterDomain string) (*url.URL, error) {
	raw := ""
	if cluster.Status.Endpoints != nil {
		raw = cluster.Status.Endpoints.S3
	}
	if raw == "" {
		if cluster.IsManagementHandle() {
			return nil, fmt.Errorf("management-handle GarageCluster %s/%s has no observed S3 endpoint in status", cluster.Namespace, cluster.Name)
		}
		raw = svcFQDN(cluster.Name, cluster.Namespace, getS3Port(cluster), clusterDomain)
	}
	if !strings.Contains(raw, "://") {
		raw = schemeHTTP + "://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS) {
		return nil, fmt.Errorf("invalid Garage S3 endpoint %q", raw)
	}
	return parsed, nil
}

// waitingForClusterMessage builds the message for a ClusterNotReady condition.
// When cause is non-nil, its text is appended so a connectivity failure that
// never actually resolves (e.g. a wrong --cluster-domain producing a permanent
// "no such host" DNS error) is visible on the CR's own status instead of being
// indistinguishable from an ordinary "Service not created yet" wait — the two
// look identical to isTransientConnectivityError, but only the operator's debug
// logs previously showed which one was happening.
func waitingForClusterMessage(cause error) string {
	if cause == nil {
		return msgWaitingForCluster
	}
	return fmt.Sprintf("%s: %s", msgWaitingForCluster, cause.Error())
}

// transientConnectivityErrSubstrings are the dial/DNS error substrings
// isTransientConnectivityError matches on. Exported as a var (not inlined)
// so tests can build a representative error without duplicating the literal
// "i/o timeout" a third time, which trips goconst.
var transientConnectivityErrSubstrings = []string{
	"no such host",
	"connection refused",
	"dial tcp",
	"i/o timeout",
}

// isTransientConnectivityError returns true for errors that indicate the cluster
// service is temporarily unreachable (DNS not yet propagated, pod not yet ready,
// etc.) and should be retried without surfacing as a permanent error condition.
func isTransientConnectivityError(err error) bool {
	if err == nil {
		return false
	}
	// A Garage 503 is a transient quorum/timeout/remote-node failure
	// (src/api/common/common_error.rs), retryable just like a dial failure.
	if garage.IsServiceUnavailable(err) {
		return true
	}
	msg := err.Error()
	for _, substr := range transientConnectivityErrSubstrings {
		if strings.Contains(msg, substr) {
			return true
		}
	}
	return false
}

// parseGarageTimestamp parses an RFC 3339 timestamp returned by the Garage
// Admin API and truncates it to the precision a metav1.Time keeps once it is
// persisted. Garage reports sub-second precision; storing it untruncated makes
// a freshly computed status never Semantic.DeepEqual the one read back from the
// API server, which defeats the no-op status checks in the reconcilers.
func parseGarageTimestamp(value string) (*metav1.Time, bool) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil, false
	}
	mt := metav1.NewTime(t).Rfc3339Copy()
	return &mt, true
}

// UpdateStatusWithRetry updates the status subresource with retry on conflict.
// This handles the race condition where concurrent reconciliations may conflict.
//
// An optional mutate callback can recompute status fields after the object is
// re-fetched on conflict. Without a callback, the helper snapshots and restores
// the caller's complete desired Status field before retrying.
//
// Usage:
//
//	UpdateStatusWithRetry(ctx, c, obj, func() {
//	    obj.Status.Phase = desiredPhase
//	    obj.Status.Message = desiredMessage
//	})
func UpdateStatusWithRetry(ctx context.Context, c client.Client, obj client.Object, mutate ...func()) error {
	originalUID := obj.GetUID()
	var desired client.Object
	if len(mutate) == 0 {
		var ok bool
		desired, ok = obj.DeepCopyObject().(client.Object)
		if !ok {
			return fmt.Errorf("cannot snapshot status for %T", obj)
		}
	}
	for i := 0; i < StatusUpdateMaxRetries; i++ {
		err := c.Status().Update(ctx, obj)
		if err == nil {
			return nil
		}
		if !errors.IsConflict(err) {
			return err
		}
		// On conflict, re-fetch the object and retry
		if i < StatusUpdateMaxRetries-1 {
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
				return fmt.Errorf("failed to re-fetch object after conflict: %w", err)
			}
			if originalUID != "" && obj.GetUID() != originalUID {
				return fmt.Errorf(
					"refusing to retry status update across object recreation: UID changed from %q to %q",
					originalUID,
					obj.GetUID(),
				)
			}
			// Re-apply desired status changes on the freshly-fetched object
			if len(mutate) == 0 {
				if err := copyStatusField(obj, desired); err != nil {
					return err
				}
			} else {
				for _, fn := range mutate {
					fn()
				}
			}
		}
	}
	return fmt.Errorf("failed to update status after %d retries due to conflicts", StatusUpdateMaxRetries)
}

func copyStatusField(dst, src client.Object) error {
	dstValue := reflect.ValueOf(dst)
	srcValue := reflect.ValueOf(src)
	if dstValue.Kind() != reflect.Pointer || dstValue.IsNil() ||
		srcValue.Kind() != reflect.Pointer || srcValue.IsNil() {
		return fmt.Errorf("status objects must be non-nil pointers, got %T and %T", dst, src)
	}
	if dstValue.Elem().Kind() != reflect.Struct || srcValue.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("status objects must point to structs, got %T and %T", dst, src)
	}
	dstStatus := dstValue.Elem().FieldByName("Status")
	srcStatus := srcValue.Elem().FieldByName("Status")
	if !dstStatus.IsValid() || !srcStatus.IsValid() || !dstStatus.CanSet() || dstStatus.Type() != srcStatus.Type() {
		return fmt.Errorf("cannot copy status from %T to %T", src, dst)
	}
	dstStatus.Set(srcStatus)
	return nil
}

// adoptGarageClusterSnapshot keeps an in-flight reconcile's object internally
// consistent after a helper re-reads or updates the GarageCluster. Copying only
// ResourceVersion is unsafe: the newer snapshot may also contain a concurrent
// status transaction, and a later Status().Update from the older object would
// then have a current resourceVersion while silently erasing that transaction.
func adoptGarageClusterSnapshot(dst, src *garagev1beta2.GarageCluster) {
	if dst == nil || src == nil {
		return
	}
	*dst = *src.DeepCopy()
}

// GetFinalizationRetryCount returns the current finalization retry count from annotations
func GetFinalizationRetryCount(obj client.Object) int {
	annotations := obj.GetAnnotations()
	if annotations == nil {
		return 0
	}
	countStr, ok := annotations[FinalizationRetryAnnotation]
	if !ok {
		return 0
	}
	count, err := strconv.Atoi(countStr)
	if err != nil {
		return 0
	}
	return count
}

// IncrementFinalizationRetryCount increments the finalization retry count annotation
func IncrementFinalizationRetryCount(obj client.Object) {
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string)
	}
	count := GetFinalizationRetryCount(obj)
	annotations[FinalizationRetryAnnotation] = strconv.Itoa(count + 1)
	obj.SetAnnotations(annotations)
}

// tagSetEqual compares two layout-role tag slices for equality as multisets
// (order-insensitive, duplicate-aware). It is the single source of truth for
// tag drift detection shared by the cluster and per-node controllers — the two
// must agree on what "tags changed" means or one would churn the layout the
// other considers stable.
func tagSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[string]int, len(a))
	for _, tag := range a {
		counts[tag]++
	}
	for _, tag := range b {
		if counts[tag] <= 0 {
			return false
		}
		counts[tag]--
	}
	return true
}

func canonicalGarageNodeID(nodeID string) string {
	return garagev1beta1.CanonicalGarageNodeID(nodeID)
}

// shortID truncates a Garage node ID for log output. It returns the full
// string unchanged when shorter than the truncation length, so it is always
// safe on untrusted input (a bare id[:16] slice panics on short strings).
func shortID(id string) string {
	if len(id) > 16 {
		return id[:16] + "..."
	}
	return id
}

// splitTrimmed splits s on commas and trims whitespace from each element,
// returning only non-empty results.
func splitTrimmed(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// persistedStatusKey keys the status snapshot a reconcile takes right after it
// reads its object from the API server.
type persistedStatusKey struct{}

// withPersistedStatus remembers status, the status of the object as it was read
// at the start of this reconcile, so later status helpers can skip a write that
// would store exactly what the API server already has. Callers pass a deep copy.
func withPersistedStatus(ctx context.Context, status any) context.Context {
	return context.WithValue(ctx, persistedStatusKey{}, status)
}

// statusUnchangedSinceRead reports whether status equals the snapshot recorded
// by withPersistedStatus. It is false when no snapshot is attached, so callers
// outside a reconcile keep writing unconditionally.
func statusUnchangedSinceRead[T any](ctx context.Context, status *T) bool {
	persisted, ok := ctx.Value(persistedStatusKey{}).(*T)
	return ok && persisted != nil && apiequality.Semantic.DeepEqual(persisted, status)
}
