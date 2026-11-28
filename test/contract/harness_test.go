//go:build garagecontract

// The contract tests pin the upstream behaviours the controllers rely on
// (staging semantics, error statuses, tombstones, alias conflicts) so a Garage
// release that changes one of them fails here instead of in a live cluster.
package contract

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const adminToken = "contract-admin-token-0123456789abcdef"

type node struct {
	client    *garage.Client
	adminAddr string
	id        string
	rpcAddr   string
	s3Addr    string
	dir       string
	cmd       *exec.Cmd
}

// stop kills the node's Garage process (the cleanup tolerates a second kill).
func (n *node) stop(t *testing.T) {
	t.Helper()
	_ = n.cmd.Process.Kill()
	_, _ = n.cmd.Process.Wait()
}

func freePort(t *testing.T) int {
	t.Helper()
	ports, closeFn, err := reserveLocalPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	return ports[0]
}

func garageBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("GARAGE_BIN")
	if bin == "" {
		t.Skip("GARAGE_BIN is not set")
	}
	return bin
}

func readNodeLog(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// startNodeMu serializes port reservation and process start so concurrent
// tests cannot release the same ports before Garage binds them.
var startNodeMu sync.Mutex

// startCluster starts n independent Garage processes sharing one RPC secret.
// They are not connected to each other; tests call ConnectNode explicitly.
// Each node is started and waited on before the next is reserved, so one
// cluster's nodes cannot steal each other's still-unbound ports.
func startCluster(t *testing.T, n, replicationFactor int) []*node {
	t.Helper()
	bin := garageBin(t)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	rpcSecret := hex.EncodeToString(secret)
	nodes := make([]*node, 0, n)
	for i := 0; i < n; i++ {
		nodes = append(nodes, startNode(t, bin, rpcSecret, replicationFactor))
	}
	return nodes
}

func startNode(t *testing.T, bin, rpcSecret string, replicationFactor int) *node {
	t.Helper()
	var (
		started *node
		lastLog string
	)
	err := retryNodeStart(startNodeAttempts, func() (bool, error) {
		nd, logPath, retry, startErr := tryStartNode(t, bin, rpcSecret, replicationFactor)
		if startErr == nil {
			started = nd
			return false, nil
		}
		lastLog = readNodeLog(logPath)
		if retry {
			t.Logf("retrying garage start: %v", startErr)
		}
		return retry, startErr
	})
	if err != nil {
		if lastLog != "" {
			t.Logf("garage start log:\n%s", tail(lastLog, 4000))
		}
		t.Fatalf("garage did not become ready: %v", err)
	}
	return started
}

func tryStartNode(t *testing.T, bin, rpcSecret string, replicationFactor int) (*node, string, bool, error) {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "node-")
	if err != nil {
		return nil, "", false, err
	}

	startNodeMu.Lock()
	ports, release, err := reserveLocalPorts(3)
	if err != nil {
		startNodeMu.Unlock()
		return nil, "", false, err
	}
	rpcPort, s3Port, adminPort := ports[0], ports[1], ports[2]
	rpcAddr := fmt.Sprintf("127.0.0.1:%d", rpcPort)
	cfg := fmt.Sprintf(`metadata_dir = %q
data_dir = %q
db_engine = "sqlite"
replication_factor = %d
rpc_bind_addr = %q
rpc_public_addr = %q
rpc_secret = %q

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:%d"

[admin]
api_bind_addr = "127.0.0.1:%d"
admin_token = %q
`, filepath.Join(dir, "meta"), filepath.Join(dir, "data"), replicationFactor, rpcAddr, rpcAddr, rpcSecret, s3Port, adminPort, adminToken)
	cfgPath := filepath.Join(dir, "garage.toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		release()
		startNodeMu.Unlock()
		return nil, "", false, err
	}
	logFile, err := os.Create(filepath.Join(dir, "garage.log"))
	if err != nil {
		release()
		startNodeMu.Unlock()
		return nil, "", false, err
	}
	logPath := logFile.Name()
	cmd := exec.Command(bin, "-c", cfgPath, "server")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Env = append(os.Environ(), "RUST_LOG=garage=warn")
	// Release the reserved ports only immediately before exec so another
	// process has the smallest possible window to steal them.
	release()
	err = cmd.Start()
	startNodeMu.Unlock()
	if err != nil {
		_ = logFile.Close()
		return nil, logPath, false, err
	}

	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()

	adminAddr := fmt.Sprintf("127.0.0.1:%d", adminPort)
	nd := &node{
		client:    garage.NewClient("http://"+adminAddr, adminToken),
		adminAddr: adminAddr,
		rpcAddr:   rpcAddr, s3Addr: fmt.Sprintf("127.0.0.1:%d", s3Port), dir: dir, cmd: cmd,
	}

	reap := func() {
		_ = cmd.Process.Kill()
		select {
		case <-waitErr:
		case <-time.After(2 * time.Second):
		}
		_ = logFile.Close()
	}

	deadline := time.Now().Add(30 * time.Second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var lastReadyErr error
	for first := true; ; first = false {
		if !first {
			select {
			case exitErr := <-waitErr:
				_ = logFile.Close()
				log := readNodeLog(logPath)
				return nil, logPath, shouldRetryNodeStart(true, log), fmt.Errorf("garage at %s exited before becoming ready: %w", rpcAddr, exitErr)
			case <-ticker.C:
			}
		} else {
			select {
			case exitErr := <-waitErr:
				_ = logFile.Close()
				log := readNodeLog(logPath)
				return nil, logPath, shouldRetryNodeStart(true, log), fmt.Errorf("garage at %s exited before becoming ready: %w", rpcAddr, exitErr)
			default:
			}
		}
		if log := readNodeLog(logPath); isPortCollisionLog(log) {
			reap()
			return nil, logPath, true, fmt.Errorf("garage at %s failed to bind: port already in use", rpcAddr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		info, readyErr := nd.client.GetSelfNodeInfo(ctx)
		cancel()
		if readyErr == nil && info.NodeID != "" {
			nd.id = info.NodeID
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				_ = logFile.Close()
				if t.Failed() {
					t.Logf("garage node %s log:\n%s", rpcAddr, tail(readNodeLog(logPath), 4000))
				}
			})
			return nd, logPath, false, nil
		}
		lastReadyErr = readyErr
		if time.Now().After(deadline) {
			reap()
			return nil, logPath, false, fmt.Errorf("garage at %s did not become ready: %v", rpcAddr, lastReadyErr)
		}
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func ptr[T any](v T) *T { return &v }

// storageRole is a staged storage assignment shaped like the operator's: Tags
// is always a non-nil slice (see TestContract_NullTagsAreRejected).
func storageRole(id, zone string, capacity uint64) garage.NodeRoleChange {
	return garage.NodeRoleChange{ID: id, Zone: zone, Capacity: ptr(capacity), Tags: []string{"contract"}}
}

// eventually polls cond every 250ms until it returns true or timeout elapses.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, detail := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s: %s", timeout, what, detail)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// assignAndApply gives every node a storage role in zone "z1" and applies.
func assignAndApply(t *testing.T, nd *node, ids ...string) {
	t.Helper()
	ctx := context.Background()
	roles := make([]garage.NodeRoleChange, 0, len(ids))
	for _, id := range ids {
		roles = append(roles, storageRole(id, "z1", 1<<30))
	}
	if err := nd.client.UpdateClusterLayout(ctx, roles); err != nil {
		t.Fatalf("staging roles: %v", err)
	}
	if err := nd.client.ApplyStagedLayoutChanges(ctx); err != nil {
		t.Fatalf("applying roles: %v", err)
	}
}

// waitLayoutReady polls until a replicated table write works (layout gossip and
// table quorum are asynchronous after Apply).
func waitLayoutReady(t *testing.T, nd *node) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := nd.client.ListBuckets(ctx)
		if err == nil {
			h, herr := nd.client.GetClusterHealth(ctx)
			if herr == nil && h.Status == "healthy" {
				return
			}
			err = herr
		}
		if time.Now().After(deadline) {
			t.Fatalf("cluster never became ready: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func apiStatus(err error) int {
	var apiErr *garage.APIError
	if err == nil {
		return 0
	}
	if ok := asAPIError(err, &apiErr); ok {
		return apiErr.StatusCode
	}
	return -1
}

func asAPIError(err error, target **garage.APIError) bool {
	return errors.As(err, target)
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// wantStatus fails unless err is a Garage APIError with the given HTTP status.
func wantStatus(t *testing.T, what string, err error, status int) {
	t.Helper()
	if got := apiStatus(err); got != status {
		t.Fatalf("%s: want HTTP %d, got %d (%v)", what, status, got, err)
	}
}

// wantMessage fails unless err's Garage message contains substr (case-insensitive).
func wantMessage(t *testing.T, what string, err error, substr string) {
	t.Helper()
	var apiErr *garage.APIError
	if !asAPIError(err, &apiErr) || !strings.Contains(strings.ToLower(apiErr.GarageMessage()), strings.ToLower(substr)) {
		t.Fatalf("%s: want a Garage error containing %q, got %v", what, substr, err)
	}
}
