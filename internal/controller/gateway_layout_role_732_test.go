package controller

import (
	"context"
	"reflect"
	"testing"

	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const (
	edge732StorageID = "aa00000000000000000000000000000000000000000000000000000000000001"
	edge732GW0       = "bb00000000000000000000000000000000000000000000000000000000000002"
	edge732GW1       = "cc00000000000000000000000000000000000000000000000000000000000003"
	edge732GW1New    = "dd00000000000000000000000000000000000000000000000000000000000004"
	edge732GW2       = "ee00000000000000000000000000000000000000000000000000000000000005"
	edge732UID       = "edge-gateway-uid"
)

func edge732Layout(extra ...garage.LayoutNodeRole) *fakeGarageLayout {
	cp := uint64(100 << 30)
	roles := make([]garage.LayoutNodeRole, 0, 3+len(extra))
	roles = append(roles,
		garage.LayoutNodeRole{ID: edge732StorageID, Zone: "default", Capacity: &cp, Tags: buildNodeTags("storage", "garage", tierStorage, nil, "storage-0", "storage-uid")},
		garage.LayoutNodeRole{ID: edge732GW0, Zone: "default", Tags: buildNodeTags("gw", "garage", tierGateway, nil, "gw-gateway-0", edge732UID)},
		garage.LayoutNodeRole{ID: edge732GW1, Zone: "default", Tags: buildNodeTags("gw", "garage", tierGateway, nil, "gw-gateway-1", edge732UID)},
	)
	return newFakeGarageLayout(append(roles, extra...)...)
}

func edge732Config() layoutConfig {
	return layoutConfig{
		zone: "default", replicationFactor: 1, isGateway: true,
		clusterName: "gw", namespace: "garage", clusterUID: edge732UID,
		desiredPodNames: map[string]bool{"gw-gateway-0": true, "gw-gateway-1": true},
	}
}

// #732: gw-gateway-1 is mid-restart (Pending, or Running without its Admin API
// yet), so only gw-gateway-0 is identified. Its persistent metadata keeps the
// node_key, so its role must survive the pass instead of being dropped as stale.
func TestAssignNewNodesToLayout_KeepsRoleOfRestartingEdgeGateway(t *testing.T) {
	fake := edge732Layout()
	srv := fake.server()
	defer srv.Close()
	gc := garage.NewClient(srv.URL, "t")
	nodes := []bootstrapNodeInfo{{id: edge732GW0, podName: "gw-gateway-0", tier: tierGateway}}

	if err := assignNewNodesToLayout(context.Background(), gc, nodes, edge732Config()); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if !fake.hasRole(edge732GW1) {
		t.Fatal("restarting gateway lost its layout role")
	}
	layout, err := gc.GetClusterLayout(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if needs, err := layoutAssignmentNeedsWrite(context.Background(), layout, nodes, edge732Config()); err != nil || needs {
		t.Fatalf("a restarting gateway must not make the layout look dirty: needs=%v err=%v", needs, err)
	}
}

// A desired pod that now runs a different identity (lost metadata) proves its
// old role was replaced: the old role goes, the new one is added.
func TestAssignNewNodesToLayout_ReplacesEdgeGatewayIdentity(t *testing.T) {
	fake := edge732Layout()
	srv := fake.server()
	defer srv.Close()
	gc := garage.NewClient(srv.URL, "t")
	nodes := []bootstrapNodeInfo{
		{id: edge732GW0, podName: "gw-gateway-0", tier: tierGateway},
		{id: edge732GW1New, podName: "gw-gateway-1", tier: tierGateway},
	}
	if err := assignNewNodesToLayout(context.Background(), gc, nodes, edge732Config()); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if fake.hasRole(edge732GW1) || !fake.hasRole(edge732GW1New) || !fake.hasRole(edge732GW0) {
		t.Fatalf("want old gw-gateway-1 identity replaced, got roles %s", layoutSnapshot(fake))
	}
}

// Ordinals outside spec.gateway.replicas are not protected (scale-down).
func TestAssignNewNodesToLayout_RemovesScaledDownEdgeGatewayRole(t *testing.T) {
	fake := edge732Layout(garage.LayoutNodeRole{ID: edge732GW2, Zone: "default", Tags: buildNodeTags("gw", "garage", tierGateway, nil, "gw-gateway-2", edge732UID)})
	srv := fake.server()
	defer srv.Close()
	gc := garage.NewClient(srv.URL, "t")
	nodes := []bootstrapNodeInfo{
		{id: edge732GW0, podName: "gw-gateway-0", tier: tierGateway},
		{id: edge732GW1, podName: "gw-gateway-1", tier: tierGateway},
	}
	if err := assignNewNodesToLayout(context.Background(), gc, nodes, edge732Config()); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if fake.hasRole(edge732GW2) {
		t.Fatal("role of a scaled-down ordinal must be removed")
	}
	if !fake.hasRole(edge732StorageID) {
		t.Fatal("storage role owned by another cluster must be untouched")
	}
}

func TestGatewayNodesWithoutLayoutRole(t *testing.T) {
	layout := &garage.ClusterLayout{Roles: []garage.LayoutNodeRole{{ID: edge732StorageID}, {ID: edge732GW0}}}
	nodes := []bootstrapNodeInfo{
		{id: edge732GW0, podName: "gw-gateway-0"},
		{id: edge732GW1, podName: "gw-gateway-1"},
		{id: "", podName: "gw-gateway-2"},
	}
	got := gatewayNodesWithoutLayoutRole(layout, nodes)
	want := []string{"gw-gateway-1 (" + shortID(edge732GW1) + ")"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if got := gatewayNodesWithoutLayoutRole(layout, nodes[:1]); got != nil {
		t.Fatalf("all roles present: got %v", got)
	}
}
