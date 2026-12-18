package v1beta2

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// admittedUpdate imitates admission: the mutating webhook defaults newObj
// before the validating webhook compares it with the stored oldObj.
func admittedUpdate(t *testing.T, old *GarageCluster, mutate func(*GarageCluster)) *GarageCluster {
	t.Helper()
	newer := old.DeepCopy()
	mutate(newer)
	if err := (&GarageClusterDefaulter{}).Default(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	return newer
}

func preV010StorageCluster() *GarageCluster {
	oneGi := resource.MustParse("1Gi")
	return &GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "pre-v010", Namespace: testNamespace, Generation: 1},
		Spec: GarageClusterSpec{
			Replication: &ReplicationConfig{Factor: 1, ConsistencyMode: consistencyModeConsistent},
			Storage: &StorageSpec{
				Replicas: 3,
				Metadata: &VolumeConfig{Size: &oneGi},
				Data:     &VolumeConfig{Size: &oneGi},
			},
		},
	}
}

// 1. Positive-capacity removal must still be topology-only on a stored object
// without spec.role.
func TestPreV010StorageRemovalStaysTopologyOnly(t *testing.T) {
	old := preV010StorageCluster()
	scaled := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Storage.Replicas = 2 })
	if scaled.Spec.Role != ClusterRoleStorage {
		t.Fatalf("admission did not default spec.role: %q", scaled.Spec.Role)
	}
	if !garageClusterPositiveStorageRemoval(old, scaled) {
		t.Fatal("scale-down was not classified as positive-capacity removal")
	}
	if !garageClusterStorageRemovalIsTopologyOnly(old, scaled) {
		t.Fatal("replica scale-down on a pre-v0.10.0 object (spec.role empty) was not topology-only")
	}

	withImage := admittedUpdate(t, old, func(c *GarageCluster) {
		c.Spec.Storage.Replicas = 2
		c.Spec.Image = "dxflrs/garage:v2.4.0"
	})
	if garageClusterStorageRemovalIsTopologyOnly(old, withImage) {
		t.Fatal("combined scale-down and image change was treated as topology-only")
	}

	pools := validDaemonSetCluster()
	if pools.Spec.Role != "" || len(pools.Spec.Storage.NodeLocalPools) == 0 {
		t.Fatal("expected a node-local pool fixture without spec.role")
	}
	removed := admittedUpdate(t, pools, func(c *GarageCluster) { c.Spec.Storage.NodeLocalPools = nil })
	if !garageClusterStorageRemovalIsTopologyOnly(pools, removed) {
		t.Fatal("node-local pool removal on a pre-v0.10.0 object was not topology-only")
	}
	if _, err := (&GarageClusterValidator{}).ValidateUpdate(context.Background(), pools, removed); err != nil {
		t.Fatalf("node-local pool removal on a pre-v0.10.0 object rejected: %v", err)
	}
}

// 2. Recovery edits during an active storage rollout.
func TestPreV010StorageRolloutRecoverySafeSpecChange(t *testing.T) {
	old := preV010StorageCluster()
	old.Status.StorageRollout = &StorageRolloutStatus{GarageNodeName: "pre-v010-storage-1"}
	image := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Image = "dxflrs/garage:v2.4.0" })
	if !storageRolloutRecoverySafeSpecChange(old, image) {
		t.Fatal("image recovery edit on a pre-v0.10.0 object was not safe")
	}
	if _, err := (&GarageClusterValidator{}).ValidateUpdate(context.Background(), old, image); err != nil {
		t.Fatalf("image recovery edit during rollout on a pre-v0.10.0 object rejected: %v", err)
	}

	scaleDown := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Storage.Replicas = 2 })
	if storageRolloutRecoverySafeSpecChange(old, scaleDown) {
		t.Fatal("membership change during rollout was treated as safe")
	}
}

// 3. Staging the released GARAGE_RPC_SECRET migration.
func TestPreV010LegacyRPCSecretMigrationStaging(t *testing.T) {
	old := preV010StorageCluster()
	old.Spec.Storage.Replicas = 1
	old.Spec.Storage.Env = []corev1.EnvVar{{Name: garageRPCSecretEnv, Value: strings.Repeat("a", 64)}}
	staged := admittedUpdate(t, old, func(c *GarageCluster) {
		c.Annotations = map[string]string{legacyRPCSecretMigrationAnnotation: stringTrue}
		c.Spec.Network.RPCSecretRef = &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "verified-legacy-rpc"},
			Key:                  testRPCSecretKey,
		}
	})
	if !legacyRPCSecretMigrationSourceChangeAllowed(old, staged) {
		t.Fatal("staging the legacy RPC migration on a pre-v0.10.0 object was not recognized")
	}
	if _, err := (&GarageClusterValidator{}).ValidateUpdate(context.Background(), old, staged); err != nil {
		t.Fatalf("staging the legacy RPC migration on a pre-v0.10.0 object rejected: %v", err)
	}

	rolled := admittedUpdate(t, old, func(c *GarageCluster) {
		c.Annotations = map[string]string{legacyRPCSecretMigrationAnnotation: stringTrue}
		c.Spec.Network.RPCSecretRef = staged.Spec.Network.RPCSecretRef.DeepCopy()
		c.Spec.Image = "example.invalid/garage:changed"
	})
	if legacyRPCSecretMigrationSourceChangeAllowed(old, rolled) {
		t.Fatal("migration staging that also changed the image was accepted")
	}
}

// 4 and 5. Grandfathered managed names.
func TestPreV010GrandfatheredNameUpdates(t *testing.T) {
	old := &GarageCluster{
		ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 51), Namespace: testNamespace},
		Spec:       GarageClusterSpec{Storage: &StorageSpec{Replicas: 11}},
	}
	unchanged := admittedUpdate(t, old, func(c *GarageCluster) { c.Finalizers = []string{testCleanupFinalizer} })
	if grandfather, err := validateManagedGarageClusterNameUpdate(old, unchanged); err != nil || !grandfather {
		t.Fatalf("metadata-only update on a pre-v0.10.0 grandfathered-name object: grandfather=%v err=%v", grandfather, err)
	}
	rollout := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Image = "garage:v-next" })
	if _, err := validateManagedGarageClusterNameUpdate(old, rollout); err == nil {
		t.Fatal("rollout of an impossible retained actor was accepted")
	}
	scaleDown := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Storage.Replicas = 10 })
	if !garageClusterNameUpdateOnlyRetiresManagedActors(old, scaleDown) {
		t.Fatal("storage scale-down on a pre-v0.10.0 grandfathered-name object was not a retirement")
	}

	// Auto -> Manual through the deprecated storage.layoutPolicy alias.
	alias := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Storage.LayoutPolicy = layoutPolicyManual })
	if !garageClusterNameUpdateOnlyRetiresManagedActors(old, alias) {
		t.Fatal("Auto -> Manual via storage.layoutPolicy on a grandfathered-name object was not a retirement")
	}
	grouped := admittedUpdate(t, old, func(c *GarageCluster) { c.Spec.Storage.DefaultGroupLayoutPolicy = layoutPolicyManual })
	if !garageClusterNameUpdateOnlyRetiresManagedActors(old, grouped) {
		t.Fatal("Auto -> Manual via storage.defaultGroupLayoutPolicy on a grandfathered-name object was not a retirement")
	}
}

func TestGrandfatheredNameUnifiedToStorageGatewayRetirement(t *testing.T) {
	for _, oldRole := range []ClusterRole{"", ClusterRoleUnified} {
		old := &GarageCluster{
			ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 51), Namespace: testNamespace},
			Spec: GarageClusterSpec{
				Role:    oldRole,
				Storage: &StorageSpec{Replicas: 11},
				Gateway: &GatewaySpec{Replicas: 2},
			},
		}
		retired := admittedUpdate(t, old, func(c *GarageCluster) {
			c.Spec.Gateway = nil
			if oldRole != "" {
				c.Spec.Role = ClusterRoleStorage
			}
		})
		if retired.Spec.Role != ClusterRoleStorage {
			t.Fatalf("old role %q: retired object role = %q", oldRole, retired.Spec.Role)
		}
		if !garageClusterNameUpdateOnlyRetiresManagedActors(old, retired) {
			t.Fatalf("old role %q: removing spec.gateway (Unified -> Storage) was not a retirement", oldRole)
		}
		if grandfather, err := validateManagedGarageClusterNameUpdate(old, retired); err != nil || !grandfather {
			t.Fatalf("old role %q: gateway retirement on grandfathered name: grandfather=%v err=%v", oldRole, grandfather, err)
		}
	}
}
