package v1beta1

import "testing"

func TestV1Beta1PositiveStorageRemovalUsesStorageLayoutPolicy(t *testing.T) {
	cluster := func(replicas int32, layoutPolicy, storageLayoutPolicy string) *GarageCluster {
		c := &GarageCluster{}
		c.Spec.Replicas = replicas
		c.Spec.LayoutPolicy = layoutPolicy
		c.Spec.Storage.LayoutPolicy = storageLayoutPolicy
		return c
	}
	cases := []struct {
		name          string
		storagePolicy string
		wantRemoval   bool
	}{
		{name: "storage Manual under top-level Auto", storagePolicy: layoutPolicyManual, wantRemoval: false},
		{name: "storage Auto", storagePolicy: layoutPolicyAuto, wantRemoval: true},
		{name: "storage unset inherits top-level Auto", storagePolicy: "", wantRemoval: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := cluster(2, layoutPolicyAuto, tc.storagePolicy)
			newer := cluster(0, layoutPolicyAuto, tc.storagePolicy)
			if got := v1beta1HasManagedDefaultPool(old); got != tc.wantRemoval {
				t.Fatalf("v1beta1HasManagedDefaultPool = %v, want %v", got, tc.wantRemoval)
			}
			if got := v1beta1PositiveStorageRemoval(old, newer); got != tc.wantRemoval {
				t.Fatalf("v1beta1PositiveStorageRemoval = %v, want %v", got, tc.wantRemoval)
			}
		})
	}
}
