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
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
)

func subPathTestNode(gateway bool, storage *garagev1beta1.NodeStorageConfig) *garagev1beta1.GarageNode {
	return &garagev1beta1.GarageNode{
		ObjectMeta: metav1.ObjectMeta{Name: "node-0", Namespace: "garage"},
		Spec: garagev1beta1.GarageNodeSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: "cluster"},
			Gateway:    gateway,
			Storage:    storage,
		},
	}
}

func mountAt(t *testing.T, mounts []corev1.VolumeMount, mountPath string) corev1.VolumeMount {
	t.Helper()
	for _, m := range mounts {
		if m.MountPath == mountPath {
			return m
		}
	}
	t.Fatalf("no mount at %s", mountPath)
	return corev1.VolumeMount{}
}

func claimVolumes(volumes []corev1.Volume, claim string) []string {
	var names []string
	for _, v := range volumes {
		if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == claim {
			names = append(names, v.Name)
		}
	}
	return names
}

func assertMountsResolve(t *testing.T, volumes []corev1.Volume, mounts []corev1.VolumeMount, templates []corev1.PersistentVolumeClaim) {
	t.Helper()
	names := map[string]int{}
	for _, v := range volumes {
		names[v.Name]++
	}
	for _, tpl := range templates {
		names[tpl.Name]++
	}
	for name, count := range names {
		if count > 1 {
			t.Fatalf("volume %q declared %d times", name, count)
		}
	}
	for _, m := range mounts {
		if names[m.Name] == 0 {
			t.Fatalf("mount %q at %s references undeclared volume %q", m.Name, m.MountPath, m.Name)
		}
	}
}

func TestBuildNodeVolumesSharedClaimDeclaresItOnce(t *testing.T) {
	r := &GarageNodeReconciler{}
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "garage"}}

	t.Run("single data volume", func(t *testing.T) {
		node := subPathTestNode(false, &garagev1beta1.NodeStorageConfig{
			Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
			Data:     &garagev1beta1.NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
		})
		volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
		templates := r.buildNodeVolumeClaimTemplates(node, cluster)
		if got := claimVolumes(volumes, "garage"); len(got) != 1 || got[0] != metadataVolName {
			t.Fatalf("shared claim declared as %v, want exactly [metadata]", got)
		}
		meta := mountAt(t, mounts, metadataPath)
		data := mountAt(t, mounts, dataPath)
		if meta.Name != metadataVolName || meta.SubPath != "metadata" {
			t.Fatalf("metadata mount = %+v", meta)
		}
		if data.Name != metadataVolName || data.SubPath != "data" {
			t.Fatalf("data mount = %+v", data)
		}
		if len(templates) != 0 {
			t.Fatalf("existingClaim node generated PVC templates: %v", templates)
		}
		assertMountsResolve(t, volumes, mounts, templates)
	})

	t.Run("multi-HDD dataPaths", func(t *testing.T) {
		node := subPathTestNode(false, &garagev1beta1.NodeStorageConfig{
			Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
			DataPaths: []garagev1beta1.NodeVolumeConfig{
				{Path: "/data/data-0", ExistingClaim: "garage", SubPath: "data0"},
				{Path: "/data/data-1", ExistingClaim: "disks", SubPath: "d1"},
				{Path: "/data/data-2", ExistingClaim: "disks", SubPath: "d2"},
			},
		})
		volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
		if got := claimVolumes(volumes, "garage"); len(got) != 1 || got[0] != metadataVolName {
			t.Fatalf("shared metadata claim declared as %v", got)
		}
		if got := claimVolumes(volumes, "disks"); len(got) != 1 || got[0] != nodeMultiHDDDataVolName(1) {
			t.Fatalf("shared data claim declared as %v", got)
		}
		if m := mountAt(t, mounts, "/data/data-0"); m.Name != metadataVolName || m.SubPath != "data0" {
			t.Fatalf("data-0 mount = %+v", m)
		}
		if m := mountAt(t, mounts, "/data/data-1"); m.Name != nodeMultiHDDDataVolName(1) || m.SubPath != "d1" {
			t.Fatalf("data-1 mount = %+v", m)
		}
		if m := mountAt(t, mounts, "/data/data-2"); m.Name != nodeMultiHDDDataVolName(1) || m.SubPath != "d2" {
			t.Fatalf("data-2 mount = %+v", m)
		}
		assertMountsResolve(t, volumes, mounts, nil)
	})

	t.Run("distinct claims keep separate volumes and subPath", func(t *testing.T) {
		node := subPathTestNode(false, &garagev1beta1.NodeStorageConfig{
			Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "meta", SubPath: "garage/meta"},
			Data:     &garagev1beta1.NodeVolumeConfig{ExistingClaim: "data"},
		})
		volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
		if got := claimVolumes(volumes, "meta"); len(got) != 1 || got[0] != metadataVolName {
			t.Fatalf("metadata claim volumes %v", got)
		}
		if got := claimVolumes(volumes, "data"); len(got) != 1 || got[0] != dataVolName {
			t.Fatalf("data claim volumes %v", got)
		}
		if m := mountAt(t, mounts, metadataPath); m.Name != metadataVolName || m.SubPath != "garage/meta" {
			t.Fatalf("metadata mount = %+v", m)
		}
		if m := mountAt(t, mounts, dataPath); m.Name != dataVolName || m.SubPath != "" {
			t.Fatalf("data mount = %+v", m)
		}
		assertMountsResolve(t, volumes, mounts, nil)
	})

	t.Run("gateway metadata subPath", func(t *testing.T) {
		node := subPathTestNode(true, &garagev1beta1.NodeStorageConfig{
			Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "gw-meta", SubPath: "gateway"},
		})
		volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
		if m := mountAt(t, mounts, metadataPath); m.Name != metadataVolName || m.SubPath != "gateway" {
			t.Fatalf("gateway metadata mount = %+v", m)
		}
		if m := mountAt(t, mounts, dataPath); m.SubPath != "" {
			t.Fatalf("gateway data mount got subPath: %+v", m)
		}
		assertMountsResolve(t, volumes, mounts, nil)
	})

	t.Run("no subPath renders unchanged mounts", func(t *testing.T) {
		node := subPathTestNode(false, &garagev1beta1.NodeStorageConfig{
			Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "meta"},
			Data:     &garagev1beta1.NodeVolumeConfig{ExistingClaim: "data"},
		})
		volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
		for _, m := range mounts {
			if m.SubPath != "" {
				t.Fatalf("mount %+v unexpectedly has subPath", m)
			}
		}
		if m := mountAt(t, mounts, metadataPath); m.Name != metadataVolName {
			t.Fatalf("metadata mount = %+v", m)
		}
		if m := mountAt(t, mounts, dataPath); m.Name != dataVolName {
			t.Fatalf("data mount = %+v", m)
		}
		assertMountsResolve(t, volumes, mounts, nil)
	})
}

func TestFactorMigrationPurgeInitFollowsMetadataSubPath(t *testing.T) {
	r := &GarageNodeReconciler{}
	cluster := &garagev1beta2.GarageCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "garage"}}
	node := subPathTestNode(false, &garagev1beta1.NodeStorageConfig{
		Metadata: &garagev1beta1.NodeVolumeConfig{ExistingClaim: "garage", SubPath: "metadata"},
		Data:     &garagev1beta1.NodeVolumeConfig{ExistingClaim: "garage", SubPath: "data"},
	})
	volumes, mounts := r.buildNodeVolumesAndMounts(node, cluster)
	sts := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		Volumes:    volumes,
		Containers: []corev1.Container{{Name: defaultAppName, VolumeMounts: mounts}},
	}}}}
	init := factorMigrationPurgeInitContainer(sts, "p-1")
	if len(init.VolumeMounts) != 1 || init.VolumeMounts[0].Name != metadataVolName || init.VolumeMounts[0].SubPath != "metadata" {
		t.Fatalf("purge init mount = %+v, want metadata volume with subPath metadata", init.VolumeMounts)
	}

	plain := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		Containers: []corev1.Container{{Name: defaultAppName, VolumeMounts: []corev1.VolumeMount{{Name: metadataVolName, MountPath: metadataPath}}}},
	}}}}
	init = factorMigrationPurgeInitContainer(plain, "p-1")
	if len(init.VolumeMounts) != 1 || init.VolumeMounts[0].Name != metadataVolName || init.VolumeMounts[0].MountPath != metadataPath || init.VolumeMounts[0].SubPath != "" {
		t.Fatalf("purge init mount changed for a node without subPath: %+v", init.VolumeMounts)
	}
}
