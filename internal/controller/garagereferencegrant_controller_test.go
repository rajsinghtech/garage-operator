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
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
)

// test namespace names used across the reference-grant table tests
const (
	nsApp     = "app"
	nsStorage = tierStorage
	nsData    = "data"
)

func TestGrantTargetNamespaces(t *testing.T) {
	tests := []struct {
		name string
		obj  client.Object
		want []string
	}{
		{
			name: "key with cross-ns cluster and bucket refs",
			obj: &garagev1beta1.GarageKey{
				ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: nsApp},
				Spec: garagev1beta1.GarageKeySpec{
					ClusterRef: garagev1beta1.ClusterReference{Namespace: nsStorage},
					BucketPermissions: []garagev1beta1.BucketPermission{
						{BucketRef: &garagev1beta1.BucketRef{Name: "b", Namespace: nsData}},
					},
				},
			},
			want: []string{nsData, nsStorage},
		},
		{
			name: "key with same-ns refs only",
			obj: &garagev1beta1.GarageKey{
				ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: nsApp},
				Spec: garagev1beta1.GarageKeySpec{
					ClusterRef: garagev1beta1.ClusterReference{Namespace: ""},
				},
			},
			want: nil,
		},
		{
			name: "bucket with cross-ns cluster ref",
			obj: &garagev1beta1.GarageBucket{
				ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: nsApp},
				Spec: garagev1beta1.GarageBucketSpec{
					ClusterRef: garagev1beta1.ClusterReference{Namespace: nsStorage},
				},
			},
			want: []string{nsStorage},
		},
		{
			name: "key with two bucket refs into same ns dedups",
			obj: &garagev1beta1.GarageKey{
				ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: nsApp},
				Spec: garagev1beta1.GarageKeySpec{
					BucketPermissions: []garagev1beta1.BucketPermission{
						{BucketRef: &garagev1beta1.BucketRef{Name: "b1", Namespace: nsData}},
						{BucketRef: &garagev1beta1.BucketRef{Name: "b2", Namespace: nsData}},
					},
				},
			},
			want: []string{nsData},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := grantTargetNamespaces(tt.obj)
			sort.Strings(got)
			want := append([]string(nil), tt.want...)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("grantTargetNamespaces = %v, want %v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("grantTargetNamespaces = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestMapToGrantsScoped(t *testing.T) {
	s := fmScheme(t)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(
		&garagev1beta1.GarageReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "g-storage", Namespace: nsStorage},
		},
		&garagev1beta1.GarageReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "g-other", Namespace: "other"},
		},
	).Build()

	// Mirror the SetupWithManager mapToGrants closure against the fake client.
	mapToGrants := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var reqs []reconcile.Request
		seen := map[string]bool{}
		for _, ns := range grantTargetNamespaces(obj) {
			var grants garagev1beta1.GarageReferenceGrantList
			if err := c.List(ctx, &grants, client.InNamespace(ns)); err != nil {
				continue
			}
			for _, g := range grants.Items {
				key := g.Namespace + "/" + g.Name
				if seen[key] {
					continue
				}
				seen[key] = true
				reqs = append(reqs, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: g.Name, Namespace: g.Namespace},
				})
			}
		}
		return reqs
	}

	key := &garagev1beta1.GarageKey{
		ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: nsApp},
		Spec: garagev1beta1.GarageKeySpec{
			ClusterRef: garagev1beta1.ClusterReference{Namespace: nsStorage},
		},
	}

	reqs := mapToGrants(context.Background(), key)
	if len(reqs) != 1 {
		t.Fatalf("mapToGrants returned %d requests, want 1: %v", len(reqs), reqs)
	}
	want := reconcile.Request{NamespacedName: types.NamespacedName{Name: "g-storage", Namespace: nsStorage}}
	if reqs[0] != want {
		t.Fatalf("mapToGrants = %v, want %v (g-other in unrelated ns must not be enqueued)", reqs[0], want)
	}
}

func TestFindUsersMatchesNamespaceSelector(t *testing.T) {
	grant := &garagev1beta1.GarageReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "selector-grant", Namespace: nsStorage},
		Spec: garagev1beta1.GarageReferenceGrantSpec{
			From: []garagev1beta1.ReferenceGrantFrom{{
				Kind: garageKeyKind,
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
					"garage.example.com/application": "app01",
				}},
			}},
			To: []garagev1beta1.ReferenceGrantTo{{Kind: "GarageCluster", Name: "garage"}},
		},
	}
	key := &garagev1beta1.GarageKey{
		ObjectMeta: metav1.ObjectMeta{Name: "app-key", Namespace: nsApp},
		Spec: garagev1beta1.GarageKeySpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: "garage", Namespace: nsStorage},
		},
	}
	sourceNamespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: nsApp,
		Labels: map[string]string{
			"garage.example.com/application": "app01",
		},
	}}
	c := fake.NewClientBuilder().WithScheme(fmScheme(t)).WithObjects(grant, key, sourceNamespace).Build()
	r := &GarageReferenceGrantReconciler{Client: c}

	users, err := r.findUsers(t.Context(), grant)
	if err != nil {
		t.Fatalf("findUsers: %v", err)
	}
	want := []garagev1beta1.ReferenceGrantUser{{Kind: garageKeyKind, Name: key.Name, Namespace: nsApp}}
	if len(users) != len(want) || users[0] != want[0] {
		t.Fatalf("users = %#v, want %#v", users, want)
	}

	sourceNamespace.Labels["garage.example.com/application"] = "other"
	if err := c.Update(t.Context(), sourceNamespace); err != nil {
		t.Fatalf("update source Namespace: %v", err)
	}
	users, err = r.findUsers(t.Context(), grant)
	if err != nil {
		t.Fatalf("findUsers after label removal: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("users after label removal = %#v, want none", users)
	}
}

func TestNamespaceSelectorGrantRequests(t *testing.T) {
	selectorGrant := &garagev1beta1.GarageReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "selector", Namespace: nsStorage},
		Spec: garagev1beta1.GarageReferenceGrantSpec{From: []garagev1beta1.ReferenceGrantFrom{{
			Kind: garageKeyKind,
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
				"garage.example.com/application": "app01",
			}},
		}}},
	}
	exactGrant := &garagev1beta1.GarageReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "exact", Namespace: nsStorage},
		Spec: garagev1beta1.GarageReferenceGrantSpec{From: []garagev1beta1.ReferenceGrantFrom{{
			Kind: garageKeyKind, Namespace: nsApp,
		}}},
	}
	c := fake.NewClientBuilder().WithScheme(fmScheme(t)).WithObjects(selectorGrant, exactGrant).Build()

	reqs := namespaceSelectorGrantRequests(t.Context(), c)
	if len(reqs) != 1 {
		t.Fatalf("namespaceSelectorGrantRequests returned %d requests, want 1: %v", len(reqs), reqs)
	}
	want := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(selectorGrant)}
	if reqs[0] != want {
		t.Fatalf("namespaceSelectorGrantRequests = %v, want %v", reqs[0], want)
	}
}

func TestGarageReferenceGrantReconcileSetsObservedGeneration(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := garagev1beta1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	grant := &garagev1beta1.GarageReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "allow-team-b",
			Namespace:  "storage-admin",
			Generation: 4,
		},
		Spec: garagev1beta1.GarageReferenceGrantSpec{
			From: []garagev1beta1.ReferenceGrantFrom{{Kind: "GarageKey", Namespace: "team-b"}},
			To:   []garagev1beta1.ReferenceGrantTo{{Kind: "GarageCluster", Name: "garage"}},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&garagev1beta1.GarageReferenceGrant{}).
		WithObjects(grant).
		Build()
	r := &GarageReferenceGrantReconciler{Client: c}
	if _, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: grant.Name, Namespace: grant.Namespace},
	}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got garagev1beta1.GarageReferenceGrant
	if err := c.Get(context.Background(), types.NamespacedName{Name: grant.Name, Namespace: grant.Namespace}, &got); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status.ObservedGeneration != 4 {
		t.Fatalf("ObservedGeneration = %d, want 4", got.Status.ObservedGeneration)
	}
}
