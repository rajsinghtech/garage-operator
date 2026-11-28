package controller

import (
	"sort"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
)

func namesOf(reqs []reconcile.Request) []string {
	out := make([]string, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, r.Namespace+"/"+r.Name)
	}
	return out
}

func requestNames(reqs []string) string {
	sort.Strings(reqs)
	out := ""
	for _, r := range reqs {
		out += r + ","
	}
	return out
}

func TestGrantRelatedKeysAndBuckets(t *testing.T) {
	s := runtime.NewScheme()
	_ = garagev1beta1.AddToScheme(s)
	grant := &garagev1beta1.GarageReferenceGrant{ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: "storage"}}
	ref := func(ns string) garagev1beta1.ClusterReference {
		return garagev1beta1.ClusterReference{Name: "c", Namespace: ns}
	}
	keys := []*garagev1beta1.GarageKey{
		{ObjectMeta: metav1.ObjectMeta{Name: "uses-cluster", Namespace: "app"}, Spec: garagev1beta1.GarageKeySpec{ClusterRef: ref("storage")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "uses-bucket", Namespace: "app"}, Spec: garagev1beta1.GarageKeySpec{
			ClusterRef:        ref(""),
			BucketPermissions: []garagev1beta1.BucketPermission{{BucketRef: &garagev1beta1.BucketRef{Name: "b", Namespace: "storage"}}},
		}},
		{ObjectMeta: metav1.ObjectMeta{Name: "in-grant-ns", Namespace: "storage"}, Spec: garagev1beta1.GarageKeySpec{ClusterRef: ref("")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: "app"}, Spec: garagev1beta1.GarageKeySpec{ClusterRef: ref("")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "elsewhere", Namespace: "app"}, Spec: garagev1beta1.GarageKeySpec{
			ClusterRef:        ref("other"),
			BucketPermissions: []garagev1beta1.BucketPermission{{BucketID: "x"}, {BucketRef: &garagev1beta1.BucketRef{Name: "b", Namespace: "other"}}},
		}},
	}
	buckets := []*garagev1beta1.GarageBucket{
		{ObjectMeta: metav1.ObjectMeta{Name: "b-cluster", Namespace: "app"}, Spec: garagev1beta1.GarageBucketSpec{ClusterRef: ref("storage")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b-keyref", Namespace: "app"}, Spec: garagev1beta1.GarageBucketSpec{
			ClusterRef:     ref(""),
			KeyPermissions: []garagev1beta1.KeyPermission{{KeyRef: garagev1beta1.KeyRef{Name: "k", Namespace: "storage"}}},
		}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b-in-ns", Namespace: "storage"}, Spec: garagev1beta1.GarageBucketSpec{ClusterRef: ref("")}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b-unrelated", Namespace: "app"}, Spec: garagev1beta1.GarageBucketSpec{ClusterRef: ref("other")}},
	}
	b := fake.NewClientBuilder().WithScheme(s)
	for _, k := range keys {
		b = b.WithObjects(k)
	}
	for _, bk := range buckets {
		b = b.WithObjects(bk)
	}
	c := b.Build()

	got := namesOf(grantRelatedKeys(t.Context(), c, grant))
	if want := "app/uses-bucket,app/uses-cluster,storage/in-grant-ns,"; requestNames(got) != want {
		t.Fatalf("keys=%s, want %s", requestNames(got), want)
	}
	got = namesOf(grantRelatedBuckets(t.Context(), c, grant))
	if want := "app/b-cluster,app/b-keyref,storage/b-in-ns,"; requestNames(got) != want {
		t.Fatalf("buckets=%s, want %s", requestNames(got), want)
	}
	// Other object kinds are ignored.
	if reqs := grantRelatedKeys(t.Context(), c, keys[0]); reqs != nil {
		t.Fatalf("non-grant object produced requests: %v", reqs)
	}
}
