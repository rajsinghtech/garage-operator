package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

// A localAliases entry whose GarageKey is missing must not block the other
// entries, and must not remove an alias it may own.
func TestReconcileLocalAliases_PendingKeyRefDoesNotBlockOtherAliases(t *testing.T) {
	const (
		bucketID    = "bucket-local-pending"
		readyKeyID  = "GKreadyalias"
		goneKeyID   = "GKgonealias"
		goneAlias   = "owned-by-missing-key"
		readyAlias  = "ready-alias"
		missingName = "deleted-key"
	)
	s := runtime.NewScheme()
	_ = garagev1beta1.AddToScheme(s)
	bucket := &garagev1beta1.GarageBucket{
		ObjectMeta: metav1.ObjectMeta{Name: "bucket", Namespace: testNamespace},
		Spec: garagev1beta1.GarageBucketSpec{
			ClusterRef: garagev1beta1.ClusterReference{Name: testClusterName},
			LocalAliases: []garagev1beta1.LocalAlias{
				{KeyRef: missingName, Alias: goneAlias},
				{KeyRef: "ready-key", Alias: readyAlias},
			},
		},
		Status: garagev1beta1.GarageBucketStatus{
			BucketID:            bucketID,
			ManagedLocalAliases: []garagev1beta1.LocalAliasStatus{{KeyID: goneKeyID, Alias: goneAlias}},
		},
	}
	ready := &garagev1beta1.GarageKey{
		ObjectMeta: metav1.ObjectMeta{Name: "ready-key", Namespace: testNamespace},
		Spec:       garagev1beta1.GarageKeySpec{ClusterRef: garagev1beta1.ClusterReference{Name: testClusterName}},
		Status:     garagev1beta1.GarageKeyStatus{AccessKeyID: readyKeyID},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(bucket, ready).
		WithStatusSubresource(&garagev1beta1.GarageBucket{}).Build()
	r := &GarageBucketReconciler{Client: fc, Scheme: s}
	var adds, removes []garage.RemoveBucketAliasRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body garage.RemoveBucketAliasRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		switch req.URL.Path {
		case "/v2/AddBucketAlias":
			adds = append(adds, body)
		case testRemoveAliasPath:
			removes = append(removes, body)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	currentKeys := []garage.BucketKeyInfo{{AccessKeyID: goneKeyID, BucketLocalAliases: []string{goneAlias}}}
	_, err := r.reconcileLocalAliases(context.Background(), bucket, garage.NewClient(srv.URL, "tok"), bucketID, currentKeys)
	if err == nil || !strings.Contains(err.Error(), missingName) {
		t.Fatalf("err=%v, want the pending keyRef reported", err)
	}
	if len(adds) != 1 || adds[0].LocalAlias != readyAlias || adds[0].AccessKeyID != readyKeyID {
		t.Fatalf("adds=%+v, want %s added despite the pending keyRef", adds, readyAlias)
	}
	if len(removes) != 0 {
		t.Fatalf("removes=%+v, want no removal while an entry is unresolved", removes)
	}
	var found bool
	for _, m := range bucket.Status.ManagedLocalAliases {
		if m.KeyID == goneKeyID && m.Alias == goneAlias {
			found = true
		}
	}
	if !found {
		t.Fatalf("managed local aliases=%+v, want the unresolved entry's reservation kept", bucket.Status.ManagedLocalAliases)
	}
}
