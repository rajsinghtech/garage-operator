package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

func tidyScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, garagev1beta1.AddToScheme, garagev1beta2.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func resourceVersionOf(t *testing.T, c client.Client, obj client.Object) string {
	t.Helper()
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	return obj.GetResourceVersion()
}

// GarageAdminToken, GarageBucket and GarageKey watch their own primary resource
// without a generation filter, so a status write that stores what is already
// there still wakes the controller again. Repeated reconciles whose outcome is
// unchanged must therefore leave resourceVersion alone.
func TestNoopReconcileSkipsUnchangedStatusWrites(t *testing.T) {
	scheme := tidyScheme(t)
	ctx := context.Background()

	t.Run("admin token ready", func(t *testing.T) {
		token, cluster := garageAdminTokenFixture()
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, token).WithStatusSubresource(token).Build()
		r := &GarageAdminTokenReconciler{Client: c, Scheme: scheme, ClusterDomain: "cluster.local"}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}
		for i := 0; i < 2; i++ {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
		before := resourceVersionOf(t, c, token)
		for i := 0; i < 3; i++ {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
		if after := resourceVersionOf(t, c, token); after != before || token.Status.Phase != PhaseReady {
			t.Fatalf("converged admin token rewritten: resourceVersion %s -> %s, phase %q", before, after, token.Status.Phase)
		}
	})

	t.Run("admin token waiting for cluster", func(t *testing.T) {
		token, _ := garageAdminTokenFixture()
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(token).WithStatusSubresource(token).Build()
		r := &GarageAdminTokenReconciler{Client: c, Scheme: scheme, ClusterDomain: "cluster.local"}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
		before := resourceVersionOf(t, c, token)
		if token.Status.Phase != PhasePending {
			t.Fatalf("phase=%q, want the wait recorded", token.Status.Phase)
		}
		for i := 0; i < 3; i++ {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
		if after := resourceVersionOf(t, c, token); after != before {
			t.Fatalf("unchanged wait rewritten: resourceVersion %s -> %s", before, after)
		}
	})

	t.Run("bucket and key whose cluster is missing", func(t *testing.T) {
		bucket := &garagev1beta1.GarageBucket{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "default", Finalizers: []string{garageBucketFinalizer}}, Spec: garagev1beta1.GarageBucketSpec{ClusterRef: garagev1beta1.ClusterReference{Name: "missing"}}}
		key := &garagev1beta1.GarageKey{ObjectMeta: metav1.ObjectMeta{Name: "k", Namespace: "default", Finalizers: []string{garageKeyFinalizer}}, Spec: garagev1beta1.GarageKeySpec{ClusterRef: garagev1beta1.ClusterReference{Name: "missing"}}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(bucket, key).WithStatusSubresource(bucket, key).Build()
		br := &GarageBucketReconciler{Client: c, Scheme: scheme, ClusterDomain: "cluster.local"}
		kr := &GarageKeyReconciler{Client: c, Scheme: scheme, ClusterDomain: "cluster.local"}
		bucketReq := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(bucket)}
		keyReq := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(key)}
		if _, err := br.Reconcile(ctx, bucketReq); err != nil {
			t.Fatal(err)
		}
		if _, err := kr.Reconcile(ctx, keyReq); err != nil {
			t.Fatal(err)
		}
		bBefore := resourceVersionOf(t, c, &garagev1beta1.GarageBucket{ObjectMeta: bucket.ObjectMeta})
		kBefore := resourceVersionOf(t, c, &garagev1beta1.GarageKey{ObjectMeta: key.ObjectMeta})
		for i := 0; i < 3; i++ {
			if _, err := br.Reconcile(ctx, bucketReq); err != nil {
				t.Fatal(err)
			}
			if _, err := kr.Reconcile(ctx, keyReq); err != nil {
				t.Fatal(err)
			}
		}
		if after := resourceVersionOf(t, c, &garagev1beta1.GarageBucket{ObjectMeta: bucket.ObjectMeta}); after != bBefore {
			t.Fatalf("unchanged bucket failure rewritten: resourceVersion %s -> %s", bBefore, after)
		}
		if after := resourceVersionOf(t, c, &garagev1beta1.GarageKey{ObjectMeta: key.ObjectMeta}); after != kBefore {
			t.Fatalf("unchanged key wait rewritten: resourceVersion %s -> %s", kBefore, after)
		}
	})

	t.Run("admin token still records a real change", func(t *testing.T) {
		token, cluster := garageAdminTokenFixture()
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(token).WithStatusSubresource(token).Build()
		r := &GarageAdminTokenReconciler{Client: c, Scheme: scheme, ClusterDomain: "cluster.local"}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(token)}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
		if err := c.Create(ctx, cluster); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
		stored := token
		_ = resourceVersionOf(t, c, stored)
		if stored.Status.Phase != PhaseReady || stored.Status.SecretRef == nil || stored.Status.TokenDigest == "" {
			t.Fatalf("status after the cluster appeared = %+v, want Ready with secretRef and digest", stored.Status)
		}
	})
}

// A steady-state GarageKey pass reads GetKeyInfo once (with the secret) and
// reuses that response for the status projection instead of reading it again.
// When the pass changes the key's bucket permissions, the status projection
// must read the key again.
func TestReconcileKeyReusesUnchangedKeySnapshotForStatus(t *testing.T) {
	const keyID = "GKsnapshot"
	var getKeyInfo, allows atomic.Int32
	granted := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v2/GetKeyInfo":
			getKeyInfo.Add(1)
			buckets := `[]`
			if granted.Load() {
				buckets = `[{"id":"b1","globalAliases":[],"localAliases":[],"permissions":{"read":true}}]`
			}
			_, _ = w.Write([]byte(`{"accessKeyId":"` + keyID + `","name":"snap","secretAccessKey":"s","permissions":{},"buckets":` + buckets + `}`))
		case "/v2/AllowBucketKey":
			allows.Add(1)
			granted.Store(true)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := tidyScheme(t)
	newKey := func(read bool) *garagev1beta1.GarageKey {
		return &garagev1beta1.GarageKey{
			ObjectMeta: metav1.ObjectMeta{Name: "snap", Namespace: testNamespace, UID: "snap-uid"},
			Spec: garagev1beta1.GarageKeySpec{
				ClusterRef:        garagev1beta1.ClusterReference{Name: testClusterName},
				BucketPermissions: []garagev1beta1.BucketPermission{{BucketID: "b1", Read: read}},
			},
			Status: garagev1beta1.GarageKeyStatus{AccessKeyID: keyID},
		}
	}
	run := func(t *testing.T, key *garagev1beta1.GarageKey) *garagev1beta1.GarageKey {
		t.Helper()
		fc := fake.NewClientBuilder().WithScheme(s).WithObjects(key).WithStatusSubresource(key).Build()
		r := &GarageKeyReconciler{Client: fc, Scheme: s}
		gc := garage.NewClient(srv.URL, "tok")
		secret, snapshot, err := r.reconcileKey(context.Background(), key, &garagev1beta2.GarageCluster{}, gc)
		if err != nil {
			t.Fatal(err)
		}
		_ = secret
		if _, err := r.updateStatusFromGarage(context.Background(), key, gc, snapshot); err != nil {
			t.Fatal(err)
		}
		stored := &garagev1beta1.GarageKey{}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(key), stored); err != nil {
			t.Fatal(err)
		}
		return stored
	}

	// Permissions already converged: one read.
	granted.Store(true)
	getKeyInfo.Store(0)
	stored := run(t, newKey(true))
	if got := getKeyInfo.Load(); got != 1 {
		t.Fatalf("GetKeyInfo calls = %d, want 1 for an unchanged key", got)
	}
	if len(stored.Status.Buckets) != 1 || !stored.Status.Buckets[0].Read {
		t.Fatalf("status.buckets = %+v, want the granted read permission", stored.Status.Buckets)
	}

	// Permission granted during the pass: the snapshot is stale, so re-read.
	granted.Store(false)
	getKeyInfo.Store(0)
	stored = run(t, newKey(true))
	if allows.Load() != 1 {
		t.Fatalf("AllowBucketKey calls = %d, want 1", allows.Load())
	}
	if got := getKeyInfo.Load(); got != 2 {
		t.Fatalf("GetKeyInfo calls = %d, want 2 after a permission change", got)
	}
	if len(stored.Status.Buckets) != 1 || !stored.Status.Buckets[0].Read {
		t.Fatalf("status.buckets = %+v, want the permission granted in this pass", stored.Status.Buckets)
	}
}
