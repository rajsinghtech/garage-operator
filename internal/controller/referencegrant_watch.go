package controller

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	garagev1beta1 "github.com/rajsinghtech/garage-operator/api/v1beta1"
)

// A GarageReferenceGrant in namespace N governs references into N. When one is
// created, changed, or deleted, the key and bucket controllers re-evaluate
// every object that can depend on it, so narrowing or removing a grant revokes
// access right away instead of at the next drift requeue.
//
// An object depends on a grant in namespace N when it lives in N (reverse
// declarations from other namespaces are checked against grants in the target's
// namespace) or references N: a cluster, a bucketRef, or a keyRef.

func grantRelatedKeys(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	grant, ok := obj.(*garagev1beta1.GarageReferenceGrant)
	if !ok {
		return nil
	}
	var keys garagev1beta1.GarageKeyList
	if err := c.List(ctx, &keys); err != nil {
		return nil
	}
	var requests []reconcile.Request
	for i := range keys.Items {
		key := &keys.Items[i]
		if keyDependsOnGrantNamespace(key, grant.Namespace) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(key)})
		}
	}
	return requests
}

func grantRelatedBuckets(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	grant, ok := obj.(*garagev1beta1.GarageReferenceGrant)
	if !ok {
		return nil
	}
	var buckets garagev1beta1.GarageBucketList
	if err := c.List(ctx, &buckets); err != nil {
		return nil
	}
	var requests []reconcile.Request
	for i := range buckets.Items {
		bucket := &buckets.Items[i]
		if bucketDependsOnGrantNamespace(bucket, grant.Namespace) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(bucket)})
		}
	}
	return requests
}

func keyDependsOnGrantNamespace(key *garagev1beta1.GarageKey, namespace string) bool {
	if key.Namespace == namespace || key.Spec.ClusterRef.Namespace == namespace {
		return true
	}
	for _, p := range key.Spec.BucketPermissions {
		if p.BucketRef != nil && p.BucketRef.Namespace == namespace {
			return true
		}
	}
	return false
}

func bucketDependsOnGrantNamespace(bucket *garagev1beta1.GarageBucket, namespace string) bool {
	if bucket.Namespace == namespace || bucket.Spec.ClusterRef.Namespace == namespace {
		return true
	}
	for _, p := range bucket.Spec.KeyPermissions {
		if p.KeyRef.Namespace == namespace {
			return true
		}
	}
	return false
}
