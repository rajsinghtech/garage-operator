# Troubleshooting

Start with the exact resource status, conditions, Events, Pod logs, and Admin endpoint reachability. Avoid deleting Pods or PVCs as a first response: an identity-bearing workload may be in a durable handoff.

## Fast triage

```bash
kubectl describe garagecluster garage -n storage
kubectl get garagecluster garage -n storage -o yaml
kubectl get garagenode -n storage -o wide
kubectl get pods,pvc,events -n storage --sort-by=.metadata.creationTimestamp
kubectl logs -n garage-operator-system \
  deployment/garage-operator-controller-manager --tail=200
```

## Cluster is not Ready

Check the most specific condition:

| Condition / signal | Likely cause | Action |
| --- | --- | --- |
| `StorageTopologyReady=False` | Member joining, draining, or waiting for an older layout | Wait for the named member/layout version; do not start another topology edit |
| `StorageScaleDownBlocked=True` | Scale-down would violate `replication.factor` | Add capacity or lower factor through the documented migration, not a forced delete |
| `StorageRolloutReady=False` | One identity-bearing Pod is in an OnDelete handoff | Inspect `status.storageRollout` and exact Pod/PVC UIDs |
| `StorageRolloutReady=False` saying a Pod `does not yet see every storage node` | The rollout is waiting for that storage or gateway Pod to redial a restarted peer before stopping the next one | Usually clears within a minute. If it does not, check RPC reachability from that Pod (`garage status` inside it) |
| `QuorumAtRisk=True` | One or more partitions lack write quorum | Restore reachable storage nodes or follow Garage recovery; do not edit layout casually |
| `MetadataHealthy=False` | A node's metadata workers keep failing, usually a corrupt metadata DB. It does not change `Ready`, because the other nodes still serve S3 | See [A node has a corrupt metadata DB](#a-node-has-a-corrupt-metadata-db) |
| `DiscoveryCompatible=False` | A running Garage is v2.3.0 or v2.4.0, which panic at start when `spec.discovery` is configured | Set `spec.image` to v2.4.1 or newer, or disable `spec.discovery`; check `kubectl logs <pod> --previous` for a rustls `CryptoProvider` panic |
| `PublicEndpointReady=False` | RPC endpoint cannot be derived or is invalid | Configure per-node routable endpoint or correct the Service |
| `ManagementHandleReady=False` | External Admin API is unreachable | Check URL, token Secret, NetworkPolicy, DNS, and TLS proxy |
| `GatewayConnected=False` | Edge/gateway RPC connection is not established | Check both directions and every gateway endpoint |
| `OperatorAdminTokenReady=False` | Reason `ManagedPodsNotReady`: no managed Garage Pod is Ready, or the operator is creating or replacing its token, which waits for every Pod. A single missing or stopped Pod does not cause it | Restore the Pod or GarageNode named in the message. Once the dynamic token is in use, GarageKey and GarageBucket reconciliation waits until then; before that (reason `Provisioning`) they keep working on the static token. For `NotVerified` or `Provisioning`, the underlying error is in the cluster's `OperatorAdminTokenNotReady` events |
| `StaticCredentialsRotationPending=True` | The admin or metrics token source Secret changed (for example a scheduled External Secrets rotation) while a Garage Pod was down, Pending, or rolling, so the operator's table-backed credential is not yet ready on every process | Nothing to restore: the operator keeps the pinned snapshot and adopts the new token once `OperatorAdminTokenReady` is `True` on every running Pod. Bring back the Pod named in `OperatorAdminTokenReady` to finish sooner |

## A node has a corrupt metadata DB

A node whose Garage metadata DB is corrupt keeps S3 working through the other
nodes' quorum, so `Ready`, `QuorumAtRisk` and `PeerUnreachable` stay green.
The `MetadataHealthy` condition catches it. The operator reads each node's
background workers from the `ListWorkers` call it already makes, and sets
`MetadataHealthy=False` when:

- reason `DatabaseErrors`: a worker on the node has failed at least 10 times
  in a row with an error from that node's own DB (`DB error: ...`, for example
  `Sqlite: database disk image is malformed` or `LMDB: MDB_CORRUPTED`). A DB
  error that a peer passed back (`Remote error: DB error: ...`) doesn't count
  against the node that logged it.
- reason `WorkerErrors`: the node's `Metadata snapshot worker` or a
  `<table> Merkle` worker has failed at least 20 times in a row with another
  error, for example a full snapshot directory.

The message names each node by hostname and node ID, lists its failing
workers and quotes the error. The operator also emits a `MetadataUnhealthy`
Warning event when the condition turns `False` or its message changes, and a
`MetadataHealthy` Normal event once every node is clean again. A worker counts
as recovered after its next success, because Garage resets the consecutive
error count then.

```bash
kubectl get garagecluster garage -n storage \
  -o jsonpath='{.status.conditions[?(@.type=="MetadataHealthy")]}{"\n"}'
kubectl get events -n storage --field-selector reason=MetadataUnhealthy
kubectl exec -n storage <pod> -- /garage worker list
```

Recover the node in place with Garage's
[corrupted metadata procedure](https://garagehq.deuxfleurs.fr/documentation/operations/recovering/#corrupted_meta).
It keeps the node ID and layout role, so no data blocks move. Garage's
options are:

1. **Resync from the other nodes.** With replication factor 2 or 3, delete the
   DB file (`db.sqlite`, `db.lmdb` or `db.fjall`) under the metadata
   directory, start Garage and run a full table repair.
2. **Restore a Garage snapshot.** With `metadata_auto_snapshot_interval` set
   (`spec.storage.metadataAutoSnapshotInterval` or the `GarageNode` override), copy
   one from `<metadata_dir>/snapshots` over the DB file, start Garage and run
   a full table repair. Only changes since the snapshot are resynced.
3. **Restore a filesystem snapshot** (ZFS, BTRFS). A snapshot taken during a
   write may be corrupt too.

Keep `node_key` and `node_key.pub`, or the node comes back as a new identity.
Garage must be stopped while you swap the file:

- **Node-local pool member:** use the service hold, with
  `node-local-out-of-service-acknowledge-unverified`, as described in
  [a node whose own metadata DB is corrupt](../node-local-pools.md#a-node-whose-own-metadata-db-is-corrupt).
- **StatefulSet-backed storage node:** set `spec.maintenance.suspended: true`
  on that `GarageNode`, scale its StatefulSet to 0, and swap the file from a
  temporary Pod that mounts the node's metadata PVC. Delete that Pod and clear
  the suspension. The operator scales the StatefulSet back to one replica.

Then start the full table repair on every node, which is upstream's
`garage repair -a --yes tables`:

```bash
kubectl annotate garagecluster garage -n storage --overwrite \
  garage.rajsingh.info/trigger-repair=Tables
```

Watch `MetadataHealthy` return to `True`, then set `verify-redundancy` and
wait for `FullyReplicated=True/Verified`. Upstream also documents
[metadata snapshotting](https://garagehq.deuxfleurs.fr/documentation/operations/durability-repairs/#metadata-snapshotting).
Set `spec.storage.metadataAutoSnapshotInterval` (Garage requires at least 10 minutes) before you need it.

## Bucket or key is stuck

```bash
kubectl get garagebucket,garagekey -n storage -o yaml
kubectl describe garagebucket app-data -n storage
kubectl describe garagekey app-key -n storage
```

Confirm the referenced cluster is `Ready`, its `OperatorAdminTokenReady` condition is not blocking (see the table above), the Admin token works, and any cross-namespace `GarageReferenceGrant` exists in the destination namespace. A lifecycle rule on Garage `<2.3.0` can be accepted but remains `LifecycleConfigured=False` when the Admin API cannot persist it.

### GarageBucket is stuck deleting

Inspect the phase, condition message, retry counter, and bucket contents:

```bash
kubectl get garagebucket app-data -n storage -o yaml
kubectl describe garagebucket app-data -n storage
```

With the default `deletionPolicy: Delete`, Garage requires completed S3 objects
and live K2V entries to be removed before it accepts `DeleteBucket`. Lifecycle
rules may eventually empty the bucket, so a retrying finalizer can complete
later. If the data must be preserved, change the resource to
`deletionPolicy: Retain` while it is terminating; the operator will release its
finalizer without contacting Garage. Do not remove the finalizer manually
unless abandoning remote cleanup is intentional.

For a retained bucket, save `status.bucketId` before deletion so the bucket can
later be re-adopted with `spec.bucketId`. Retain does not protect Garage's
underlying workloads or PVCs.

### COSI Bucket is stuck deleting

Inspect the cluster-scoped COSI objects and the operator-owned cleanup status:

```bash
kubectl get bucket <bucket-name> -o yaml
kubectl get bucketaccess -n <claim-namespace> -o yaml
kubectl get bucketclaim <claim-name> -n <claim-namespace> -o yaml
```

For a `Delete` bucket, a non-empty Garage response is reported as
`Bucket.status.error`; the Garage cleanup finalizer remains and the retry
counter is backed off. Remove all S3 objects and incomplete multipart uploads
using the credentials in the matching `BucketAccess` Secret. During this
handoff the operator deliberately keeps that access and Secret until the
bucket cleanup finalizer completes. It then revokes the key and releases the
remaining COSI finalizers.

If the bucket data must be preserved instead, change the terminating COSI
`Bucket` to `deletionPolicy: Retain`. The driver will stop remote deletion and
revoke the access normally. Do not force-remove COSI or Garage finalizers: that
can orphan a remote bucket, leave credentials active, or make the data
unmanageable.

### Bucket/key/token stuck Pending with a `ClusterNotReady` condition mentioning DNS

The `GarageCluster` itself can be `Running` (its pods are reachable directly by
IP) while `GarageBucket`/`GarageKey`/`GarageAdminToken` resources stay
`Pending` forever, because those controllers reach the cluster through its
`<name>.<namespace>.svc.<cluster-domain>` Service DNS name, not a pod IP. On a
cluster with a non-default Kubernetes DNS domain (e.g. a Talos cluster with
`cluster.network.dnsDomain` set), the operator's internal admin-API calls use
the wrong suffix and every lookup fails with `no such host`.

```bash
kubectl get garagekey app-key -n storage \
  -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}{"\n"}'
```

If the message contains `no such host` naming a `.svc.cluster.local` address
that doesn't match your cluster's real DNS domain, set the operator's cluster
domain to match:

- **Helm**: `--set clusterDomain=<your-domain>` (see the
  [Helm reference](../reference/helm.md)).
- **Raw manifest (`install.yaml`/kustomize)**: uncomment and set the
  `CLUSTER_DOMAIN` env var on the `manager` container in
  `config/manager/manager.yaml`, or patch the running Deployment directly.

The operator's admin-API flag/env var is `--cluster-domain` / `CLUSTER_DOMAIN`
(default `cluster.local`); a restart is required after changing it since it is
read once at startup.

## `403 No such key` from S3

This often means a gateway identity lost its capacity-less layout role, not that the S3 key Secret is wrong.

The `garage.rajsingh.info/tier` selector below targets an operator-managed
label emitted on generated workloads. Treat it as a read-only diagnostic
selector; do not edit the label to change gateway behavior.

```bash
kubectl get garagecluster garage -n storage \
  -o jsonpath='{.status.gatewayNodesNotInLayout}{"\n"}'
kubectl get garagenode -n storage \
  -l garage.rajsingh.info/tier=gateway -o yaml
```

Resolve the named gateway role/layout condition first. Forcing arbitrary layout changes can make the problem worse.

## Federation is unhealthy

Check that:

- every site uses the same RPC Secret bytes;
- every storage and gateway identity has its own routable address;
- remote Admin endpoints resolve and accept the configured tokens;
- `storageRpcEndpointTemplate` and `gatewayRpcEndpointTemplate` match actual ordinals;
- no network policy or firewall blocks reverse RPC;
- only one layout writer is changing topology.

`RemoteClustersHealthy` ignores short blips; `PeerUnreachable` indicates sustained unreachability and needs direct endpoint testing.

## Node-local pool is blocked

Inspect the parent condition and generated nodes:

The `garage.rajsingh.info/cluster` selector below uses an operator-managed
label on generated resources. It is a read-only diagnostic selector, not a
supported way to assign a node to a cluster.

```bash
kubectl get garagecluster garage-mixed -n garage -o yaml
kubectl get garagenode -n garage \
  -l garage.rajsingh.info/cluster=garage-mixed -o wide
kubectl get daemonset,pods -n garage
```

Common reasons are an API server below `1.27`, scheduling-gate capability proof not yet complete, a namespace Pod Security policy that rejects HostPath, overlapping selectors, a HostPath marker missing, a Node selected by two pools, or the shared Garage 256-role limit. Correct the prerequisite and let the operator resume; do not manually activate the DaemonSet Pod.

## A rollout is stuck

Read the exact actor in `status.storageRollout`, including workload UID, prior Pod UID, PVC UIDs, and Garage node ID. Correct only workload conditions such as scheduling, image pull, or volume attachment. Then request a retry with a new nonce:

```bash
kubectl annotate garagecluster garage -n storage \
  garage.rajsingh.info/recover-storage-rollout="$(date +%s)"
```

If the identity or claim evidence is inconsistent, stop and preserve the resources. Manual Pod/PVC deletion can turn a recoverable rollout into an identity replacement.

## Use dangerous recovery annotations carefully

`skip-dead-nodes` and `allow-missing-data` can unblock a layout only when an identity is permanently gone and the data-loss consequences are understood. `purge-blocks` is irreversible. `purge-cluster-layout` is a disruptive factor migration. Read the [operations reference](../reference/operations.md) and record an incident decision before using them.
