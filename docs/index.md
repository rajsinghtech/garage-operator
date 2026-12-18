<div class="hero" markdown>

# Garage Kubernetes Operator

This operator runs [Garage](https://garagehq.deuxfleurs.fr/), a self-hosted, distributed S3-compatible object store, on Kubernetes. It creates and updates the cluster, manages the Garage layout, and provisions buckets and S3 keys from Kubernetes resources. It also sequences risky changes like scale-down, node replacement and upgrades, so they don't lose data.

[Install the operator](getting-started/installation.md){ .md-button .md-button--primary }
[Start with a cluster](getting-started/quickstart.md){ .md-button }

</div>

<div class="feature-grid" markdown>

<div class="feature-card" markdown>

### Storage that keeps its identity

PVC-backed pods, manual `GarageNode` resources and node-local HostPath pools each keep their Garage node identity. The operator updates the layout before it moves or removes anything.

</div>

<div class="feature-card" markdown>

### Gateways next to your clients

Run gateways alongside storage, at the edge, or as a management handle for an existing Garage deployment.

</div>

<div class="feature-card" markdown>

### Buckets and keys as resources

Declare buckets, S3 keys, admin tokens, aliases, quotas, lifecycle rules and websites. COSI is optional.

</div>

<div class="feature-card" markdown>

### Checks and visibility

Admission webhooks reject unsafe edits. Status conditions and Prometheus metrics show what the operator is waiting on.

</div>

</div>

## Find the right page

| You need to… | Start here |
| --- | --- |
| Install a released chart | [Installation](getting-started/installation.md) |
| Create your first Garage cluster and bucket | [Quickstart](getting-started/quickstart.md) |
| Decide between storage, unified, edge, manual, or management-handle shapes | [Choose a topology](getting-started/topologies.md) |
| Understand which resource owns a Garage identity | [Storage identity and layout](concepts/storage-and-layout.md) |
| Add buckets, keys, aliases, or tokens | [Buckets and credentials](how-to/buckets-and-credentials.md) |
| Operate node-local disks | [Node-local pools](node-local-pools.md) |
| Remove or replace storage safely | [Maintenance and recovery](operations/maintenance-and-recovery.md) |
| Restore Auto PVCs from a group snapshot | [GitOps volume restore](operations/maintenance-and-recovery.md#gitops-volume-restore-auto-group) |
| Look up a field, annotation, condition, or value | [Reference](reference/custom-resources.md) |

## Support boundary

The current release line is `v0.10.x`. The operator needs Garage `v2.0.0` or newer, because it uses Garage's `/v2` Admin API. When you don't set an image, you get the digest-pinned Garage `v2.6.0` that CI tests. Check the [compatibility matrix](reference/compatibility.md) before choosing a different one.

Kubernetes `1.25` or newer works for ordinary clusters. Node-local pools need `1.27` or newer, a cluster-scoped operator install, admission and conversion webhooks, leader election, and a workload namespace that allows the HostPath volumes they use.

!!! note "Upgrading from v0.9.x"
    `v0.10.0` stops serving `GarageCluster` `v1beta1`, renames `spec.storage.layoutPolicy` to `spec.storage.defaultGroupLayoutPolicy` (the old name stays as a deprecated alias), adds an optional `spec.role`, and removes fields that never had an effect. Running clusters keep running; only manifests that still use the old API or fields need edits. See [Upgrading from v0.9.x to v0.10.0](https://github.com/rajsinghtech/garage-operator/blob/main/MIGRATION.md#upgrading-from-v09x-to-v0100).

## Project links

- [GitHub repository](https://github.com/rajsinghtech/garage-operator)
- [Releases and install manifests](https://github.com/rajsinghtech/garage-operator/releases)
- [Garage documentation](https://garagehq.deuxfleurs.fr/)
- [Contributing guide](https://github.com/rajsinghtech/garage-operator/blob/main/CONTRIBUTING.md)
