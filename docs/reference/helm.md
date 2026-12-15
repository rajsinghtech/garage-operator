# Helm values

The chart is `oci://ghcr.io/rajsinghtech/charts/garage-operator`. The commented [`values.yaml`](https://github.com/rajsinghtech/garage-operator/blob/main/charts/garage-operator/values.yaml) lists every value. This page covers the ones that matter most for a production install.

## Installation and security

| Value | Default | Notes |
| --- | --- | --- |
| `replicaCount` | `1` | Run multiple replicas with leader election enabled |
| `leaderElection.enabled` | `true` | Required for supported layout mutation |
| `leaderElection.unsafeAllowDisabled` | `false` | Explicit acknowledgement for unsupported single-manager mode |
| `webhooks.enabled` | `true` | Required for conversion, node-local pools, managed PVCs, and prepared deletion |
| `webhooks.certManager.enabled` | `true` | Use cert-manager for webhook certificates |
| `crds.install` | `true` | Install CRDs with Helm |
| `crds.keep` | `true` | Keep CRDs on uninstall |
| `rbac.create` | `true` | Set to `false` only if you supply equivalent roles yourself |
| `securityContext` | restrictive | Read-only root filesystem, no privilege escalation, drop all capabilities |

## Images and resources

| Value | Default | Notes |
| --- | --- | --- |
| `image.repository` | `ghcr.io/rajsinghtech/garage-operator` | Operator image |
| `image.tag` | chart `appVersion` | Prefer a release tag or digest |
| `image.digest` | empty | `sha256:` digest takes precedence over tag |
| `defaultGarageImage` | empty | Default for Garage CRs omitting `spec.image` |
| `resources.requests.memory` | `128Mi` | `256Mi` is recommended for stable operation at larger resource counts |
| `clusterDomain` | `cluster.local` | Override for custom Kubernetes DNS domains. Renders as the operator's `--cluster-domain` flag (also settable as the `CLUSTER_DOMAIN` env var for non-Helm installs). See [troubleshooting](../operations/troubleshooting.md#bucketkeytoken-stuck-pending-with-a-clusternotready-condition-mentioning-dns) if bucket/key/token resources stay `Pending` with a DNS error. |
| `extraArgs` | `[]` | Extra arguments for the manager container, rendered after the chart's own |
| `extraEnv` | `[]` | Extra environment variables for the manager container |
| `extraVolumes` | `[]` | Extra volumes for the operator Pod |
| `extraVolumeMounts` | `[]` | Extra volume mounts for the manager container |
| `extraContainers` | `[]` | Extra containers for the operator Pod |

## Scope and COSI

| Value | Default | Notes |
| --- | --- | --- |
| `watchNamespaces` | `[]` | Empty watches all namespaces; populated values make the operator namespace-scoped |
| `watchAnyNamespace` | `false` | Force cluster-wide watching when a list is present |
| `cosi.enabled` | `false` | Enable the optional COSI driver |
| `cosi.driverName` | `garage.rajsingh.info` | Must match COSI classes |
| `cosi.namespace` | release namespace | Shadow `GarageBucket`/`GarageKey` resources |

## Bucket website exposure

| Value | Default | Notes |
| --- | --- | --- |
| `ingress.enabled` | `false` | Renders `--enable-ingress` and the `networking.k8s.io/ingresses` RBAC rules, and watches the Ingresses the operator creates. Required for `GarageBucket.spec.websiteExposure.ingress` and `GarageCluster.spec.admin.webUI.ingress`; without it the bucket reports `WebsiteExposed=False` / `IngressDisabled` and no Ingress is created or touched. |
| `gatewayAPI.enabled` | `false` | Renders `--enable-gateway-api` and the `gateway.networking.k8s.io/httproutes` RBAC rules. Required for `GarageBucket.spec.websiteExposure.gateway` and `GarageCluster.spec.admin.webUI.gateway`; the Gateway API CRDs must already be installed. |

## Cross-cluster replication

| Value | Default | Notes |
| --- | --- | --- |
| `replication.enabled` | `false` | Renders `--enable-replication`, RBAC on `batch/jobs` and on `GarageReplication` status, and starts the `GarageReplication` controller and its Job informer. Without it, `GarageReplication` objects are validated but not reconciled, and admission warns about it. See [Replicate between clusters](../how-to/replication.md). |
| `replication.image` | `""` | rclone image for replication Jobs (`--replication-image`). Empty uses the built-in digest-pinned `docker.io/rclone/rclone` image; set it to a mirror for air-gapped installs. The image must provide `/bin/sh` and `rclone`. |

## Operator metrics

| Value | Default | Notes |
| --- | --- | --- |
| `metrics.enabled` | `true` | Enable authenticated operator metrics |
| `metrics.service.enabled` | `true` | Create the metrics Service |
| `metrics.bindAddress` | `:8443` | Must be a wildcard address |
| `serviceMonitor.enabled` | `false` | Create Prometheus Operator ServiceMonitor |
| `serviceMonitor.namespaceSelector.matchNames` | `[]` | Override namespaces searched for the metrics Service; empty preserves the release namespace |
| `serviceMonitor.selector.matchLabels` | `{}` | Override the metrics Service selector; empty preserves the chart selector |
| `serviceMonitor.jobLabel` / `targetLabels` | empty / `[]` | Set Prometheus job-label and target-label propagation |
| `serviceMonitor.honorLabels` | `false` | Preserve labels from scraped metrics |
| `serviceMonitor.relabelings` / `metricRelabelings` | `[]` / `[]` | Pass target and sample relabeling rules through to the endpoint |
| `podMonitor.enabled` | `false` | Create Prometheus Operator PodMonitor; mutually exclusive with `serviceMonitor.enabled` |
| `podMonitor.namespaceSelector.matchNames` | `[]` | Override namespaces searched for operator Pods; empty preserves the release namespace |
| `podMonitor.selector.matchLabels` | `{}` | Override the operator Pod selector; empty preserves the chart selector |
| `podMonitor.jobLabel` / `targetLabels` | empty / `[]` | Set Prometheus job-label and pod-label propagation |
| `podMonitor.honorLabels` | `false` | Preserve labels from scraped metrics |
| `podMonitor.relabelings` / `metricRelabelings` | `[]` / `[]` | Pass target and sample relabeling rules through to the endpoint |
| `prometheusRules.enabled` | `false` | Create operator/Garage alerting rules from chart templates |
| `grafanaDashboard.enabled` | `false` | Create the bundled Garage dashboard ConfigMap |
| `networkPolicy.enabled` | `false` | Restrict metrics ingress to labeled namespaces |

## Render before install

```bash
helm show values oci://ghcr.io/rajsinghtech/charts/garage-operator \
  --version 0.9.10 > values.yaml
helm template garage-operator \
  oci://ghcr.io/rajsinghtech/charts/garage-operator \
  --version 0.9.10 \
  --namespace garage-operator-system \
  --values values.yaml > rendered.yaml
```

## Values that affect application behavior

`webhooks.failurePolicy` applies to the ordinary webhooks. The webhook that protects managed PVCs always fails closed. `extraObjects` renders extra templated Kubernetes objects, so review it as part of each release. Pod security, tolerations, affinity, topology spread and priority settings affect only the operator Pod. Set Garage Pod scheduling in `GarageCluster` and `GarageNode` specs.

See [installation](../getting-started/installation.md) for namespace scoping and [monitoring](../how-to/monitoring.md) for the chart's monitoring integrations.
