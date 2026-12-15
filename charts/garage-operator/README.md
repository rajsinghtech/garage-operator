# Garage Operator Helm Chart

This chart installs the operator for [Garage](https://garagehq.deuxfleurs.fr/), a self-hosted, distributed S3-compatible object store. The operator manages Garage clusters, buckets and keys as Kubernetes resources. Full documentation is at [rajsinghtech.github.io/garage-operator](https://rajsinghtech.github.io/garage-operator/).

## Prerequisites

- Kubernetes 1.25 or newer. [Node-local pools](../../docs/node-local-pools.md) (`spec.storage.nodeLocalPools`) need 1.27 or newer for Pod scheduling gates, and refuse to start on older or incompatible servers. Clusters that don't use them only need 1.25.
- Helm 3.8 or newer.
- Garage v2.0.0 or newer. The operator uses only the `/v2` Admin API, and v2.6.0 is the tested default. See [Garage version compatibility](../../README.md#garage-version-compatibility).
- cert-manager, which issues the certificates for the admission and conversion webhooks. You can skip it with `webhooks.enabled=false`, but only for local development or simple v1beta2 installs. Without webhooks, node-local pools don't work, prepared storage deletion loses its admission check, and the operator rejects managed persistent claims. `EmptyDir` still works, and you can mount an `existingClaim`, but PVC-backed rollouts and recovery stay blocked until admission is enabled.
- Optionally, the Prometheus Operator, for the ServiceMonitor, PodMonitor and PrometheusRule resources.

> The chart's `appVersion` is the operator's version, not Garage's. The Garage
> version comes from `GarageCluster.spec.image`, `GarageNode.spec.image` or the
> chart-wide `defaultGarageImage` value.

## Install

### From the OCI registry (GHCR)

```bash
# Install the latest version
helm install garage-operator oci://ghcr.io/rajsinghtech/charts/garage-operator \
  --namespace garage-operator-system \
  --create-namespace

# Install a specific version
helm install garage-operator oci://ghcr.io/rajsinghtech/charts/garage-operator \
  --version <chart-version> \
  --namespace garage-operator-system \
  --create-namespace
```

### From a local checkout

```bash
# Clone the repository
git clone https://github.com/rajsinghtech/garage-operator.git
cd garage-operator

# Install from local chart
helm install garage-operator charts/garage-operator \
  --namespace garage-operator-system \
  --create-namespace
```

## Configuration

See [values.yaml](values.yaml) for the full list of configurable parameters.

### Common settings

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicaCount` | Number of operator replicas | `1` |
| `image.repository` | Container image repository | `ghcr.io/rajsinghtech/garage-operator` |
| `image.tag` | Image tag (operator image tag) | `v0.9.10` |
| `image.digest` | Immutable `sha256:` image digest (takes precedence over tag) | `""` |
| `image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `defaultGarageImage` | Default Garage image for GarageCluster/GarageNode resources that omit `spec.image` | `""` |
| `resources.limits.cpu` | CPU limit | `500m` |
| `resources.limits.memory` | Memory limit | `256Mi` |
| `resources.requests.cpu` | CPU request | `10m` |
| `resources.requests.memory` | Memory request | `128Mi` |
| `leaderElection.enabled` | Require one active controller manager through leader election | `true` |
| `leaderElection.unsafeAllowDisabled` | Explicitly acknowledge unsupported single-replica operation without leader election | `false` |
| `logLevel` | Operator log level | `info` |
| `clusterDomain` | Kubernetes cluster domain used for service FQDNs | `cluster.local` |
| `extraArgs` | Extra arguments for the manager container, appended after the chart's own | `[]` |
| `extraEnv` | Extra environment variables for the manager container | `[]` |
| `extraVolumes` | Extra volumes for the operator pod | `[]` |
| `extraVolumeMounts` | Extra volume mounts for the manager container | `[]` |
| `extraContainers` | Extra containers for the operator pod | `[]` |

### CRDs

| Parameter | Description | Default |
|-----------|-------------|---------|
| `crds.install` | Install CRDs with Helm | `true` |
| `crds.keep` | Keep CRDs on chart uninstall | `true` |

### Metrics and monitoring

| Parameter | Description | Default |
|-----------|-------------|---------|
| `metrics.enabled` | Enable metrics endpoint | `true` |
| `metrics.service.enabled` | Create metrics service | `true` |
| `metrics.service.port` | Metrics service port | `8443` |
| `serviceMonitor.enabled` | Create ServiceMonitor for Prometheus | `false` |
| `serviceMonitor.interval` | Scrape interval | `30s` |
| `serviceMonitor.namespaceSelector.matchNames` | Override namespaces searched for the metrics Service; empty preserves the release namespace | `[]` |
| `serviceMonitor.selector.matchLabels` | Override the metrics Service selector; empty preserves the chart selector | `{}` |
| `serviceMonitor.jobLabel` | Service label used as the Prometheus job label | `""` |
| `serviceMonitor.targetLabels` | Service labels copied to scraped targets | `[]` |
| `serviceMonitor.honorLabels` | Preserve labels from scraped metrics | `false` |
| `serviceMonitor.relabelings` | Prometheus target relabelings | `[]` |
| `serviceMonitor.metricRelabelings` | Prometheus metric relabelings | `[]` |
| `podMonitor.enabled` | Create PodMonitor for Prometheus | `false` |
| `podMonitor.namespaceSelector.matchNames` | Override namespaces searched for operator Pods; empty preserves the release namespace | `[]` |
| `podMonitor.selector.matchLabels` | Override the operator Pod selector; empty preserves the chart selector | `{}` |
| `podMonitor.jobLabel` | Pod label used as the Prometheus job label | `""` |
| `podMonitor.targetLabels` | Pod labels copied to scraped targets | `[]` |
| `podMonitor.honorLabels` | Preserve labels from scraped metrics | `false` |
| `podMonitor.relabelings` | Prometheus target relabelings | `[]` |
| `podMonitor.metricRelabelings` | Prometheus metric relabelings | `[]` |
| `podMonitor.authorization` | Secret-backed authorization for the authenticated metrics endpoint (PodMonitors cannot use Prometheus' service account token file) | `{}` |
| `prometheusRules.enabled` | Create PrometheusRule alerting rules | `false` |
| `grafanaDashboard.enabled` | Create the Garage Grafana dashboard ConfigMap | `false` |
| `networkPolicy.enabled` | Create NetworkPolicy for metrics | `false` |

ServiceMonitor and PodMonitor are mutually exclusive. The chart fails to render
if both are enabled because selecting both would scrape each operator Pod twice.
The chart's default ServiceMonitor selector and namespace behavior are preserved
when the corresponding selector overrides are empty.

The operator serves `/metrics` behind Kubernetes authentication and
authorization. The ServiceMonitor authenticates with Prometheus' own service
account token, so bind that account to the `metrics-reader` ClusterRole. A
PodMonitor cannot read that token file; set `podMonitor.authorization` to a
Secret holding a token for an account bound to the same ClusterRole.

By default the endpoint serves a self-signed certificate generated at each
start, so the monitors skip verification. To serve one issued by cert-manager,
mount its Secret, pass `--metrics-cert-path`, and have the monitor verify it:

```yaml
extraArgs:
  - --metrics-cert-path=/tmp/k8s-metrics-server/metrics-certs
extraVolumes:
  - name: metrics-certs
    secret:
      secretName: garage-operator-metrics-cert
extraVolumeMounts:
  - name: metrics-certs
    mountPath: /tmp/k8s-metrics-server/metrics-certs
    readOnly: true
serviceMonitor:
  enabled: true
  tlsConfig:
    insecureSkipVerify: false
    serverName: garage-operator-metrics.garage-operator-system.svc
    ca:
      secret:
        name: garage-operator-metrics-cert
        key: ca.crt
```

`serverName` is the metrics Service (`<fullname>-metrics`) of a release named
`garage-operator` in `garage-operator-system`; the Secret is the `secretName`
of a cert-manager `Certificate` with that name in its `dnsNames`, and a
monitor reads the CA Secret from its own namespace. Set
`insecureSkipVerify: false` explicitly, because Helm merges `tlsConfig` with
the chart default; `podMonitor.tlsConfig` takes the same fields.

### Webhooks

| Parameter | Description | Default |
|-----------|-------------|---------|
| `webhooks.enabled` | Enable admission and conversion webhooks; required for `nodeLocalPools`, managed persistent claims, and admission-protected storage deletion | `true` |
| `webhooks.failurePolicy` | Ordinary webhook failure policy; managed-PVC identity protection always uses `Fail` | `Fail` |
| `webhooks.certManager.enabled` | Use cert-manager for certificates | `true` |

### Bucket website exposure and replication

| Parameter | Description | Default |
|-----------|-------------|---------|
| `ingress.enabled` | Let the operator create Ingresses for bucket websites and the web admin UI. Adds the `--enable-ingress` flag and the Ingress RBAC rules | `false` |
| `gatewayAPI.enabled` | Let the operator create HTTPRoutes for the same purpose. Adds `--enable-gateway-api` and the HTTPRoute RBAC rules. The Gateway API CRDs must already be installed | `false` |
| `replication.enabled` | Run the `GarageReplication` controller. Adds `--enable-replication` and RBAC on `batch/jobs` | `false` |
| `replication.image` | rclone image for replication Jobs; empty uses the built-in digest-pinned image | `""` |

### Namespace scoping and COSI

| Parameter | Description | Default |
|-----------|-------------|---------|
| `watchNamespaces` | Namespaces watched by the operator; empty means all namespaces | `[]` |
| `watchAnyNamespace` | Force cluster-wide watching when `watchNamespaces` is set | `false` |
| `cosi.enabled` | Enable the optional COSI driver | `false` |
| `cosi.driverName` | COSI driver name used by BucketClass/BucketAccessClass | `garage.rajsingh.info` |
| `cosi.namespace` | Namespace for COSI shadow GarageBucket/GarageKey resources; cross-namespace target clusters require a GarageReferenceGrant | release namespace |
| `extraObjects` | Extra templated Kubernetes objects to render with the chart | `[]` |

## Usage

Once the operator is running, create a Garage cluster, a bucket and a key. The operator calls Garage's Admin API with a token that you provide, so create that Secret first (in the namespace where you'll create the cluster):

```bash
kubectl create secret generic garage-admin-token \
  --from-literal=admin-token="$(openssl rand -hex 32)"
```

### Create a Garage cluster

```yaml
apiVersion: garage.rajsingh.info/v1beta2
kind: GarageCluster
metadata:
  name: my-garage
spec:
  zone: us-east-1
  replication:
    factor: 3
  storage:
    replicas: 3
    metadata:
      size: 10Gi
    data:
      size: 100Gi
  gateway:
    replicas: 2
  admin:
    adminTokenSecretRef:
      name: garage-admin-token
      key: admin-token
```

### Create a bucket

```yaml
apiVersion: garage.rajsingh.info/v1beta1
kind: GarageBucket
metadata:
  name: my-bucket
spec:
  clusterRef:
    name: my-garage
```

### Create an access key

```yaml
apiVersion: garage.rajsingh.info/v1beta1
kind: GarageKey
metadata:
  name: my-key
spec:
  clusterRef:
    name: my-garage
  bucketPermissions:
    - bucketRef:
        name: my-bucket
      read: true
      write: true
```

## Upgrading

```bash
helm upgrade garage-operator oci://ghcr.io/rajsinghtech/charts/garage-operator \
  --namespace garage-operator-system
```

## Uninstalling

```bash
helm uninstall garage-operator --namespace garage-operator-system
```

The chart keeps the CRDs when you uninstall. To remove them:

```bash
kubectl delete crds garageclusters.garage.rajsingh.info \
  garagebuckets.garage.rajsingh.info \
  garagekeys.garage.rajsingh.info \
  garagenodes.garage.rajsingh.info \
  garageadmintokens.garage.rajsingh.info \
  garagereferencegrants.garage.rajsingh.info \
  garagereplications.garage.rajsingh.info
```

Deleting a CRD deletes every resource of that kind, so back them up first.

## License

Apache 2.0 - See [LICENSE](../../LICENSE) for details.
