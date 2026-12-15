# trimtab

![Version: 1.17.0](https://img.shields.io/badge/Version-1.17.0-informational?style=flat-square) ![Type: application](https://img.shields.io/badge/Type-application-informational?style=flat-square) ![AppVersion: v1.17.0](https://img.shields.io/badge/AppVersion-v1.17.0-informational?style=flat-square)

Trimtab, the deterministic governance engine for AI agents (tasks, human gates, code graph, MCP), with its Qdrant, hardened by default.

## Requirements

Kubernetes: `>=1.25.0-0`

> [!NOTE]
> This chart is built on the scaffold chart of **[This-Is-Tobi](https://github.com/this-is-tobi)**,
> [`this-is-tobi/helm-charts/template`](https://github.com/this-is-tobi/helm-charts/tree/main/template):
> its helpers, its render-time validation, its hardened defaults and this README layout are his work,
> kept as is so the chart can follow his fixes. Thanks Tobi!
> The Trimtab part is the `server` and `qdrant` components, the `trimtab.*` helpers at the end of
> `templates/_helpers.tpl` and `../test-chart.sh`.

## What it deploys

| Component | Kind | Why |
|-----------|------|-----|
| `server` | StatefulSet, 1 replica, PVC `data` (5Gi) | Trimtab: API, MCP endpoint `/mcp`, web UI, `/metrics`, all on port 7420. SQLite has one writer, so the chart refuses more than one replica. |
| `qdrant` | StatefulSet, PVC `storage` (10Gi) | Vector store of the semantic search. Disable it and set `externalQdrant.url` to use yours. |

Secure by default: `restricted` Pod Security Standard (non-root, read-only root filesystem, no
capability, `RuntimeDefault` seccomp), no ServiceAccount token, NetworkPolicies (Qdrant only reachable
from the Trimtab pods), Qdrant telemetry off, images pinned. The chart **refuses to expose** Trimtab
(Ingress, HTTPRoute, NodePort, LoadBalancer) **without OIDC**: without it Trimtab trusts the role
header of each request.

## Install

```bash
helm install trimtab oci://ghcr.io/cloudtodoor/charts/trimtab -n trimtab --create-namespace
# or from a clone of the repository
helm install trimtab ./deploy/helm/trimtab -n trimtab --create-namespace

kubectl -n trimtab port-forward svc/trimtab-server 7420:7420   # UI http://127.0.0.1:7420/, MCP /mcp
kubectl -n trimtab exec trimtab-server-0 -- trimtab doctor
```

Upgrade with `helm upgrade trimtab <chart> -n trimtab --reset-then-reuse-values` (plain
`--reuse-values` would ignore the new defaults of the chart).

Expose it, once OIDC is set up (Zitadel, Keycloak...):

```yaml
server:
  envCm:
    TRIMTAB_OIDC_ISSUER: "https://auth.example.com"
    TRIMTAB_OIDC_CLIENT_ID: "123456789"
    TRIMTAB_OIDC_AUDIENCE: "123456789"
  ingress:
    enabled: true
    className: nginx
    hosts:
    - name: trimtab.example.com
      paths:
      - path: /
    tls:
    - secretName: trimtab-tls
      hosts:
      - trimtab.example.com
```

Secrets never go in the values: create them yourself (or with the Vault Secrets Operator, see
`extraObjects`), mount them under `/run/secrets` and point the `*_FILE` variables at them:

```yaml
server:
  extraVolumes:
  - name: secrets
    secret:
      secretName: trimtab-secrets      # keys: github-token, ...
  extraVolumeMounts:
  - name: secrets
    mountPath: /run/secrets
    readOnly: true
  envCm:
    TRIMTAB_GITHUB_TOKEN_FILE: /run/secrets/github-token
```

Monitoring: `/metrics` (Prometheus) is served by the `<release>-server-metrics` Service; set
`server.metrics.serviceMonitor.enabled=true` with the Prometheus Operator. `/healthz` drives the probes.

Tests: `./deploy/helm/test-chart.sh` (lint, render of every supported configuration checked with
kubeconform, and the configurations the chart must refuse).

## Values

### General

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| commonLabels | object | `{}` | Add labels to all the deployed resources |
| cronjobs | object | `{}` | Map of CronJobs to create (e.g. periodic archiving, cleanup, reports...). Each key is used as the cronjob name and as its `app.kubernetes.io/component` label. Every entry accepts the same fields as a `jobs` entry (see above, minus `hook`) plus the scheduling fields documented in the commented example below. |
| enabled | bool | `true` | Master switch for the whole chart. When `false`, every template renders nothing - use this to keep a release/namespace registered with a deployment system (e.g. an ArgoCD Application that always gets generated for every app/env combination) without actually deploying any resource into it. Note this does NOT cover subchart dependencies added via `Chart.yaml` (e.g. a bundled database/cache) - those still need their own `enabled: false` alongside this one. |
| extraObjects | object | `{}` | Map of extra specs to dynamically add to this chart. Each key is a unique, arbitrary name for the object (only used so `-f` values files/overrides can add, override or remove a single entry by key instead of the whole list - lists don't merge across values files in Helm). |
| fullnameOverride | string | `""` | String to fully override the default application name. |
| jobs | object | `{}` | Map of Jobs to create (e.g. one-off DB migrations, data seeding, archiving...). Each key is used as the job name and as its `app.kubernetes.io/component` label. Every entry accepts the fields documented in the commented example below. |
| nameOverride | string | `""` | Provide a name in place of the default application name. |

### Global

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| global.env | object | `{}` | Map or array of environment variables to inject into all containers (`valueFrom` supported). |
| global.envCm | object | `{}` | Map of environment variables to inject into a configmap loaded by all containers (`valueFrom` not supported). |
| global.envFrom | list | `[]` | List or map of `configMapRef`/`secretRef` entries to load into every container's `envFrom` (merged with each component's own `envFrom`, global entries first). |
| global.envSecret | object | `{}` | Map of environment variables to inject into a secret loaded by all containers (`valueFrom` not supported). |
| global.httpRoute.annotations | object | `{}` | Additional HTTPRoute annotations. |
| global.httpRoute.enabled | bool | `false` | Whether or not the chart-level HTTPRoute should be enabled. |
| global.httpRoute.hostnames | list | `[]` | Hostnames for the HTTPRoute to match. |
| global.httpRoute.labels | object | `{}` | Additional HTTPRoute labels. |
| global.httpRoute.parentRefs | list | `[]` | Parent references (Gateways) to attach the HTTPRoute to. |
| global.httpRoute.rules | list | `[]` | Routing rules for the HTTPRoute. Required when `enabled` is true, and every `backendRefs` entry must carry a `name`. |
| global.imagePullSecrets | list | `[]` | Image credentials applied to every component in addition to any component-specific `imagePullSecrets`. |
| global.imageRegistry | string | `""` | Global Docker image registry |
| global.ingress.annotations | object | `{}` | Additional ingress annotations. |
| global.ingress.className | string | `""` | Defines which ingress controller will implement the resource. |
| global.ingress.enabled | bool | `false` | Whether or not the chart-level ingress should be enabled. |
| global.ingress.hosts | list | `[]` | Hosts and paths served by the chart-level ingress. Each path's `backend.serviceName` is required (see above); `backend.portNumber` defaults to 80. |
| global.ingress.labels | object | `{}` | Additional ingress labels. |
| global.ingress.tls | list | `[]` | TLS configuration for the chart-level ingress. |

### ExternalQdrant

#### General

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| externalQdrant.url | string | `""` | URL of the external Qdrant (e.g. `http://qdrant.qdrant.svc:6333`). Required when `qdrant.enabled` is false. |

### Gateway

#### General

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| gateway.addresses | list | `[]` | Gateway addresses configuration. |
| gateway.annotations | object | `{}` | Additional gateway annotations. |
| gateway.className | string | `""` | GatewayClass name. Required when creating a Gateway. |
| gateway.create | bool | `false` | Create a Gateway resource. Usually, you reference an existing Gateway managed by the infrastructure team. |
| gateway.labels | object | `{}` | Additional gateway labels. |
| gateway.listeners | list | `[]` | Gateway listeners configuration. |
| gateway.name | string | `""` | Name of the Gateway resource. If not set, uses the release fullname. |

### Qdrant

#### General

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.affinity | object | `{}` | Affinity used for app pod. |
| qdrant.args | list | `[]` | Qdrant container command args. |
| qdrant.automountServiceAccountToken | bool | `false` | Mount the ServiceAccount token into the app pods. Defaults to false so a compromised container holds no API credentials; the API server does not need the token unless the app actually talks to the Kubernetes API. Applied at pod level so it holds even when `serviceAccount.name` points at an SA that automounts. |
| qdrant.command | list | `[]` | Qdrant container command. |
| qdrant.containerPort | int | `6333` | Qdrant container port number. Set to `null`/`0` (and disable `service`/probes) for components that don't listen on any port (e.g. a queue consumer). |
| qdrant.containerPortName | string | `"http"` | Qdrant container port name. |
| qdrant.deploymentType | string | `"StatefulSet"` | Workload kind to deploy the app as. One of "Deployment", "StatefulSet" or "DaemonSet" (validated at render time - an unknown value fails instead of producing a release with no workload). Use the top-level `jobs` / `cronjobs` maps for one-off or scheduled workloads. Some values only apply to certain kinds: `replicaCount`/`autoscaling` and `strategy` are Deployment-only (`autoscaling` also works on a StatefulSet), `volumeClaims`/`extraVolumeClaims` are StatefulSet-only, and `updateStrategy` covers StatefulSet and DaemonSet. |
| qdrant.dnsConfig | object | `{}` | Pod DNS configuration, merged with `dnsPolicy` by the kubelet. |
| qdrant.dnsPolicy | string | `""` (`ClusterFirstWithHostNet` when `hostNetwork` is true) | Pod DNS policy. Left empty, it defaults to `ClusterFirstWithHostNet` when `hostNetwork` is true (otherwise a hostNetwork pod silently stops resolving cluster DNS) and to the Kubernetes default `ClusterFirst` when it isn't. |
| qdrant.enableServiceLinks | bool | `false` | Inject the legacy `{SVC}_SERVICE_HOST`/`_PORT` environment variables for every Service in the namespace. Defaults to false: the variables are rarely used, leak the namespace's topology into every container, and can collide with the app's own configuration. Set to true only for an app that genuinely reads them. |
| qdrant.enabled | bool | `true` | Deploy the bundled Qdrant. |
| qdrant.env | object | `{"QDRANT_INIT_FILE_PATH":"/tmp/.qdrant-initialized","QDRANT__TELEMETRY_DISABLED":"true"}` | Map or array of environment variables to inject into the app container (`valueFrom` supported). |
| qdrant.envCm | object | `{}` | Map of environment variables to inject into a configmap loaded by the app container (`valueFrom` not supported). |
| qdrant.envFrom | list | `[]` | Qdrant container env variables loaded from configmap or secret reference. List or map (merged with `global.envFrom` above, global entries first); see `global.envFrom` for both forms. |
| qdrant.envSecret | object | `{}` | Map of environment variables to inject into a secret loaded by the app container (`valueFrom` not supported). Values placed here are stored in plain text in the values file AND in the Helm release secret, so use it for non-sensitive-but-secret-shaped config only. For real credentials prefer referencing a Secret you manage elsewhere via `envFrom`, or have an operator materialise it (see the `VaultStaticSecret` example under `extraObjects`). |
| qdrant.extraContainers | list | `[]` | Extra containers to add to the app pod as sidecars. |
| qdrant.extraPorts | list | `[{"containerPort":6334,"name":"grpc","protocol":"TCP"}]` | Server extra container ports. |
| qdrant.extraVolumeClaims | list | `[]` | Additional volumeClaims to add, concatenated with `volumeClaims` above at render time. |
| qdrant.extraVolumeMounts | list | `[]` | Additional volumeMounts to add, concatenated with `volumeMounts` above at render time. |
| qdrant.extraVolumes | list | `[]` | Additional volumes to add, concatenated with `volumes` above at render time (e.g. to mount a cert or config from a values override without repeating the chart's own volumes). |
| qdrant.hostAliases | list | `[]` | Host aliases that will be injected at pod-level into /etc/hosts. |
| qdrant.hostNetwork | bool | `false` | Share the host network namespace. Container ports then bind directly on the node, so they must not collide with anything else running there. |
| qdrant.hostPID | bool | `false` | Share the host PID namespace (lets the container see and signal host processes). |
| qdrant.imagePullSecrets | list | `[]` | Image credentials configuration. |
| qdrant.initContainers | list | `[]` | Init containers to add to the app pod. |
| qdrant.nodeSelector | object | `{}` | Default node selector for app. |
| qdrant.podAnnotations | object | `{}` | Annotations for the app deployed pods. |
| qdrant.podLabels | object | `{}` | Labels for the app deployed pods. |
| qdrant.podSecurityContext | object | `{"fsGroup":1000,"fsGroupChangePolicy":"OnRootMismatch","runAsGroup":1000,"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod-level security context. Defaults to a hardened baseline that satisfies the `restricted` Pod Security Standard. Rendered via `toYaml`, so any `PodSecurityContext` field is accepted. Adjust the UID/GID to whatever your image actually ships with - `runAsNonRoot` makes the kubelet refuse to start a container that would run as root, which is the intended failure mode rather than something to switch off. Set to `null` to omit the block entirely. |
| qdrant.priorityClassName | string | `""` | PriorityClass to schedule the pods with (e.g. `system-node-critical` for a node agent that must not be evicted under pressure). |
| qdrant.replicaCount | int | `1` | The number of application controller pods to run. Ignored when `deploymentType` is "DaemonSet" (one pod per node) or when `autoscaling.enabled` is true. |
| qdrant.revisionHistoryLimit | int | `10` | Revision history limit for the app. |
| qdrant.securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"privileged":false,"readOnlyRootFilesystem":true,"runAsGroup":1000,"runAsNonRoot":true,"runAsUser":1000}` | Container-level security context. Defaults to a hardened baseline that satisfies the `restricted` Pod Security Standard: no privilege escalation, no capabilities, immutable root filesystem. Rendered via `toYaml`, so any `SecurityContext` field is accepted. Note `readOnlyRootFilesystem` requires the app to write only to mounted volumes - the default `volumes`/`volumeMounts` below provide an `emptyDir` on /tmp for that reason. Set to `null` to omit the block entirely. |
| qdrant.terminationGracePeriodSeconds | int | `null` (Kubernetes default of 30) | Grace period, in seconds, given to the pod to shut down cleanly before it is killed. |
| qdrant.tolerations | list | `[]` | Default tolerations for app. |
| qdrant.topologySpreadConstraints | list | `[]` | Topology spread constraints used to spread the pods across failure domains. |
| qdrant.updateStrategy | object | `{}` | Update strategy applied when `deploymentType` is "StatefulSet" or "DaemonSet" (ignored for a Deployment, which uses `strategy` above). Rendered verbatim via `toYaml`, so it takes the native `StatefulSetUpdateStrategy`/`DaemonSetUpdateStrategy` shape of the selected kind; left empty, Kubernetes applies its own default (`RollingUpdate` for both). |
| qdrant.volumeClaims | list | `[{"metadata":{"name":"storage"},"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"10Gi"}}}}]` | List of volumeClaims to add, rendered as the StatefulSet's `volumeClaimTemplates`. Requires `deploymentType: "StatefulSet"` - setting it on a Deployment or DaemonSet fails at render time rather than being silently dropped (use `volumes`/`extraVolumes` there instead). |
| qdrant.volumeMounts | list | `[{"mountPath":"/tmp","name":"tmp"},{"mountPath":"/qdrant/snapshots","name":"snapshots"},{"mountPath":"/qdrant/storage","name":"storage"}]` | List of mounts to add (normally used with `volumes` or `volumeClaims`). Prefer this for mounts the chart itself always needs; use `extraVolumeMounts` below for anything you add on top, so overriding one doesn't require repeating the other. Defaults to the `/tmp` mount backing the hardened `readOnlyRootFilesystem` default (see `volumes` above). |
| qdrant.volumes | list | `[{"emptyDir":{"sizeLimit":"256Mi"},"name":"tmp"},{"emptyDir":{"sizeLimit":"1Gi"},"name":"snapshots"}]` | List of volumes to add. Prefer this for volumes the chart itself always needs (e.g. security-hardening `emptyDir`s); use `extraVolumes` below for anything you add on top, so overriding one doesn't require repeating the other. Defaults to a `/tmp` `emptyDir`, which is what makes the default `securityContext.readOnlyRootFilesystem: true` usable - drop it only if you also relax that. Helm replaces lists wholesale rather than merging them, so overriding this key means restating the entries you want to keep. |

#### Autoscaling

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.autoscaling.enabled | bool | `false` | Enable Horizontal Pod Autoscaler for the app. |
| qdrant.autoscaling.maxReplicas | int | `3` | Maximum number of replicas for the app. |
| qdrant.autoscaling.minReplicas | int | `1` | Minimum number of replicas for the app. |
| qdrant.autoscaling.targetCPUUtilizationPercentage | int | `80` | Average CPU utilization percentage for the app. |
| qdrant.autoscaling.targetMemoryUtilizationPercentage | int | `80` | Average memory utilization percentage for the app. |

#### GrpcRoute

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.grpcRoute.annotations | object | `{}` | Additional GRPCRoute annotations. |
| qdrant.grpcRoute.enabled | bool | `false` | Enable a GRPCRoute resource for this service. |
| qdrant.grpcRoute.hostnames | list | `[]` | Hostnames for the GRPCRoute to match. |
| qdrant.grpcRoute.labels | object | `{}` | Additional GRPCRoute labels. |
| qdrant.grpcRoute.parentRefs | list | `[]` | Parent references (Gateways) to attach the GRPCRoute to. |
| qdrant.grpcRoute.rules | list | `[]` | Routing rules for the GRPCRoute. |

#### HttpRoute

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.httpRoute.annotations | object | `{}` | Additional HTTPRoute annotations. |
| qdrant.httpRoute.enabled | bool | `false` | Enable an HTTPRoute resource for this service. |
| qdrant.httpRoute.hostnames | list | `[]` | Hostnames for the HTTPRoute to match. |
| qdrant.httpRoute.labels | object | `{}` | Additional HTTPRoute labels. |
| qdrant.httpRoute.parentRefs | list | `[]` | Parent references (Gateways) to attach the HTTPRoute to. |
| qdrant.httpRoute.rules | list | `[]` | Routing rules for the HTTPRoute. |

#### Image

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.image.digest | string | `"sha256:0a1e0b01002a7d5d4f5f4d8a6e04ab2df7ae42f796ff1483e2dfc4b8c2aa0dc3"` | Image digest (`sha256:...`). When set it takes precedence over `tag`, pinning the exact image content so the same release can never resolve to a different build - preferred over a mutable tag for anything you deploy to production. |
| qdrant.image.pullPolicy | string | `"IfNotPresent"` | Image pull policy for the app. |
| qdrant.image.registry | string | `"docker.io"` | Registry to use for the app. |
| qdrant.image.repository | string | `"qdrant/qdrant"` | Repository to use for the app. |
| qdrant.image.tag | string | `"v1.20.3-unprivileged"` | Tag to use for the app. Overrides the image tag whose default is the chart appVersion. |

#### Ingress

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.ingress.annotations | object | `{}` | Additional ingress annotations. |
| qdrant.ingress.className | string | `""` | Defines which ingress controller will implement the resource. |
| qdrant.ingress.enabled | bool | `false` | Whether or not ingress should be enabled. |
| qdrant.ingress.hosts[0].name | string | `"qdrant.local"` | Name of the host record. |
| qdrant.ingress.hosts[0].paths | list | `[{"backend":{"portNumber":null,"serviceName":""},"path":"/","pathType":"Prefix"}]` | Paths of the host record to manage routing (avoids repeating the same host for multiple paths/backends). |
| qdrant.ingress.hosts[0].paths[0].backend.portNumber | string | `nil` | Port used by the backend service linked to the path (leave null to use the app service port). |
| qdrant.ingress.hosts[0].paths[0].backend.serviceName | string | `""` | Name of the backend service linked to the path (leave empty to use the app service). |
| qdrant.ingress.hosts[0].paths[0].path | string | `"/"` | Path of the host record to manage routing. |
| qdrant.ingress.hosts[0].paths[0].pathType | string | `"Prefix"` | Path type of the host record. |
| qdrant.ingress.labels | object | `{}` | Additional ingress labels. |
| qdrant.ingress.tls | list | `[]` | Enable TLS configuration. |

#### Metrics

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.metrics.enabled | bool | `false` | Deploy metrics service. |
| qdrant.metrics.service.annotations | object | `{}` | Metrics service annotations. |
| qdrant.metrics.service.labels | object | `{}` | Metrics service labels. |
| qdrant.metrics.service.port | int | `6333` | Metrics service port. |
| qdrant.metrics.service.portName | string | `"metrics"` | Metrics service port name. |
| qdrant.metrics.service.targetPort | int | `6333` | Metrics service target port. |
| qdrant.metrics.service.type | string | `"ClusterIP"` | Type of metrics service to create. |
| qdrant.metrics.serviceMonitor.annotations | object | `{}` | Prometheus ServiceMonitor annotations. |
| qdrant.metrics.serviceMonitor.enabled | bool | `false` | Enable a prometheus ServiceMonitor. |
| qdrant.metrics.serviceMonitor.endpoints[0].basicAuth.password | string | `""` | The secret in the service monitor namespace that contains the password for authentication. |
| qdrant.metrics.serviceMonitor.endpoints[0].basicAuth.username | string | `""` | The secret in the service monitor namespace that contains the username for authentication. |
| qdrant.metrics.serviceMonitor.endpoints[0].bearerTokenSecret.key | string | `""` | Secret key to mount to read bearer token for scraping targets. The secret needs to be in the same namespace as the service monitor and accessible by the Prometheus Operator. |
| qdrant.metrics.serviceMonitor.endpoints[0].bearerTokenSecret.name | string | `""` | Secret name to mount to read bearer token for scraping targets. The secret needs to be in the same namespace as the service monitor and accessible by the Prometheus Operator. |
| qdrant.metrics.serviceMonitor.endpoints[0].honorLabels | bool | `false` | When true, honorLabels preserves the metric’s labels when they collide with the target’s labels. |
| qdrant.metrics.serviceMonitor.endpoints[0].interval | string | `"30s"` | Prometheus ServiceMonitor interval. |
| qdrant.metrics.serviceMonitor.endpoints[0].metricRelabelings | list | `[]` | Prometheus MetricRelabelConfigs to apply to samples before ingestion. |
| qdrant.metrics.serviceMonitor.endpoints[0].path | string | `"/metrics"` | Path used by the Prometheus ServiceMonitor to scrape metrics. |
| qdrant.metrics.serviceMonitor.endpoints[0].relabelings | list | `[]` | Prometheus RelabelConfigs to apply to samples before scraping. |
| qdrant.metrics.serviceMonitor.endpoints[0].scheme | string | `""` | Prometheus ServiceMonitor scheme. |
| qdrant.metrics.serviceMonitor.endpoints[0].scrapeTimeout | string | `"10s"` | Prometheus ServiceMonitor scrapeTimeout. If empty, Prometheus uses the global scrape timeout unless it is less than the target's scrape interval value in which the latter is used. |
| qdrant.metrics.serviceMonitor.endpoints[0].selector | object | `{}` | Prometheus ServiceMonitor selector. |
| qdrant.metrics.serviceMonitor.endpoints[0].tlsConfig | object | `{}` | Prometheus ServiceMonitor tlsConfig. |
| qdrant.metrics.serviceMonitor.labels | object | `{}` | Prometheus ServiceMonitor labels. |

#### NetworkPolicy

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.networkPolicy.annotations | object | `{}` | Annotations to be added to the app NetworkPolicy. |
| qdrant.networkPolicy.create | bool | `true` | Create NetworkPolicy object for the app. The policy always selects this component's pods only (via its selector labels), never the whole namespace. |
| qdrant.networkPolicy.egress | list | `[]` | Egress rules for the NetworkPolicy object. |
| qdrant.networkPolicy.ingress | list | `[{"from":[{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"{{ .Release.Name }}","app.kubernetes.io/name":"{{ include \"helper.componentFullname\" (dict \"root\" . \"componentName\" \"server\") }}"}}}],"ports":[{"port":6333,"protocol":"TCP"},{"port":6334,"protocol":"TCP"}]}]` | Ingress rules for the NetworkPolicy object. Only the Trimtab server pods of this release reach Qdrant (rules go through `tpl`). |
| qdrant.networkPolicy.labels | object | `{}` | Labels to be added to the app NetworkPolicy. |
| qdrant.networkPolicy.policyTypes | list | `["Ingress"]` | Policy types used in the NetworkPolicy object. |

#### Pdb

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.pdb.annotations | object | `{}` | Annotations to be added to app pdb. |
| qdrant.pdb.enabled | bool | `false` | Deploy a PodDisruptionBudget for the app |
| qdrant.pdb.labels | object | `{}` | Labels to be added to app pdb. |
| qdrant.pdb.maxUnavailable | string | `""` | Number of pods that are unavailable after eviction as number or percentage (eg.: 50%). Has higher precedence over `qdrant.pdb.minAvailable`. |
| qdrant.pdb.minAvailable | string | `""` | Number of pods that are available after eviction as number or percentage (eg.: 50%). One of `minAvailable` / `maxUnavailable` must be set when `pdb.enabled` is true - a budget of 0 is the same as having no budget at all, so leaving both empty fails at render time. |

#### Probes

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.probes.livenessProbe.failureThreshold | int | `3` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| qdrant.probes.livenessProbe.httpGet.path | string | `"/livez"` | Qdrant container healthcheck endpoint (livenessProbe is defined using `toYaml` so it is possible to override it completely). |
| qdrant.probes.livenessProbe.httpGet.port | int | `6333` | Port to use for healthcheck (defaults to container port). |
| qdrant.probes.livenessProbe.initialDelaySeconds | int | `30` | Number of seconds after the container has started before probe is initiated. |
| qdrant.probes.livenessProbe.periodSeconds | int | `30` | How often (in seconds) to perform the probe. |
| qdrant.probes.livenessProbe.successThreshold | int | `1` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| qdrant.probes.livenessProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |
| qdrant.probes.readinessProbe.failureThreshold | int | `2` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| qdrant.probes.readinessProbe.httpGet.path | string | `"/readyz"` | Qdrant container healthcheck endpoint (readinessProbe is defined using `toYaml` so it is possible to override it completely). |
| qdrant.probes.readinessProbe.httpGet.port | int | `6333` | Port to use for healthcheck (defaults to container port). |
| qdrant.probes.readinessProbe.initialDelaySeconds | int | `10` | Number of seconds after the container has started before probe is initiated. |
| qdrant.probes.readinessProbe.periodSeconds | int | `10` | How often (in seconds) to perform the probe. |
| qdrant.probes.readinessProbe.successThreshold | int | `2` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| qdrant.probes.readinessProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |
| qdrant.probes.startupProbe.failureThreshold | int | `10` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| qdrant.probes.startupProbe.httpGet.path | string | `"/livez"` | Qdrant container healthcheck endpoint (startupProbe is defined using `toYaml` so it is possible to override it completely). |
| qdrant.probes.startupProbe.httpGet.port | int | `6333` | Port to use for healthcheck (defaults to container port). |
| qdrant.probes.startupProbe.initialDelaySeconds | int | `0` | Number of seconds after the container has started before probe is initiated. |
| qdrant.probes.startupProbe.periodSeconds | int | `10` | How often (in seconds) to perform the probe. |
| qdrant.probes.startupProbe.successThreshold | int | `1` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| qdrant.probes.startupProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |

#### Resources

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.resources.limits.cpu | string | `"500m"` | CPU limit for the app. |
| qdrant.resources.limits.memory | string | `"2Gi"` | Memory limit for the app. |
| qdrant.resources.requests.cpu | string | `"100m"` | CPU request for the app. |
| qdrant.resources.requests.memory | string | `"256Mi"` | Memory request for the app. |

#### Service

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.service.enabled | bool | `true` | Whether or not to create a Service for the app. Set to `false` for components that don't accept traffic (e.g. a queue consumer with no `containerPort`). |
| qdrant.service.extraPorts | list | `[{"name":"grpc","port":6334,"protocol":"TCP","targetPort":"grpc"}]` | Extra service ports. |
| qdrant.service.nodePort | int | `null` (allocated by Kubernetes) | Port used when type is `NodePort` to expose the service on the given node port. Left empty, Kubernetes allocates one from the configured node-port range, which avoids two releases of this chart colliding on the same hardcoded port. |
| qdrant.service.port | int | `6333` | Port used by the service. |
| qdrant.service.portName | string | `"http"` | Port name used by the service. |
| qdrant.service.protocol | string | `"TCP"` | Protocol used by the service. |
| qdrant.service.type | string | `"ClusterIP"` | Type of service to create for the app. |

#### ServiceAccount

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.serviceAccount.annotations | object | `{}` | Annotations applied to created service account. |
| qdrant.serviceAccount.automountServiceAccountToken | bool | `false` | Should the service account access token be automount in the pod. |
| qdrant.serviceAccount.clusterRole.create | bool | `false` | Should the clusterRole be created. |
| qdrant.serviceAccount.clusterRole.rules | list | `[]` | ClusterRole rules associated with the service account. |
| qdrant.serviceAccount.create | bool | `false` | Create a service account. |
| qdrant.serviceAccount.enabled | bool | `false` | Enable the service account. |
| qdrant.serviceAccount.name | string | `""` | Service account name. |
| qdrant.serviceAccount.role.create | bool | `false` | Should the role be created. |
| qdrant.serviceAccount.role.rules | list | `[]` | Role rules associated with the service account. |

#### Strategy

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| qdrant.strategy.rollingUpdate.maxSurge | int | `1` | The maximum number of pods that can be scheduled above the desired number of pods. |
| qdrant.strategy.rollingUpdate.maxUnavailable | int | `1` | The maximum number of pods that can be unavailable during the update process. |
| qdrant.strategy.type | string | `"RollingUpdate"` | Strategy type used to replace old Pods by new ones, can be `Recreate` or `RollingUpdate`. Only applied when `deploymentType` is "Deployment". |

### Server

#### General

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.affinity | object | `{}` | Affinity used for app pod. |
| server.args | list | `[]` | Server container command args. |
| server.automountServiceAccountToken | bool | `false` | Mount the ServiceAccount token into the app pods. Defaults to false so a compromised container holds no API credentials; the API server does not need the token unless the app actually talks to the Kubernetes API. Applied at pod level so it holds even when `serviceAccount.name` points at an SA that automounts. |
| server.command | list | `[]` | Server container command. |
| server.containerPort | int | `7420` | Server container port number. Set to `null`/`0` (and disable `service`/probes) for components that don't listen on any port (e.g. a queue consumer). |
| server.containerPortName | string | `"http"` | Server container port name. |
| server.deploymentType | string | `"StatefulSet"` | Workload kind to deploy the app as. One of "Deployment", "StatefulSet" or "DaemonSet" (validated at render time - an unknown value fails instead of producing a release with no workload). Use the top-level `jobs` / `cronjobs` maps for one-off or scheduled workloads. Some values only apply to certain kinds: `replicaCount`/`autoscaling` and `strategy` are Deployment-only (`autoscaling` also works on a StatefulSet), `volumeClaims`/`extraVolumeClaims` are StatefulSet-only, and `updateStrategy` covers StatefulSet and DaemonSet. |
| server.dnsConfig | object | `{}` | Pod DNS configuration, merged with `dnsPolicy` by the kubelet. |
| server.dnsPolicy | string | `""` (`ClusterFirstWithHostNet` when `hostNetwork` is true) | Pod DNS policy. Left empty, it defaults to `ClusterFirstWithHostNet` when `hostNetwork` is true (otherwise a hostNetwork pod silently stops resolving cluster DNS) and to the Kubernetes default `ClusterFirst` when it isn't. |
| server.enableServiceLinks | bool | `false` | Inject the legacy `{SVC}_SERVICE_HOST`/`_PORT` environment variables for every Service in the namespace. Defaults to false: the variables are rarely used, leak the namespace's topology into every container, and can collide with the app's own configuration. Set to true only for an app that genuinely reads them. |
| server.env | object | `{}` | Map or array of environment variables to inject into the app container (`valueFrom` supported). |
| server.envCm | object | `{"RUST_LOG":"trimtab=info","TRIMTAB_EDITION":"personal","TRIMTAB_LLM_MODE":"off","TRIMTAB_QDRANT_URL":"{{ include \"trimtab.qdrantUrl\" . }}"}` | Map of environment variables to inject into a configmap loaded by the app container (`valueFrom` not supported). |
| server.envFrom | list | `[]` | Server container env variables loaded from configmap or secret reference. List or map (merged with `global.envFrom` above, global entries first); see `global.envFrom` for both forms. |
| server.envSecret | object | `{}` | Map of environment variables to inject into a secret loaded by the app container (`valueFrom` not supported). Values placed here are stored in plain text in the values file AND in the Helm release secret, so use it for non-sensitive-but-secret-shaped config only. For real credentials prefer referencing a Secret you manage elsewhere via `envFrom`, or have an operator materialise it (see the `VaultStaticSecret` example under `extraObjects`). |
| server.extraContainers | list | `[]` | Extra containers to add to the app pod as sidecars. |
| server.extraPorts | list | `[]` | Server extra container ports. |
| server.extraVolumeClaims | list | `[]` | Additional volumeClaims to add, concatenated with `volumeClaims` above at render time. |
| server.extraVolumeMounts | list | `[]` | Additional volumeMounts to add, concatenated with `volumeMounts` above at render time. |
| server.extraVolumes | list | `[]` | Additional volumes to add, concatenated with `volumes` above at render time (e.g. to mount a cert or config from a values override without repeating the chart's own volumes). |
| server.hostAliases | list | `[]` | Host aliases that will be injected at pod-level into /etc/hosts. |
| server.hostNetwork | bool | `false` | Share the host network namespace. Container ports then bind directly on the node, so they must not collide with anything else running there. |
| server.hostPID | bool | `false` | Share the host PID namespace (lets the container see and signal host processes). |
| server.imagePullSecrets | list | `[]` | Image credentials configuration. |
| server.initContainers | list | `[]` | Init containers to add to the app pod. |
| server.nodeSelector | object | `{}` | Default node selector for app. |
| server.podAnnotations | object | `{}` | Annotations for the app deployed pods. |
| server.podLabels | object | `{}` | Labels for the app deployed pods. |
| server.podSecurityContext | object | `{"fsGroup":10001,"fsGroupChangePolicy":"OnRootMismatch","runAsGroup":10001,"runAsNonRoot":true,"runAsUser":10001,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod-level security context. Defaults to a hardened baseline that satisfies the `restricted` Pod Security Standard. Rendered via `toYaml`, so any `PodSecurityContext` field is accepted. Adjust the UID/GID to whatever your image actually ships with - `runAsNonRoot` makes the kubelet refuse to start a container that would run as root, which is the intended failure mode rather than something to switch off. Set to `null` to omit the block entirely. |
| server.priorityClassName | string | `""` | PriorityClass to schedule the pods with (e.g. `system-node-critical` for a node agent that must not be evicted under pressure). |
| server.replicaCount | int | `1` | The number of application controller pods to run. Ignored when `deploymentType` is "DaemonSet" (one pod per node) or when `autoscaling.enabled` is true. Keep it at 1: SQLite has a single writer. |
| server.revisionHistoryLimit | int | `10` | Revision history limit for the app. |
| server.securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"privileged":false,"readOnlyRootFilesystem":true,"runAsGroup":10001,"runAsNonRoot":true,"runAsUser":10001}` | Container-level security context. Defaults to a hardened baseline that satisfies the `restricted` Pod Security Standard: no privilege escalation, no capabilities, immutable root filesystem. Rendered via `toYaml`, so any `SecurityContext` field is accepted. Note `readOnlyRootFilesystem` requires the app to write only to mounted volumes - the default `volumes`/`volumeMounts` below provide an `emptyDir` on /tmp for that reason. Set to `null` to omit the block entirely. |
| server.terminationGracePeriodSeconds | int | `null` (Kubernetes default of 30) | Grace period, in seconds, given to the pod to shut down cleanly before it is killed. |
| server.tolerations | list | `[]` | Default tolerations for app. |
| server.topologySpreadConstraints | list | `[]` | Topology spread constraints used to spread the pods across failure domains. |
| server.updateStrategy | object | `{}` | Update strategy applied when `deploymentType` is "StatefulSet" or "DaemonSet" (ignored for a Deployment, which uses `strategy` above). Rendered verbatim via `toYaml`, so it takes the native `StatefulSetUpdateStrategy`/`DaemonSetUpdateStrategy` shape of the selected kind; left empty, Kubernetes applies its own default (`RollingUpdate` for both). |
| server.volumeClaims | list | `[{"metadata":{"name":"data"},"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"5Gi"}}}}]` | List of volumeClaims to add, rendered as the StatefulSet's `volumeClaimTemplates`. Requires `deploymentType: "StatefulSet"` - setting it on a Deployment or DaemonSet fails at render time rather than being silently dropped (use `volumes`/`extraVolumes` there instead). |
| server.volumeMounts | list | `[{"mountPath":"/tmp","name":"tmp"},{"mountPath":"/tmp/trimtab-work","name":"work"},{"mountPath":"/home/trimtab","name":"home"},{"mountPath":"/vault","name":"vault","readOnly":true},{"mountPath":"/data","name":"data"},{"mountPath":"/design","name":"data","subPath":"design"},{"mountPath":"/models","name":"data","subPath":"models"}]` | List of mounts to add (normally used with `volumes` or `volumeClaims`). Prefer this for mounts the chart itself always needs; use `extraVolumeMounts` below for anything you add on top, so overriding one doesn't require repeating the other. Defaults to the `/tmp` mount backing the hardened `readOnlyRootFilesystem` default (see `volumes` above). |
| server.volumes | list | `[{"emptyDir":{"sizeLimit":"256Mi"},"name":"tmp"},{"emptyDir":{"sizeLimit":"4Gi"},"name":"work"},{"emptyDir":{"sizeLimit":"64Mi"},"name":"home"},{"emptyDir":{"sizeLimit":"16Mi"},"name":"vault"}]` | List of volumes to add. Prefer this for volumes the chart itself always needs (e.g. security-hardening `emptyDir`s); use `extraVolumes` below for anything you add on top, so overriding one doesn't require repeating the other. Defaults to a `/tmp` `emptyDir`, which is what makes the default `securityContext.readOnlyRootFilesystem: true` usable - drop it only if you also relax that. Helm replaces lists wholesale rather than merging them, so overriding this key means restating the entries you want to keep. |

#### Autoscaling

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.autoscaling.enabled | bool | `false` | Enable Horizontal Pod Autoscaler for the app. |
| server.autoscaling.maxReplicas | int | `3` | Maximum number of replicas for the app. |
| server.autoscaling.minReplicas | int | `1` | Minimum number of replicas for the app. |
| server.autoscaling.targetCPUUtilizationPercentage | int | `80` | Average CPU utilization percentage for the app. |
| server.autoscaling.targetMemoryUtilizationPercentage | int | `80` | Average memory utilization percentage for the app. |

#### Exposure

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.exposure.allowWithoutOidc | bool | `false` | Allow `server.ingress` / `server.httpRoute` without `TRIMTAB_OIDC_ISSUER`. Without OIDC Trimtab trusts the `X-Trimtab-Role` header, so anyone reaching the route could act as a human and approve what only a human may approve. Leave false unless the route is protected by something else (VPN, authenticating proxy). |

#### GrpcRoute

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.grpcRoute.annotations | object | `{}` | Additional GRPCRoute annotations. |
| server.grpcRoute.enabled | bool | `false` | Enable a GRPCRoute resource for this service. |
| server.grpcRoute.hostnames | list | `[]` | Hostnames for the GRPCRoute to match. |
| server.grpcRoute.labels | object | `{}` | Additional GRPCRoute labels. |
| server.grpcRoute.parentRefs | list | `[]` | Parent references (Gateways) to attach the GRPCRoute to. |
| server.grpcRoute.rules | list | `[]` | Routing rules for the GRPCRoute. |

#### HttpRoute

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.httpRoute.annotations | object | `{}` | Additional HTTPRoute annotations. |
| server.httpRoute.enabled | bool | `false` | Enable an HTTPRoute resource for this service. |
| server.httpRoute.hostnames | list | `[]` | Hostnames for the HTTPRoute to match. |
| server.httpRoute.labels | object | `{}` | Additional HTTPRoute labels. |
| server.httpRoute.parentRefs | list | `[]` | Parent references (Gateways) to attach the HTTPRoute to. |
| server.httpRoute.rules | list | `[]` | Routing rules for the HTTPRoute. |

#### Image

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.image.digest | string | `""` | Image digest (`sha256:...`). When set it takes precedence over `tag`, pinning the exact image content so the same release can never resolve to a different build - preferred over a mutable tag for anything you deploy to production. |
| server.image.pullPolicy | string | `"IfNotPresent"` | Image pull policy for the app. |
| server.image.registry | string | `"ghcr.io"` | Registry to use for the app. |
| server.image.repository | string | `"cloudtodoor/trimtab-community"` | Repository to use for the app. |
| server.image.tag | string | `""` | Tag to use for the app. Overrides the image tag whose default is the chart appVersion. |

#### Ingress

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.ingress.annotations | object | `{}` | Additional ingress annotations. |
| server.ingress.className | string | `""` | Defines which ingress controller will implement the resource. |
| server.ingress.enabled | bool | `false` | Whether or not ingress should be enabled. |
| server.ingress.hosts[0].name | string | `"trimtab.local"` | Name of the host record. |
| server.ingress.hosts[0].paths | list | `[{"backend":{"portNumber":null,"serviceName":""},"path":"/","pathType":"Prefix"}]` | Paths of the host record to manage routing (avoids repeating the same host for multiple paths/backends). |
| server.ingress.hosts[0].paths[0].backend.portNumber | string | `nil` | Port used by the backend service linked to the path (leave null to use the app service port). |
| server.ingress.hosts[0].paths[0].backend.serviceName | string | `""` | Name of the backend service linked to the path (leave empty to use the app service). |
| server.ingress.hosts[0].paths[0].path | string | `"/"` | Path of the host record to manage routing. |
| server.ingress.hosts[0].paths[0].pathType | string | `"Prefix"` | Path type of the host record. |
| server.ingress.labels | object | `{}` | Additional ingress labels. |
| server.ingress.tls | list | `[]` | Enable TLS configuration. |

#### Metrics

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.metrics.enabled | bool | `true` | Deploy metrics service (Trimtab serves /metrics on its main port). |
| server.metrics.service.annotations | object | `{}` | Metrics service annotations. |
| server.metrics.service.labels | object | `{}` | Metrics service labels. |
| server.metrics.service.port | int | `7420` | Metrics service port. |
| server.metrics.service.portName | string | `"metrics"` | Metrics service port name. |
| server.metrics.service.targetPort | int | `7420` | Metrics service target port. |
| server.metrics.service.type | string | `"ClusterIP"` | Type of metrics service to create. |
| server.metrics.serviceMonitor.annotations | object | `{}` | Prometheus ServiceMonitor annotations. |
| server.metrics.serviceMonitor.enabled | bool | `false` | Enable a prometheus ServiceMonitor. |
| server.metrics.serviceMonitor.endpoints[0].basicAuth.password | string | `""` | The secret in the service monitor namespace that contains the password for authentication. |
| server.metrics.serviceMonitor.endpoints[0].basicAuth.username | string | `""` | The secret in the service monitor namespace that contains the username for authentication. |
| server.metrics.serviceMonitor.endpoints[0].bearerTokenSecret.key | string | `""` | Secret key to mount to read bearer token for scraping targets. The secret needs to be in the same namespace as the service monitor and accessible by the Prometheus Operator. |
| server.metrics.serviceMonitor.endpoints[0].bearerTokenSecret.name | string | `""` | Secret name to mount to read bearer token for scraping targets. The secret needs to be in the same namespace as the service monitor and accessible by the Prometheus Operator. |
| server.metrics.serviceMonitor.endpoints[0].honorLabels | bool | `false` | When true, honorLabels preserves the metric’s labels when they collide with the target’s labels. |
| server.metrics.serviceMonitor.endpoints[0].interval | string | `"30s"` | Prometheus ServiceMonitor interval. |
| server.metrics.serviceMonitor.endpoints[0].metricRelabelings | list | `[]` | Prometheus MetricRelabelConfigs to apply to samples before ingestion. |
| server.metrics.serviceMonitor.endpoints[0].path | string | `"/metrics"` | Path used by the Prometheus ServiceMonitor to scrape metrics. |
| server.metrics.serviceMonitor.endpoints[0].relabelings | list | `[]` | Prometheus RelabelConfigs to apply to samples before scraping. |
| server.metrics.serviceMonitor.endpoints[0].scheme | string | `""` | Prometheus ServiceMonitor scheme. |
| server.metrics.serviceMonitor.endpoints[0].scrapeTimeout | string | `"10s"` | Prometheus ServiceMonitor scrapeTimeout. If empty, Prometheus uses the global scrape timeout unless it is less than the target's scrape interval value in which the latter is used. |
| server.metrics.serviceMonitor.endpoints[0].selector | object | `{}` | Prometheus ServiceMonitor selector. |
| server.metrics.serviceMonitor.endpoints[0].tlsConfig | object | `{}` | Prometheus ServiceMonitor tlsConfig. |
| server.metrics.serviceMonitor.labels | object | `{}` | Prometheus ServiceMonitor labels. |

#### NetworkPolicy

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.networkPolicy.annotations | object | `{}` | Annotations to be added to the app NetworkPolicy. |
| server.networkPolicy.create | bool | `true` | Create NetworkPolicy object for the app. The policy always selects this component's pods only (via its selector labels), never the whole namespace. |
| server.networkPolicy.egress | list | `[]` | Egress rules for the NetworkPolicy object. |
| server.networkPolicy.ingress | list | `[{"ports":[{"port":7420,"protocol":"TCP"}]}]` | Ingress rules for the NetworkPolicy object. Only the Trimtab port is reachable; narrow `from` to your ingress controller's namespace. |
| server.networkPolicy.labels | object | `{}` | Labels to be added to the app NetworkPolicy. |
| server.networkPolicy.policyTypes | list | `["Ingress"]` | Policy types used in the NetworkPolicy object. |

#### Pdb

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.pdb.annotations | object | `{}` | Annotations to be added to app pdb. |
| server.pdb.enabled | bool | `false` | Deploy a PodDisruptionBudget for the app |
| server.pdb.labels | object | `{}` | Labels to be added to app pdb. |
| server.pdb.maxUnavailable | string | `""` | Number of pods that are unavailable after eviction as number or percentage (eg.: 50%). Has higher precedence over `server.pdb.minAvailable`. |
| server.pdb.minAvailable | string | `""` | Number of pods that are available after eviction as number or percentage (eg.: 50%). One of `minAvailable` / `maxUnavailable` must be set when `pdb.enabled` is true - a budget of 0 is the same as having no budget at all, so leaving both empty fails at render time. |

#### Probes

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.probes.livenessProbe.failureThreshold | int | `3` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| server.probes.livenessProbe.httpGet.path | string | `"/healthz"` | Server container healthcheck endpoint (livenessProbe is defined using `toYaml` so it is possible to override it completely). |
| server.probes.livenessProbe.httpGet.port | int | `7420` | Port to use for healthcheck (defaults to container port). |
| server.probes.livenessProbe.initialDelaySeconds | int | `30` | Number of seconds after the container has started before probe is initiated. |
| server.probes.livenessProbe.periodSeconds | int | `30` | How often (in seconds) to perform the probe. |
| server.probes.livenessProbe.successThreshold | int | `1` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| server.probes.livenessProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |
| server.probes.readinessProbe.failureThreshold | int | `2` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| server.probes.readinessProbe.httpGet.path | string | `"/healthz"` | Server container healthcheck endpoint (readinessProbe is defined using `toYaml` so it is possible to override it completely). |
| server.probes.readinessProbe.httpGet.port | int | `7420` | Port to use for healthcheck (defaults to container port). |
| server.probes.readinessProbe.initialDelaySeconds | int | `10` | Number of seconds after the container has started before probe is initiated. |
| server.probes.readinessProbe.periodSeconds | int | `10` | How often (in seconds) to perform the probe. |
| server.probes.readinessProbe.successThreshold | int | `2` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| server.probes.readinessProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |
| server.probes.startupProbe.failureThreshold | int | `10` | Minimum consecutive failures for the probe to be considered failed after having succeeded. |
| server.probes.startupProbe.httpGet.path | string | `"/healthz"` | Server container healthcheck endpoint (startupProbe is defined using `toYaml` so it is possible to override it completely). |
| server.probes.startupProbe.httpGet.port | int | `7420` | Port to use for healthcheck (defaults to container port). |
| server.probes.startupProbe.initialDelaySeconds | int | `0` | Number of seconds after the container has started before probe is initiated. |
| server.probes.startupProbe.periodSeconds | int | `10` | How often (in seconds) to perform the probe. |
| server.probes.startupProbe.successThreshold | int | `1` | Minimum consecutive successes for the probe to be considered successful after having failed. |
| server.probes.startupProbe.timeoutSeconds | int | `5` | Number of seconds after which the probe times out. |

#### Resources

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.resources.limits.cpu | string | `"2"` | CPU limit for the app (a reindex is CPU-bound). |
| server.resources.limits.memory | string | `"2Gi"` | Memory limit for the app. |
| server.resources.requests.cpu | string | `"100m"` | CPU request for the app. |
| server.resources.requests.memory | string | `"256Mi"` | Memory request for the app. |

#### Service

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.service.enabled | bool | `true` | Whether or not to create a Service for the app. Set to `false` for components that don't accept traffic (e.g. a queue consumer with no `containerPort`). |
| server.service.extraPorts | list | `[]` | Extra service ports. |
| server.service.nodePort | int | `null` (allocated by Kubernetes) | Port used when type is `NodePort` to expose the service on the given node port. Left empty, Kubernetes allocates one from the configured node-port range, which avoids two releases of this chart colliding on the same hardcoded port. |
| server.service.port | int | `7420` | Port used by the service. |
| server.service.portName | string | `"http"` | Port name used by the service. |
| server.service.protocol | string | `"TCP"` | Protocol used by the service. |
| server.service.type | string | `"ClusterIP"` | Type of service to create for the app. |

#### ServiceAccount

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.serviceAccount.annotations | object | `{}` | Annotations applied to created service account. |
| server.serviceAccount.automountServiceAccountToken | bool | `false` | Should the service account access token be automount in the pod. |
| server.serviceAccount.clusterRole.create | bool | `false` | Should the clusterRole be created. |
| server.serviceAccount.clusterRole.rules | list | `[]` | ClusterRole rules associated with the service account. |
| server.serviceAccount.create | bool | `false` | Create a service account. |
| server.serviceAccount.enabled | bool | `false` | Enable the service account. |
| server.serviceAccount.name | string | `""` | Service account name. |
| server.serviceAccount.role.create | bool | `false` | Should the role be created. |
| server.serviceAccount.role.rules | list | `[]` | Role rules associated with the service account. |

#### Strategy

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| server.strategy.rollingUpdate.maxSurge | int | `1` | The maximum number of pods that can be scheduled above the desired number of pods. |
| server.strategy.rollingUpdate.maxUnavailable | int | `1` | The maximum number of pods that can be unavailable during the update process. |
| server.strategy.type | string | `"RollingUpdate"` | Strategy type used to replace old Pods by new ones, can be `Recreate` or `RollingUpdate`. Only applied when `deploymentType` is "Deployment". |

## Maintainers

| Name | Email | Url |
| ---- | ------ | --- |
| ThibautChoppy |  | <https://github.com/ThibautChoppy> |

## Sources

**Homepage:** <https://github.com/CloudToDoor/Trimtab-Community>

**Source code:**

* <https://github.com/CloudToDoor/Trimtab-Community>
* <https://github.com/this-is-tobi/helm-charts/tree/main/template>

----------------------------------------------
Autogenerated from chart metadata using [helm-docs v1.14.2](https://github.com/norwoodj/helm-docs/releases/v1.14.2)
