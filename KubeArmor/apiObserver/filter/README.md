# filter — Event Filtering and Deduplication

This package implements multi-layer filtering for the API Observer pipeline, determining which captured HTTP/gRPC events are emitted to consumers and which are silently dropped.

## Architecture

```mermaid
flowchart TD
    EV["CorrelatedTrace"] --> LB["IsLoopbackTraffic\n(127.x ↔ 127.x)"]
    LB -->|pass| NR["isNonRoutable\n(multicast, link-local)"]
    NR -->|pass| HP["IsHealthProbe\n(/healthz, kube-probe UA)"]
    HP -->|pass| SR["ShouldTraceRequest\n(path/UA exclusions)"]
    SR -->|pass| IT["IsInfrastructureTraffic\n(SPIRE, Envoy xDS)"]
    IT -->|pass| DD["IsDuplicate\n(100ms dedup window)"]
    DD -->|pass| EMIT["Emit pb.APIEvent"]

    LB -->|drop| DROP["Silent Drop"]
    NR -->|drop| DROP
    HP -->|drop| DROP
    IT -->|drop| DROP
    DD -->|drop| DROP
```

## Filter Layers

### 1. Loopback & Non-Routable Traffic (`IsLoopbackTraffic` / `isNonRoutable`)

Drops traffic involving non-routable addresses that are never valid API endpoints:
- Link-local: `169.254.0.0/16`
- Multicast: `224.0.0.0/4` (224.x – 239.x)
- Broadcast: `255.255.255.255`

Unresolved addresses (`""`, `0.0.0.0`, `::`) and loopback (`127.0.0.0/8`) are passed through by `IsLoopbackTraffic` (plaintext loopback is filtered separately in the packet dissector; TLS loopback is allowed to support `kubectl port-forward`).

### 2. Health Probe Detection (`IsHealthProbe`)

Suppresses Kubernetes liveness, readiness, and startup probes by matching:
- **URL prefix**: `/healthz`, `/readyz`, `/livez`, `/health`
- **User-Agent substring**: `kube-probe/`, `GoogleHC/` (checked on both `user-agent` and `User-Agent`)

Paths such as `/metrics`, `/ping`, `/debug`, and `/healthcheck` are **not** filtered by default.

### 3. Request-Level Filtering (`ShouldTraceRequest`)

Currently pass-all. Planned: configurable path and User-Agent exclusions (e.g., `/metrics`, Prometheus scrape).

### 4. Infrastructure Traffic (`IsInfrastructureTraffic`)

Drops known control-plane gRPC services based on `:authority` header and gRPC service name prefixes:

| Prefix | Service |
|--------|---------|
| `spire.api.server.` | SPIRE server APIs |
| `spire.api.agent.` | SPIRE agent APIs |
| `spire.plugin.` | SPIRE plugin interfaces |
| `envoy.service.discovery.` | Envoy xDS (ADS, CDS, LDS) |
| `envoy.service.ext_proc.` | Envoy external processing |
| `spire-server`, `spire-agent` | SPIRE authority patterns |
| `agents-operator.agents.svc.` | KubeArmor agents operator |
| `kubearmor-controller-webhook-service.agents.svc.` | KubeArmor controller webhook |

Additional blocked authorities can be configured via `apiBlockedAuthorities` in the KubeArmor ConfigMap / `KubeArmorConfig`.

### 5. Namespace Filtering (`apiAllowNamespaces` / `apiBlockNamespaces`)

Mutually exclusive allowlist or blocklist enforced both in-kernel (`ns_cgroup_map` for `cgroup_skb` plaintext and TLS uprobes) and in userspace after pod/service namespace enrichment (covering cross-namespace traffic).

### 6. Deduplication (`DedupCache`)

Time-based deduplication with a 100ms window. Key construction:

```
{clientIP}:{ephemeralPort}|{method}|{path}|{status}
```

The client is identified by the higher port number (ephemeral port), which remains constant regardless of whether the event is observed from the pod-IP or service-VIP side. This deduplicates pod-vs-service observations without losing unique requests.

The `DedupCache` runs a background cleanup goroutine (10-second tick) to evict expired entries. It exposes a `Stop()` method for clean shutdown.

### 7. Port Exclusion (BPF-Level)

Kernel-side port filtering via `port_exclusion_map` on the `cgroup_skb` plaintext path — excluded traffic never reaches userspace. See [configurable-port-filter.md](../docs/configurable-port-filter.md).

## Configuration

| Parameter | Source | Default | Description |
|-----------|--------|---------|-------------|
| Untracked namespaces | ConfigMap `untrackedNs` | `kube-system, kubearmor` | Namespaces untracked by KubeArmor policy enforcement (`ShouldTraceConnection` is not currently wired into API Observer) |
| Namespace allowlist / blocklist | Flag / `KubeArmorConfig` `apiAllowNamespaces`, `apiBlockNamespaces` | (none) | Mutually exclusive K8s namespace allowlist or blocklist for API Observer |
| Blocked authorities | ConfigMap / `KubeArmorConfig` `apiBlockedAuthorities` | (none) | Additional `:authority` prefixes to filter |
| Dedup TTL | Hardcoded | 100ms | Deduplication window |
| Port exclusions | ConfigMap / `KubeArmorConfig` `apiExcludedPorts` | (none) | BPF-level plaintext port filter |

## Limitations

- **Dedup window**: The 100ms window may collapse repeated identical requests on the same keep-alive connection within 100ms.
- **Health probe detection**: Pattern-based; only `/healthz`, `/readyz`, `/livez`, `/health` and `kube-probe/` / `GoogleHC/` are matched.
