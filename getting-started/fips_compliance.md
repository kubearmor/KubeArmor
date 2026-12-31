# FIPS 140-3 Strict Mode Compliance

KubeArmor supports **FIPS 140-3 Strict Mode** compliance for regulated environments (such as FedRAMP, DoD, financial, and healthcare workloads) across its core microservices.

In FIPS 140-3 strict mode, KubeArmor restricts all cryptographic operations to **NIST CMVP-validated** algorithms and modules, runs mandatory power-on self-tests (Known-Answer Tests / integrity checks) at startup, and **hard-fails** on any attempt to negotiate or execute non-approved cryptographic primitives (zero silent fallback).

---

## Architecture
KubeArmor achieves end-to-end FIPS 140-3 strict enforcement at two layers:

1. **Application / Go Runtime Layer (Go Native FIPS 140-3 Module):**
   - All KubeArmor images (both standard and UBI), Makefile builds, and `karmor` CLI binaries are built with `GOFIPS140=v1.0.0`, compiling against Go's CMVP-validated **Go Cryptographic Module (`v1.0.0`)** with no CGO dependency required.
   - Strict mode (`fips140=only`) is **enabled by default** via `//go:debug fips140=only` (`DefaultGODEBUG=fips140=only`) and `ENV GODEBUG=fips140=only` in container images.
   - FIPS mode can be **disabled at deployment or runtime** via Helm (`--set fips.enabled=false`), the `KubeArmorConfig` Operator CRD (`spec.enableFips: false`), `karmor install --fips=false`, or `GODEBUG=fips140=off`.
   - For regulated builds that must disallow runtime overrides, opt-in compile-time lock-in is available via `-tags=fipsstrict` (`--build-arg GOFLAGS=-tags=fipsstrict`), which adds a startup guard (`fips140.Enforced()`) that aborts initialization if FIPS strict mode is relaxed.
   - Any attempt to use non-FIPS algorithms (e.g., MD5, RC4, ChaCha20-Poly1305, X25519, TLS < 1.2, or weak keys) is immediately rejected when FIPS mode is active.
   - All KubeArmor gRPC mTLS endpoints and Controller webhook/metrics servers explicitly enforce **`MinVersion: TLS 1.2`** and FIPS-approved cipher suites and elliptic curves (AES-GCM, P-256 / P-384).
   - Certificate generation in KubeArmor and KubeArmor Operator uses FIPS-approved RSA (>= 2048-bit / 4096-bit) keys, SHA-256 X.509 signatures, and SHA-512 hashing, with support for both PKCS#1 and PKCS#8 RSA CA keys.
2. **Container OS Layer:**
   - UBI-based images (`redhat/ubi10-minimal`, `redhat/ubi10-micro`) or FIPS-curated base images ensure OS utilities, CA bundles, and system OpenSSL libraries align with FIPS policies.

---

## Building FIPS 140-3 Strict Mode Images

All targets (standard and UBI) in KubeArmor's Dockerfiles and Makefiles build with `GOFIPS140=v1.0.0` and compile `//go:debug fips140=only` (`DefaultGODEBUG=fips140=only`) directly into every binary, while setting `ENV GODEBUG=fips140=only` in container images.

> **Optional compile-time lock-in:** By default, FIPS 140-3 strict mode is active on startup and can be disabled via Helm, `KubeArmorConfig`, `karmor install --fips=false`, or `GODEBUG=fips140=off`. To build locked images that refuse to start if FIPS is weakened or disabled, pass `--build-arg GOFLAGS=-tags=fipsstrict` (or `go build -tags=fipsstrict`). To compile without the FIPS module entirely, pass `--build-arg GOFIPS140=off` (or `GOFIPS140=off make`).

---

## Disabling FIPS Mode

FIPS 140-3 strict mode is enabled **by default**. If you need to disable it (for example, when connecting to legacy non-FIPS endpoints):

- **Helm (`KubeArmor` chart):**
  ```bash
  helm upgrade --install kubearmor ./deployments/helm/KubeArmor -n kubearmor --set fips.enabled=false
  ```
- **Helm (`KubeArmorOperator` chart):**
  ```bash
  helm upgrade --install kubearmor-operator ./deployments/helm/KubeArmorOperator -n kubearmor --set fips.enabled=false
  ```
- **KubeArmorOperator CRD (`KubeArmorConfig`):**
  ```yaml
  apiVersion: operator.kubearmor.com/v1
  kind: KubeArmorConfig
  metadata:
    name: kubearmorconfig-default
    namespace: kubearmor
  spec:
    enableFips: false
  ```
  Setting `spec.enableFips: false` injects `GODEBUG=fips140=off` across all operator-managed workloads (`kubearmor`, `kubearmor-controller`, `kubearmor-relay`, and `kubearmor-snitch`). Omitting `enableFips` or setting it to `true` keeps FIPS strict mode active.
- **`karmor` CLI:**
  ```bash
  # Deploy KubeArmor with FIPS disabled (Operator, legacy, Docker, or systemd)
  karmor install --fips=false

  # Run the karmor CLI itself with FIPS disabled
  GODEBUG=fips140=off karmor version
  ```
- **Direct runtime / systemd / Docker:** Set `GODEBUG=fips140=off` in the container environment or systemd unit.

---

## Deploying with FIPS Strict Mode and mTLS

Both **FIPS 140-3 Strict Mode** (`enableFips: true` / `fips.enabled: true`) and **mTLS** (`tls.enable: true` / `tls.enabled: true`) are enabled **by default** across KubeArmor Helm charts and `KubeArmorOperator`. 

---

## Runtime Power-On Self-Test & Enforcement Logs
Every KubeArmor Go component logs its live `crypto/fips140` status at startup (which reports `enforced=true` only after FIPS 140-3 power-on self-tests pass in strict mode):

```bash
kubectl logs -n kubearmor -l kubearmor-app=kubearmor -c kubearmor | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-operator | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-controller | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-snitch | grep FIPS-140
```

You shoudl see something below log:
```text
FIPS-140: enabled=true, enforced=true, version=v1.0.0
```

## Negative & Positive Wire-Level TLS Verification Confirm that non-FIPS protocols, ciphers, and elliptic curves are actively rejected while FIPS-approved suites succeed against KubeArmor's mTLS port (`:32767`) or Controller's webhook port (`:9443`):

```bash
# Non-FIPS ChaCha20-Poly1305 -> MUST BE REJECTED (handshake failure)
echo | openssl s_client -connect <node-ip>:32767 -tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305

# Non-FIPS X25519 key exchange -> MUST BE REJECTED (handshake failure)
echo | openssl s_client -connect <node-ip>:32767 -tls1_3 -groups X25519

# Legacy TLS 1.1 -> MUST BE REJECTED
echo | openssl s_client -connect <node-ip>:32767 -tls1_1

# FIPS-approved TLS 1.3 + AES-128-GCM + P-256 -> MUST SUCCEED
echo | openssl s_client -connect <node-ip>:32767 -tls1_3 \
  -ciphersuites TLS_AES_128_GCM_SHA256 -groups P-256
```
