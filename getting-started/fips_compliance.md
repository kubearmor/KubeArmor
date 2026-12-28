# FIPS 140-3 Strict Mode Compliance

KubeArmor supports **FIPS 140-3 Strict Mode** compliance for regulated environments (such as FedRAMP, DoD, financial, and healthcare workloads) across its core microservices.

In FIPS 140-3 strict mode, KubeArmor restricts all cryptographic operations to **NIST CMVP-validated** algorithms and modules, runs mandatory power-on self-tests (Known-Answer Tests / integrity checks) at startup, and **hard-fails** on any attempt to negotiate or execute non-approved cryptographic primitives (zero silent fallback).

---

## Architecture & How It Works
KubeArmor achieves end-to-end FIPS 140-3 strict enforcement at two layers:

1. **Application / Go Runtime Layer (Go Native FIPS 140-3 Module):**
   - KubeArmor UBI images are built with `GOFIPS140=v1.0.0`, compiling against Go's CMVP-validated **Go Cryptographic Module (`v1.0.0`)** with no CGO dependency required.
   - Strict mode is enforced at runtime via `GODEBUG=fips140=only`, ensuring any attempt to use non-FIPS algorithms (e.g., MD5, RC4, ChaCha20-Poly1305, X25519, TLS < 1.2, or weak keys) is immediately rejected.
   - All KubeArmor gRPC mTLS endpoints and Controller webhook/metrics servers explicitly enforce **`MinVersion: TLS 1.2`** and FIPS-approved cipher suites and elliptic curves (AES-GCM, P-256 / P-384).
   - Certificate generation in KubeArmor and KubeArmor Operator uses FIPS-approved RSA (>= 2048-bit / 4096-bit) keys, SHA-256 X.509 signatures, and SHA-512 hashing, with support for both PKCS#1 and PKCS#8 RSA CA keys.
2. **Container OS Layer:**
   - UBI-based images (`redhat/ubi10-minimal`, `redhat/ubi10-micro`) or FIPS-curated base images ensure OS utilities, CA bundles, and system OpenSSL libraries align with FIPS policies.

> **Note (OpenSSL-backed Go toolchains):** If your compliance policy specifically mandates delegating Go cryptography to the container OS's OpenSSL FIPS provider instead of Go's native Cryptographic Module, you can alternatively build KubeArmor using a FIPS-patched OpenSSL Go toolchain with `CGO_ENABLED=1` and a matching glibc FIPS runtime base image.

---

## Component Coverage

| Component | Dockerfile Target | FIPS 140-3 Strict Mode | Cryptographic Operations |
| :--- | :--- | :--- | :--- |
| **`kubearmor`** | `Dockerfile` (`kubearmor-ubi`) | Supported (`GOFIPS140=v1.0.0`, `GODEBUG=fips140=only`) | gRPC mTLS (TLS 1.2+), RSA-2048 dynamic cert signing, K8s API HTTPS |
| **`kubearmor-operator`** | `pkg/KubeArmorOperator/Dockerfile` (`operator-ubi`) | Supported (`GOFIPS140=v1.0.0`, `GODEBUG=fips140=only`) | RSA-2048/4096 PKI generation, SHA-512 hashing, K8s API HTTPS |
| **`kubearmor-controller`** | `pkg/KubeArmorController/Dockerfile` (`controller-ubi`) | Supported (`GOFIPS140=v1.0.0`, `GODEBUG=fips140=only`) | Admission webhook HTTPS (`:9443`, TLS 1.2+), metrics HTTPS, K8s API HTTPS |
| **`kubearmor-snitch`** | `pkg/KubeArmorOperator/Dockerfile` (`snitch-ubi`) | Supported (`GOFIPS140=v1.0.0`, `GODEBUG=fips140=only`) | K8s API HTTPS (`client-go`) |
| **`kubearmor-init`** | `Dockerfile.init` (`kubearmor-init-ubi`) | N/A (eBPF compiler container) | Compiles eBPF objects (`clang`/`llvm`/`bpftool`); no runtime app crypto |
| **`kubearmor-relay-server`** | Companion repo ([kubearmor-relay-server](https://github.com/kubearmor/kubearmor-relay-server)) | Build with same `GOFIPS140=v1.0.0` + `GODEBUG=fips140=only` | gRPC mTLS client/server, optional Elasticsearch TLS |

---

## Building FIPS 140-3 Strict Mode Images

The UBI targets in KubeArmor's Dockerfiles build with `GOFIPS140=v1.0.0` and set `ENV GODEBUG=fips140=only` by default.

> **Optional compile-time lock-in:** `ENV GODEBUG=fips140=only` enforces strict mode at container runtime. If you want to prevent runtime environment overrides from relaxing strict mode, add `godebug fips140=only` to the module's `go.mod` (or `//go:debug fips140=only` in `main.go`) before building.

---

## Deploying with FIPS Strict Mode and mTLS

For full FIPS compliance of data-in-transit, deploy the FIPS-enabled UBI images via `kubearmor-operator` and enable mTLS (`tls.enable: true`) in `KubeArmorConfig`:

```bash
helm upgrade --install kubearmor-operator ./deployments/helm/KubeArmorOperator \
  -n kubearmor --create-namespace \
  --set kubearmorOperator.image.repository=docker.io/kubearmor/kubearmor-operator-ubi \
  --set kubearmorOperator.image.tag=latest \
  --set 'kubearmorOperator.env[0].name=RELATED_IMAGE_KUBEARMOR_SNITCH' \
  --set 'kubearmorOperator.env[0].value=docker.io/kubearmor/kubearmor-snitch-ubi:fips'
```

Apply a `KubeArmorConfig` with TLS enabled:

```yaml
apiVersion: operator.kubearmor.com/v1
kind: KubeArmorConfig
metadata:
  name: kubearmorconfig-fips
  namespace: kubearmor
spec:
  tls:
    enable: true
  kubearmorImage:
    image: docker.io/kubearmor/kubearmor-ubi:fips
    imagePullPolicy: Always
  kubearmorInitImage:
    image: docker.io/kubearmor/kubearmor-init-ubi:fips
    imagePullPolicy: Always
  kubearmorControllerImage:
    image: docker.io/kubearmor/kubearmor-controller-ubi:fips
    imagePullPolicy: Always
  kubearmorRelayImage:
    image: docker.io/kubearmor/kubearmor-relay-server:fips
    imagePullPolicy: Always
```

---

## Validating and Proving FIPS 140-3 Compliance

Auditors and security teams can independently verify FIPS 140-3 strict-mode compliance using the following 5 checks:

### 1. Binary Build Provenance (`go version -m`)
Verify that the compiled ELF binaries embed Go's validated FIPS 140-3 Cryptographic Module:

```bash
cid=$(docker create docker.io/kubearmor/kubearmor-ubi:fips)
docker cp "$cid:/KubeArmor/kubearmor" /tmp/kubearmor && docker rm "$cid"
go version -m /tmp/kubearmor | grep -E 'go1\.|GOFIPS140|fips140|CGO_ENABLED'
```

Expected output:
```text
/tmp/kubearmor: go1.26.12
    build   -tags=fips140v1.0
    build   DefaultGODEBUG=fips140=on
    build   CGO_ENABLED=0
    build   GOFIPS140=v1.0.0-c2097c7c
```

### 2. Container Image Environment (`docker inspect`)
Confirm `GODEBUG=fips140=only` is configured in the container image:

```bash
docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' docker.io/kubearmor/kubearmor-ubi:fips | grep GODEBUG
# Expected: GODEBUG=fips140=only
```

If using a FIPS-curated OS base image, also verify the OS OpenSSL FIPS provider:
```bash
docker run --rm --entrypoint openssl docker.io/kubearmor/kubearmor-ubi:fips list -providers
```

### 3. Runtime Power-On Self-Test & Enforcement Logs
Every KubeArmor Go component logs its live `crypto/fips140` status at startup (which reports `enforced=true` only after FIPS 140-3 power-on self-tests pass in strict mode):

```bash
kubectl logs -n kubearmor -l kubearmor-app=kubearmor -c kubearmor | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-operator | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-controller | grep FIPS-140
kubectl logs -n kubearmor -l kubearmor-app=kubearmor-snitch | grep FIPS-140
```

Expected output:
```text
FIPS-140: enabled=true, enforced=true, version=v1.0.0
```

### 4. Negative & Positive Wire-Level TLS Verification
Confirm that non-FIPS protocols, ciphers, and elliptic curves are actively rejected while FIPS-approved suites succeed against KubeArmor's mTLS port (`:32767`) or Controller's webhook port (`:9443`):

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

### 5. Static Symbol & Compliance Scanning
For compliance evidence packages (e.g., RapidFort, Red Hat `check-payload`, or FedRAMP audits), pair the outputs above with:
- `go tool nm <binary> | grep crypto/internal/fips140` confirming the compiled FIPS module symbols.
- `go list -deps ./... | grep x/crypto` to document any non-cryptographic helper subpackages (such as ASN.1 `cryptobyte`) pulled in via transitive Kubernetes/gRPC dependencies.
- Full end-to-end functional verification via KubeArmor's Ginkgo suite (`tests/k8s_env`) with `GODEBUG=fips140=only` active.
