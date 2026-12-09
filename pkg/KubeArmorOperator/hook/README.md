# KubeArmor for Kata Containers & Confidential Containers

KubeArmor protects Kata Containers and Confidential Containers (CoCo) workloads by running as a sidecar inside each Kata microVM alongside a lightweight guest OCI hook binary.

---

## 1. Overview & Architecture

On standard Kubernetes nodes, KubeArmor runs as a host DaemonSet and observes container syscalls through the shared host Linux kernel. In **Kata Containers**, each Pod runs inside a hardware-isolated microVM with its own **guest Linux kernel**—syscalls executed by workload containers never reach the host kernel, and host UNIX sockets cannot cross the microVM boundary.

To enforce policies inside the guest kernel, KubeArmor uses a **sidecar + guest OCI hook** architecture:

1. **Automatic Sidecar Injection:** `kubearmor-controller`'s `/mutate-pods` webhook injects `kubearmor-init`, the `kubearmor` sidecar, `hostPID: true`, the `kubearmor.io/kata-sidecar: "true"` label, and the required BPF/kernel mounts into matching Kata/CoCo Pods.
2. **Guest OCI Hooks (`prestart` and `poststop`):** `kata-agent` invokes the KubeArmor OCI hook inside the microVM whenever a container starts or stops. In Kata mode, the hook tracks active workload containers (skipping pause sandboxes and the `kubearmor` sidecar) and atomically writes their metadata (`ContainerID`, `ContainerName`, `EndPointName`, `NamespaceName`, `PidNS`, `MntNS`) into the `kubearmor` sidecar's rootfs at `/opt/kubearmor_hook_output.json`.
3. **In-Guest Enforcement:** The `kubearmor` sidecar watches `/opt/kubearmor_hook_output.json`, updates its eBPF maps with each container's `PidNS`/`MntNS`, and enforces `KubeArmorPolicy` rules directly inside the guest kernel.

```text
+------------------------------------------------------------------------------+
| Host Node                                                                    |
|                                                                              |
|  +------------------------------------------------------------------------+  |
|  | Kata MicroVM (Guest Kernel with BPF-LSM + BTF)                         |  |
|  |                                                                        |  |
|  |  +------------+   prestart/poststop   +-----------------------------+  |  |
|  |  | kata-agent | --------------------> | Guest OCI Hook binary       |  |  |
|  |  +------------+                       +--------------+--------------+  |  |
|  |                                                      |                 |  |
|  |                             atomic write             v                 |  |
|  |                        /opt/kubearmor_hook_output.json                 |  |
|  |                                                      |                 |  |
|  |  +-------------------+   fsnotify                    v                 |  |
|  |  | Workload          |                +-----------------------------+  |  |
|  |  | Container (nginx) | <-- enforced --| kubearmor sidecar           |  |  |
|  |  +-------------------+   via guest    | (-useOCIHooks=true,         |  |  |
|  |                          BPF-LSM      |  -useKataHooks=true,        |  |  |
|  |                                       |  -hookFilePath=...)         |  |  |
|  |                                       +--------------+--------------+  |  |
|  +------------------------------------------------------|-----------------+  |
|                                                         | gRPC (:32767)      |
+---------------------------------------------------------|--------------------+
                                                          v
                                          +-------------------------------+
                                          | kubearmor-relay               |
                                          | (discovers pods labeled       |
                                          |  kubearmor.io/kata-sidecar)   |
                                          +-------------------------------+
```

---

## 2. Supported Enforcers

* **BPF-LSM (`bpf`)** is the supported enforcer for Kata Containers and Confidential Containers. It requires a Kata guest kernel compiled with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`, with `bpf` active in the LSM chain.
* **AppArmor** and **SELinux** are not supported inside Kata guest kernels.
* If the guest kernel lacks BPF-LSM, KubeArmor falls back to **eBPF Monitor** (visibility/telemetry only, without blocking enforcement).

---

## 3. Prerequisites: Prepare the Kata Guest Kernel & OCI Hook

### Step 1: Build the Guest OCI Hook Binary

Build a static Linux binary from `pkg/KubeArmorOperator/` so it runs inside minimal Kata guest rootfs/`initrd` images without glibc dependencies:

```bash
cd pkg/KubeArmorOperator
CGO_ENABLED=0 GOOS=linux go build -o hook/hook ./hook
```

### Step 2: Configure a BPF-LSM Kata Guest Kernel

Ensure the Kata guest kernel has the following options enabled:

```kconfig
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_LSM=y
CONFIG_DEBUG_INFO_BTF=y
```

Enable `bpf` in the kernel LSM list via either:
* Kernel config: `CONFIG_LSM="lockdown,yama,integrity,bpf"`
* Boot parameter (`kernel_params`): `lsm=lockdown,yama,integrity,bpf`

### Step 3: Bundle the OCI Hook into the Kata Guest Image or `initrd`

Install the compiled `hook` binary under **both** `prestart/` and `poststop/` inside your configured `guest_hook_path` (the same binary handles both lifecycle events based on OCI state). Choose the method matching your Kata version:

* **Kata 4.4.0 and later (Recommended):** Use the **`initrd` method** (`kata-containers-initrd.img`), because Kata 4.4.0+ ships the default guest disk image (`kata-containers.img`) as read-only compressed EROFS instead of ext4, causing `kpartx` + `mount` + `mkdir` to fail.
* **Kata earlier than 4.4.0:** Either the **`initrd` method** or the **ext4 rootfs disk image (`kata-containers.img`) method** works.

* **Compressed `initrd` (`kata-containers-initrd.img`) — Kata 4.4.0+ and `< 4.4.0`:**

  ```bash
  mkdir -p /tmp/kata-initrd && cd /tmp/kata-initrd
  gzip -dc /opt/kata/share/kata-containers/kata-containers-initrd.img | cpio -idmv
  mkdir -p usr/share/oci/hooks/prestart usr/share/oci/hooks/poststop
  cp /path/to/KubeArmor/pkg/KubeArmorOperator/hook/hook usr/share/oci/hooks/prestart/hook
  cp /path/to/KubeArmor/pkg/KubeArmorOperator/hook/hook usr/share/oci/hooks/poststop/hook
  chmod +x usr/share/oci/hooks/prestart/hook usr/share/oci/hooks/poststop/hook
  find . | cpio -o -H newc | gzip -9 | sudo tee /opt/kata/share/kata-containers/kata-containers-initrd-kubearmor.img >/dev/null
  ```

* **Rootfs disk image (`kata-containers.img`) — Kata `< 4.4.0` (ext4) only:**

  ```bash
  sudo kpartx -av /opt/kata/share/kata-containers/kata-containers.img
  sudo mount /dev/mapper/loop0p1 /mnt
  sudo mkdir -p /mnt/usr/share/oci/hooks/prestart /mnt/usr/share/oci/hooks/poststop
  sudo cp pkg/KubeArmorOperator/hook/hook /mnt/usr/share/oci/hooks/prestart/hook
  sudo cp pkg/KubeArmorOperator/hook/hook /mnt/usr/share/oci/hooks/poststop/hook
  sudo chmod +x /mnt/usr/share/oci/hooks/prestart/hook /mnt/usr/share/oci/hooks/poststop/hook
  sudo umount /mnt
  sudo kpartx -dv /opt/kata/share/kata-containers/kata-containers.img
  ```

Configure Kata using a `kata-deploy` drop-in file under `runtimes/qemu/config.d/` rather than editing base configs such as `/opt/kata/share/defaults/kata-containers/configuration-qemu.toml` directly so your settings survive `kata-deploy` upgrades. Using the `60-` prefix ensures it overrides `kata-deploy`'s `10-*` through `50-*` drop-in files:

```bash
sudo mkdir -p /opt/kata/share/defaults/kata-containers/runtimes/qemu/config.d
sudo tee /opt/kata/share/defaults/kata-containers/runtimes/qemu/config.d/60-kubearmor.toml <<'EOF'
[hypervisor.qemu]
kernel = "/opt/kata/share/kata-containers/vmlinux-bpflsm"
image = ""
initrd = "/opt/kata/share/kata-containers/kata-containers-initrd-kubearmor.img"
guest_hook_path = "/usr/share/oci/hooks"
kernel_params = "lsm=lockdown,yama,integrity,bpf"
EOF
```

> **Note:** Setting `image = ""` clears the base disk image when booting a custom `initrd`. If you are using an ext4 `kata-containers.img` on Kata `< 4.4.0` instead, set `image = "/opt/kata/share/kata-containers/kata-containers.img"` (or your modified image path) and `initrd = ""`. Adjust `runtimes/qemu/` and `[hypervisor.qemu]` if you use another hypervisor (for example, `clh` or `firecracker`).

Restart your container runtime so the updated Kata configuration takes effect (for example, `sudo systemctl restart containerd` or `sudo systemctl restart k3s`).

---

## 4. Deployment

### Option A: Helm Chart with Automatic Sidecar Injection (Recommended)

The `kubearmor` Helm chart installs the CRDs, `kubearmor-controller`, `kubearmor-relay`, and Kata workload RBAC automatically.

* **Mixed cluster** (`runc` + Kata/CoCo nodes):

  ```bash
  helm upgrade --install kubearmor ./deployments/helm/KubeArmor \
    --namespace kubearmor --create-namespace \
    --set kata.enabled=true
  ```

* **Pure Kata/CoCo cluster** (no host DaemonSet):

  ```bash
  helm upgrade --install kubearmor ./deployments/helm/KubeArmor \
    --namespace kubearmor --create-namespace \
    --set kubearmor.enabled=false \
    --set kata.enabled=true
  ```

Enable injection by labeling either the target Namespace or individual Kata/CoCo Pods with `kubearmor.io/kata-inject: "true"` (a Pod-level label overrides the Namespace label):

```bash
kubectl label namespace default kubearmor.io/kata-inject=true
```

Any newly created Pod with a `runtimeClassName` containing `kata` or `coco` (case-insensitive) automatically receives the `kubearmor-init` and `kubearmor` sidecar containers. Configure `kata.serviceAccounts` if your workloads use a `ServiceAccount` other than `default/default`. See [deployments/helm/KubeArmor/README.md](../../../deployments/helm/KubeArmor/README.md) for all chart values.

### Option B: Manual Sidecar Manifest

If you are not using automatic webhook injection, ensure KubeArmor CRDs (`deployments/CRD/`) are installed in your cluster, update `runtimeClassName`, `nodeSelector`, and images in [kubearmor-kata.yaml](sample/kubearmor-kata.yaml), and apply it:

```bash
kubectl apply -f pkg/KubeArmorOperator/hook/sample/kubearmor-kata.yaml
```

When adding the sidecar manually to your own Kata Pods, keep these required fields:
* **Container name `kubearmor`:** Used by the guest OCI hook to locate the KubeArmor container rootfs.
* **`hostPID: true`:** Allows KubeArmor to inspect sibling containers inside the microVM.
* **Init container & volumes:** Include the init container sharing the `/opt/kubearmor/BPF` `emptyDir` along with `/lib/modules`, `/sys/fs/bpf`, `/sys/kernel/debug`, and `/usr/src` mounts.
* **Sidecar flags & env:** `-useOCIHooks=true`, `-useKataHooks=true`, `-hookFilePath=/opt/kubearmor_hook_output.json`, and `KUBEARMOR_NODENAME` (from `spec.nodeName`).
* **Discovery label:** `kubearmor.io/kata-sidecar: "true"` on Pod metadata for `kubearmor-relay`.

---

## 5. End-to-End Verification

The steps below use the sample `kubearmor-kata` Deployment in the `kubearmor` namespace (adapt the namespace, label selector, and deployment name if testing your own auto-injected Kata Pod).

1. **Wait for the Pod to reach `2/2 Running` and inspect KubeArmor logs:**

   ```bash
   kubectl rollout status deployment/kubearmor-kata -n kubearmor --timeout=120s
   kubectl get pods -n kubearmor -l app=kubearmor-kata
   kubectl logs -n kubearmor -l app=kubearmor-kata -c kubearmor
   ```

   Confirm the logs show BPF-LSM initialization (`Initialized BPF-LSM Enforcer`) and container detection (`Detected a container (added/.../pidns=.../mntns=...)`).

2. **Apply a `KubeArmorPolicy` blocking `/usr/bin/sleep`:**

   ```bash
   kubectl apply -f - <<'EOF'
   apiVersion: security.kubearmor.com/v1
   kind: KubeArmorPolicy
   metadata:
     name: block-sleep-kata
     namespace: kubearmor
   spec:
     severity: 5
     selector:
       matchLabels:
         app: kubearmor-kata
     process:
       matchPaths:
       - path: /usr/bin/sleep
     action: Block
   EOF
   ```

3. **Verify enforcement inside the workload container:**

   ```bash
   kubectl exec -n kubearmor deploy/kubearmor-kata -c nginx -- /usr/bin/sleep 1
   ```

   Expected result: execution is blocked with **Permission denied** (**exit code `13`**).

4. **Verify enforcement persists across a container restart:**

   ```bash
   kubectl exec -n kubearmor deploy/kubearmor-kata -c nginx -- nginx -s stop
   kubectl wait --for=condition=Ready pod -n kubearmor -l app=kubearmor-kata --timeout=60s
   kubectl exec -n kubearmor deploy/kubearmor-kata -c nginx -- /usr/bin/sleep 1
   ```

   The poststop and prestart hooks update `/opt/kubearmor_hook_output.json` with the restarted container's new `PidNS`/`MntNS`, and `/usr/bin/sleep 1` remains blocked.

5. **Delete the policy and confirm execution succeeds again:**

   ```bash
   kubectl delete kubearmorpolicy block-sleep-kata -n kubearmor
   kubectl exec -n kubearmor deploy/kubearmor-kata -c nginx -- /usr/bin/sleep 1
   ```

   Expected result: exits with code `0`.

---

## 6. Log & Alert Aggregation

Each KubeArmor sidecar serves its gRPC `LogService` (`WatchAlerts`, `WatchLogs`, `WatchMessages`) on port `32767`. Pods running a KubeArmor sidecar carry the label:

```yaml
kubearmor.io/kata-sidecar: "true"
```

`kubearmor-relay` discovers Pods with `kubearmor.io/kata-sidecar: "true"` alongside standard DaemonSet Pods (`kubearmor-app=kubearmor`) and aggregates alerts and telemetry into the central `kubearmor` Relay Service. Using a dedicated `kubearmor.io/kata-sidecar` label avoids triggering `kubearmor-app` exemptions in `kubearmor-controller`.

---

## 7. Confidential Containers (CoCo) Notes & Roadmap

The same sidecar + guest OCI hook + BPF-LSM architecture works inside Confidential Containers (CoCo) confidential VMs (CVMs) when the BPF-LSM kernel, static `hook` binary, and `lsm=...,bpf` kernel parameter are included in the measured guest image/`initrd`.

* **CoCo `kata-agent` policy (`genpolicy`):** Hardened CoCo deployments enforce a Rego policy inside `kata-agent` that restricts allowed containers, args, mounts, and privileged execution. Update the Pod's `kata-agent` policy to permit the `kubearmor-init` and `kubearmor` sidecar containers and their required BPF/kernel mounts.
* **Policy Delivery:** Policies are currently watched from the Kubernetes API server (`-k8s=true`) or loaded from local YAML files (`-k8s=false -restorePath=<dir>`).
* **Planned:** Attested policy delivery for confidential Pods via `cc_init_data` / Trustee KBS without requiring direct Kubernetes API access from inside the CVM.

---

## 8. Building KubeArmor Locally (Optional)

To build a custom KubeArmor image from source for development or testing:

```bash
docker build --target kubearmor -t docker.io/kubearmor/kubearmor:dev -f Dockerfile .
```

Override the sidecar image during Helm installation with `--set kata.kubearmorImage=docker.io/kubearmor/kubearmor:dev`. On k3s, import the local image directly into containerd:

```bash
docker save docker.io/kubearmor/kubearmor:dev | sudo k3s ctr images import -
```
