# KubeArmor Kata Sidecar Helm Chart

Deploys the shared RBAC (`ClusterRole` and `ClusterRoleBinding`) and `ServiceAccount` prerequisites required by KubeArmor sidecars injected into Kata Containers Pods.

For architecture details, guest kernel/OCI hook prerequisites, end-to-end testing, log aggregation, and Confidential Containers (CoCo) notes, see [pkg/KubeArmorOperator/hook/README.md](../../../pkg/KubeArmorOperator/hook/README.md).

## Quick Start

Install the RBAC and `ServiceAccount` prerequisites for Kata sidecars:

```bash
helm install kubearmor-kata ./deployments/helm/KubeArmorKata \
  --namespace kubearmor --create-namespace
```

## Enabling Automatic Sidecar Injection on User Workloads

`kubearmor-controller` includes a mutating admission webhook (`/mutate-pods`) that automatically injects the `kubearmor-init` init container, `kubearmor` sidecar container, and required BPF/kernel volume mounts into Kata/CoCo Pods (`runtimeClassName` containing `kata` or `coco`, case-insensitive).

Enable injection using the `kubearmor.io/kata-inject: "true"` label on either:

1. **A Namespace** (injects all matching Kata/CoCo Pods created in that namespace):

   ```bash
   kubectl label namespace <your-namespace> kubearmor.io/kata-inject=true
   ```

2. **An individual Pod / Pod template** (also overrides the namespace setting; set `"false"` on a Pod to opt out in a labeled namespace):

   ```yaml
   metadata:
     labels:
       kubearmor.io/kata-inject: "true"
   ```

Configure the controller sidecar images and hook path if needed with `--kata-init-image`, `--kata-kubearmor-image`, and `--kata-hook-file-path`.

### Standalone Sample `nginx` Kata Manifest

Use the following standalone `Deployment` manifest to test automatic Kata sidecar injection (set `serviceAccountName` in the same namespace where `kubearmor-kata` was installed, or apply matching RBAC in the target namespace):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-kata
  namespace: kubearmor
  labels:
    app: nginx-kata
spec:
  replicas: 1
  selector:
    matchLabels:
      app: nginx-kata
  template:
    metadata:
      labels:
        app: nginx-kata
        kubearmor.io/kata-inject: "true"
    spec:
      runtimeClassName: kata-qemu
      serviceAccountName: kubearmor-kata
      nodeSelector:
        katacontainers.io/kata-runtime: "true"
        kubernetes.io/os: linux
      containers:
        - name: nginx
          image: nginx:latest
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 80
```

## Configuration

| Key | Default | Description |
| :--- | :--- | :--- |
| `serviceAccount.create` | `true` | Create the `ServiceAccount` for Kata Pods. |
| `serviceAccount.name` | `""` | Override the `ServiceAccount` name (defaults to release fullname). |
| `rbac.create` | `true` | Create the `ClusterRole` and `ClusterRoleBinding`. |

