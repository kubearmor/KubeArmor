# KubeArmor AppArmor implementation overview

Kubearmor support enforcing policies on systems running apparmor.

## Implementation overview

![Action Conflict](./resources/kubearmor-Apparmor-internals.png)

Upon the detection of a new Pod or a new policy, KubeArmor will launch a policy matching process that works as follow:

- If a new pod is detected, KubeArmor will only search for policies that matches that particular pod.
- If a new policy is detected, KubeArmor will search for all pods that the policy include.

When all policies are identified, KubeArmor combines all policies into a single policy. If two policies are conflicting KubeArmor will resolve this conflict.

Once we have a single policy, KubeArmor will generate and load the corresponding AppArmor profile(s).


## AppArmor profile domain transition

KubeArmor makes a heavy use of apparmor domain transition in order to honor `fromSource` rules.

The domain transion is made possible using the `px` permission in apparmor.

![Action Conflict](./resources/Apparmor-domain-transition.png)

The above figure illustrate how we decide that we need to perform a domain transition for a certain binary.

## Apparmor profiles for privileged pods and pods with additional capabilities 

Pods with additional capabilities are supported across all runtimes, hence AppArmor profiles can be set here. KubeArmor applies targeted baseline relaxations based on `securityContext`:

- **Privileged containers (`securityContext.privileged: true`)** receive the full privileged AppArmor profile.
- **Non-privileged containers adding `SYS_ADMIN` or `ALL`** allow `mount` and `umount` (omitting `deny mount,`) while keeping `/proc` and `/sys` hardening intact.
- **Non-privileged containers adding `SYS_PTRACE` or `ALL`** allow `ptrace` while keeping `deny mount,`, `/proc`, and `/sys` hardening intact.
- **Non-privileged containers adding `BPF` or `ALL`** exempt `/sys/fs/bpf/**` from the `/sys/fs/` write-deny rules (so eBPF maps and programs can be pinned) while keeping `/sys/fs/btrfs/**`, `/sys/fs/fuse/**`, `/sys/kernel/security/**`, and `/proc` hardening intact.
- **Non-privileged containers adding other capabilities** (such as `NET_BIND_SERVICE`, `NET_RAW`, `NET_ADMIN`, `SYS_MODULE`, or `PERFMON`) keep the full hardened non-privileged AppArmor profile (`/proc/sys` writes, `/sys/kernel/security`, `signal,`, `unix,`, and `dbus,` require `securityContext.privileged: true`).

On **containerd** runtime, we are able to use apparmor profiles to secure privileged pods. 
However on **cri-o** and **docker** runtimes, they do not allow us to set any apparmor profile for privileged pods.


