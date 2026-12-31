# Specification of Host Security Policy for Nodes/VMs

## Policy Specification

Here is the specification of a host security policy.

```text
apiVersion: security.kubearmor.com/v1
kind:KubeArmorHostPolicy
metadata:
  name: [policy name]

spec:
  severity: [1-10]                         # --> optional 
  tags: ["tag", ...]                       # --> optional
  message: [message]                       # --> optional

  nodeSelector:
    matchLabels:
      [key1]: [value1]
      [keyN]: [valueN]

  process:
    matchPaths:
    - path: [absolute executable path]
      ownerOnly: [true|false]              # --> optional
      execname: [binary name]              # --> optional
      pts: [true|false]                    # --> optional
      fromSource:                          # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
    matchDirectories:
    - dir: [absolute directory path]
      recursive: [true|false]              # --> optional
      ownerOnly: [true|false]              # --> optional
      pts: [true|false]                    # --> optional
      fromSource:                          # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
    matchPatterns:
    - pattern: [regex pattern]
      ownerOnly: [true|false]              # --> optional

  file:
    matchPaths:
    - path: [absolute file path]
      readOnly: [true|false]               # --> optional
      ownerOnly: [true|false]              # --> optional
      pts: [true|false]                    # --> optional
      fromSource:                          # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
    matchDirectories:
    - dir: [absolute directory path]
      recursive: [true|false]              # --> optional
      readOnly: [true|false]               # --> optional
      ownerOnly: [true|false]              # --> optional
      pts: [true|false]                    # --> optional
      fromSource:                          # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
    matchPatterns:
    - pattern: [regex pattern]
      readOnly: [true|false]               # --> optional
      ownerOnly: [true|false]              # --> optional

  network:
    matchProtocols:
    - protocol: [TCP|tcp|UDP|udp|ICMP|icmp]
      pts: [true|false]                    # --> optional
      fromSource:
      - path: [absolute executable path]

  device:
    matchDevice:
    - class: [class name|decimal|hex]
      subClass: [0-255]                    # --> optional
      protocol: [0-255]                    # --> optional
      level: [1-255]                       # --> optional

  capabilities:
    matchCapabilities:
    - capability: [capability name]
      fromSource:
      - path: [absolute executable path]

  action: [Audit|Block] (Block by default)
```

> **Note** Please note that for system calls monitoring we only support audit action no matter what the value of action is

For better understanding, you can check [the KubeArmorHostPolicy spec diagram](../.gitbook/assets/kubearmorhostpolicy-spec-diagram.pdf).

## Policy Spec Description

Now, we will briefly explain how to define a host security policy.

* Common

  A security policy starts with the base information such as apiVersion, kind, and metadata. The apiVersion and kind would be the same in any security policies. In the case of metadata, you need to specify the name of a policy.

  ```text
    apiVersion: security.kubearmor.com/v1
    kind: KubeArmorHostPolicy
    metadata:
      name: [policy name]
  ```

  Make sure that you need to use `KubeArmorHostPolicy`, not `KubeArmorPolicy`.

* Severity

  You can specify the severity of a given policy from 1 to 10. This severity will appear in alerts when policy violations happen.

  ```text
  severity: [1-10]
  ```

* Tags

  The tags part is optional. You can define multiple tags (e.g., WARNING, SENSITIVE, MITRE, STIG, etc.) to categorize security policies.

  ```text
  tags: ["tag1", ..., "tagN"]
  ```

* Message

  The message part is optional. You can add an alert message, and then the message will be presented in alert logs.

  ```text
  message: [message]
  ```

* Per-rule Overrides

  `severity`, `tags`, `message` and `action` are not limited to the top of the spec. The same fields can be set on a match section (`process`, `file`, `network`, `capabilities`) and on each individual match rule inside it, which allows a single host policy to raise alerts with different severities and messages. The `syscalls` section is the one exception: it accepts `severity`, `tags` and `message`, but not `action`, because syscall rules are always audit-only. Each field is resolved independently, using the most specific value that is set:

  1. the value set on the individual match rule (for example `spec.process.matchPaths[0].severity`)
  2. the value set on the match section (for example `spec.process.severity`)
  3. the value set on the policy itself (for example `spec.severity`)

  `tags` is a whole-value override: the most specific non-empty `tags` list replaces the outer list, and the lists are not merged.

  ```yaml
  apiVersion: security.kubearmor.com/v1
  kind: KubeArmorHostPolicy
  metadata:
    name: per-rule-overrides
  spec:
    nodeSelector:
      matchLabels:
        kubernetes.io/hostname: node-1
    severity: 1
    tags: ["POLICY"]
    action: Block
    process:
      severity: 2
      tags: ["PROCESS"]
      action: Block
      matchPaths:
      - path: /bin/ls
        severity: 5
        tags: ["SENSITIVE"]
        message: "ls was executed"
        action: Audit
      - path: /bin/cat
        message: "cat was executed"
      - path: /bin/rm
        message: "rm was executed"
    file:
      severity: 4
      matchPaths:
      - path: /etc/shadow
        message: "shadow was read"
  ```

  In the example, the `/bin/ls` rule sets `action: Audit`, so it overrides the `Block` action inherited from the `process` section and the policy, while `/bin/cat` and `/bin/rm` remain blocked. The `tags: ["SENSITIVE"]` on `/bin/ls` also replaces the `PROCESS` tags from the section, so that alert carries `SENSITIVE` alone; tags are replaced as a whole and are not merged. `/bin/cat` and `/bin/rm` inherit severity 2 and the `PROCESS` tag from the `process` section. The `/etc/shadow` rule inherits severity 4 from the `file` section and falls back to the policy-level `Block` action and `POLICY` tag.

  > **NOTE** Write `action` in its capitalized form (`Allow`, `Audit` or `Block`) everywhere, at the policy level as well as below it. A `KubeArmorPolicy` or `KubeArmorClusterPolicy` is validated against the CRD's OpenAPI schema before KubeArmor's Go code ever sees the policy, and that schema accepts only `Allow`, `Audit` and `Block`. The lowercase aliases (`allow`, `audit`, `block`) are accepted only for the policy-level `action`, and only in non-Kubernetes (VM or bare-metal) mode, where KubeArmor normalizes them into the capitalized form.

* NodeSelector

  The node selector part is relatively straightforward. Similar to other Kubernetes configurations, you can specify \(a group of\) nodes based on labels.

  ```text
    nodeSelector:
      matchLabels:
        [key1]: [value1]
        [keyN]: [valueN]
  ```

  If you do not have any custom labels, you can use system labels as well.

  ```text
      kubernetes.io/arch: [architecture, (e.g., amd64)]
      kubernetes.io/hostname: [host name, (e.g., kubearmor-dev)]
      kubernetes.io/os: [operating system, (e.g., linux)]
  ```

  KubeArmor supports the following hostname label matching modes for Node/VM policies:

  | Mode | Example | Description |
  |---|---|---|
  | Exact | `kubearmor.io/hostname: kubearmor-dev` | Targets a specific node by name |
  | Wildcard | `kubearmor.io/hostname: "*"` | Targets all Nodes/VMs |
  | Comma-separated | `kubernetes.io/hostname: node-1,node-2` | Targets multiple specific nodes |
  | Regex | `kubearmor.io/hostnamereg: node-*` | Targets nodes whose hostname matches a pattern |

  > **Note:** `kubernetes.io/` prefix variants are only available in Kubernetes environments. The `hostnamereg` label is supported with both `kubearmor.io/` and `kubernetes.io/` prefixes.

* Process

  In the process section, there are three types of matches: matchPaths, matchDirectories, and matchPatterns. You can define specific executables using matchPaths or all executables in specific directories using matchDirectories. In the case of matchPatterns, advanced operators may be able to determine particular patterns for executables by using regular expressions. However, we generally do not recommend using this match.

  ```text
    process:
      matchPaths:
      - path: [absolute executable path]
        ownerOnly: [true|false]            # --> optional
        execname: [binary name]            # --> optional
        pts: [true|false]                  # --> optional
        fromSource:                        # --> optional
        - path: [absolute executable path]
        - dir: [absolute directory path]
          recursive: [true|false]          # --> optional
      matchDirectories:
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
        ownerOnly: [true|false]            # --> optional
        pts: [true|false]                  # --> optional
        fromSource:                        # --> optional
        - path: [absolute executable path]
        - dir: [absolute directory path]
          recursive: [true|false]          # --> optional
      matchPatterns:
      - pattern: [regex pattern]
        ownerOnly: [true|false]            # --> optional
  ```

  In each match, there are the following options.

  * ownerOnly \(static action: allow owner only; otherwise block all\)

    If this is enabled, the owners of the executable\(s\) defined with matchPaths and matchDirectories will be only allowed to execute.

  * recursive

    If this is enabled, the coverage will extend to the subdirectories of the directory defined with matchDirectories.

  * fromSource

    If a path is specified in fromSource, the executable at the path will be allowed/blocked to execute the executables defined with matchPaths or matchDirectories. For better understanding, let us say that an operator defines a policy as follows. Then, /bin/bash will be only allowed (blocked) to execute /bin/sleep. Otherwise, the execution of /bin/sleep will be blocked (allowed).

    ```text
      process:
        matchPaths:
        - path: /bin/sleep
          fromSource:
          - path: /bin/bash
    ```

    A directory can be specified with dir instead of path in fromSource, so that the rule applies to all the executables in that directory without listing each of them. If recursive is enabled, the executables in its subdirectories are covered as well. For example, the following policy covers /bin/sleep executed by any executable in /usr/local/bin/ or its subdirectories. dir in fromSource is supported for process, file, network and capabilities rules. Each fromSource entry takes exactly one of path or dir, and recursive can only be used with dir; to cover an executable and a directory, list them as separate entries.

    ```text
      process:
        matchPaths:
        - path: /bin/sleep
          fromSource:
          - dir: /usr/local/bin/
            recursive: true
    ```

    When an executable is covered by both a path and a dir in fromSource, the rules of its path are matched first, then the rules of the directories that contain it, and then the rules without fromSource. The rules of all the directories that contain the executable apply together; when more than one of them has a rule for the same target, the rule of the most specific directory is used (its own directory, then the nearest parent directory with recursive). A dir can be at most 197 characters long. Only the BPF-LSM enforcer enforces dir in fromSource: the AppArmor and SELinux enforcers skip such entries, since an AppArmor profile can only be attached to the exact path of an executable in the profiles generated by KubeArmor, while Audit rules with a dir in fromSource are still reported.

  * execname

    Besides an absolute path, matchPaths can select executables by their binary name using execname. The value is a binary name only, without any directory separator (e.g., sleep), and it matches the execution of any binary with that name, regardless of the directory it resides in. When execname is set, it takes precedence over path in the same matchPaths entry. A value that contains a `/` (for example `/bin/sleep` or `sbin/sleep`) is rejected by the CRD's OpenAPI schema, which allows only characters other than `/` in this field, so the policy is refused at admission time before KubeArmor ever sees it.

    > **NOTE** execname is not supported on a host where SELinux is the enforcing LSM: the SELinux enforcer ignores the field, so the rule falls back to matching the binary path alone. Use matchPaths with an absolute path on such hosts.
  * pts

    The pts option scopes a rule to actions that originate from a pseudo-terminal (TTY), such as commands entered in an interactive shell. If pts is set to false, only actions performed by processes that have a pseudo-terminal attached are matched; actions without an attached TTY (e.g., processes started directly by a container runtime or a system daemon) are not matched. If pts is set to true or omitted, the rule applies regardless of whether a pseudo-terminal is attached. Only the BPF-LSM enforcer implements `pts`: the AppArmor and SELinux enforcers ignore it, so on a host using either of those LSMs the rule applies to every matching action, whether or not a pseudo-terminal is attached.

    ```text
      process:
        matchPaths:
        - execname: apt
        - path: /bin/sleep
          pts: false
    ```

* File

  The file section is quite similar to the process section.

  ```text
    file:
      matchPaths:
      - path: [absolute file path]
        readOnly: [true|false]             # --> optional
        ownerOnly: [true|false]            # --> optional
        pts: [true|false]                  # --> optional
        fromSource:                        # --> optional
        - path: [absolute file path]
        - dir: [absolute directory path]
          recursive: [true|false]          # --> optional
      matchDirectories:
      - dir: [absolute directory path]
        recursive: [true|false]            # --> optional
        readOnly: [true|false]             # --> optional
        ownerOnly: [true|false]            # --> optional
        pts: [true|false]                  # --> optional
        fromSource:                        # --> optional
        - path: [absolute file path]
        - dir: [absolute directory path]
          recursive: [true|false]          # --> optional
      matchPatterns:
      - pattern: [regex pattern]
        readOnly: [true|false]             # --> optional
        ownerOnly: [true|false]            # --> optional
  ```

  The only difference between 'process' and 'file' is the readOnly option.

  * readOnly \(static action: allow to read only; otherwise block all\)

    If this is enabled, the read operation will be only allowed, and any other operations \(e.g., write\) will be blocked.  

  * pts

    As with process executions, pts: false scopes the file rule to operations performed by processes that have a pseudo-terminal attached. Only the BPF-LSM enforcer implements `pts`: the AppArmor and SELinux enforcers ignore it, so on a host using either of those LSMs the rule applies to every matching action, whether or not a pseudo-terminal is attached.

* Network

  In the case of network, there is currently one match type: matchProtocols. You can define specific protocols among TCP, UDP, and ICMP.

  ```text
    network:
      matchProtocols:
      - protocol: [protocol(,)]            # --> [ TCP | tcp | UDP | udp | ICMP | icmp ]
        pts: [true|false]                  # --> optional
        fromSource:
        - path: [absolute file path]
  ```

  * pts

    As with process executions, pts: false scopes the protocol rule to connections made by processes that have a pseudo-terminal attached. Only the BPF-LSM enforcer implements `pts`: the AppArmor and SELinux enforcers ignore it, so on a host using either of those LSMs the rule applies to every matching connection, whether or not a pseudo-terminal is attached.

* Device

  In the case of device, there is currently one match type: matchDevice. You can define specific USB device classes by class name or decimal/hex code, their corresponding sub classes, protocol and level of attachment. You can use `ALL` in class to match all USB device classes. A list of supported device class names is defined in [USB device class list](usb_device_handler.md), along with policy examples for some commonly used devices like keyboard, etc. Level matches the number of USB hub ancestors, for example 1 means attached directly to host, 2 means behind a hub and so on.

  ```text
    device:
      matchDevice:
      - class: [class name|decimal|hex]
        subClass: [0-255]                   # --> optional
        protocol: [0-255]                   # --> optional
        level: [1-255]                      # --> optional
  ```

* Capabilities

  In the case of capabilities, there is currently one match type: matchCapabilities. You can define specific capability names to allow or block using matchCapabilities. You can check available capabilities in [Capability List](supported_capability_list.md).

  ```text
    capabilities:
      matchCapabilities:
      - capability: [capability name(,)]
        fromSource:
        - path: [absolute file path]
  ```
* Syscalls

  In the case of syscalls, there are two types of matches, matchSyscalls and matchPaths. matchPaths can be used to target system calls targeting specific binary path or anything under a specific directory, additionally you can slice based on syscalls generated by a binary or a group of binaries in a directory. You can use matchSyscall as a more general rule to match syscalls from all sources or from specific binaries.

  ```
  syscalls:
    matchSyscalls:
    - syscall:
      - syscallX
      - syscallY
      fromSource:                            # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]              # --> optional
    matchPaths:
    - path: [absolute directory path | absolute executable path]
      recursive: [true|false]                # --> optional
      - syscall:
        - syscallX
        - syscallY
      fromSource:                            # --> optional
      - path: [absolute executable path]
      - dir: [absolute directory path]
        recursive: [true|false]              # --> optional
  ```
There is one options in each match.

  * fromSource
    If a path is specified in fromSource, kubearmor will match only syscalls generated by the defined source. For better undrestanding, lets take the example below. Only unlink system calls generated by `/bin/bash` will be matched.
    ```text
      process:
        matchPaths:
        - path: /bin/sleep
          - syscall:
            - unlink
          fromSource:
          - path: /bin/bash
    ```

  * recursive

    If this is enabled, the coverage will extend to the subdirectories of the directory.

* Action

  The action could be Audit or Block in general. In order to use the Allow action, you should define 'fromSource'; otherwise, all Allow actions will be ignored by default.

  ```text
    action: [Audit|Block]
  ```

  If 'fromSource' is defined, we can use all actions for specific rules.

  ```text
    action: [Allow|Audit|Block]
  ```
  For System calls monitoring, we only support audit mode no matter what the action is set to.
  
