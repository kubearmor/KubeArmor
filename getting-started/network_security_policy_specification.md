# Specification of Network Security Policy for Nodes/VMs

## Policy Specification

The policy specification of KubeArmor Network Policy is similar to the specification of [Kubernetes Network Policy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) with a few changes. Here is the specification of a network security policy.

```text
apiVersion: security.kubearmor.com/v1
kind:KubeArmorNetworkPolicy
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

  ingress:
  - from:
    - ipBlock:
        cidr: [IP address range]
    iface: [if1, ...]
    ports:
    - protocol: [TCP|tcp|UDP|udp|SCTP|sctp]
      port: [http|https|ssh|dns OR "port number"]
      endPort: [port number]

  egress:
  - to:
    - ipBlock:
        cidr: [IP address range]
    iface: [if1, ...]
    ports:
    - protocol: [TCP|tcp|UDP|udp|SCTP|sctp]
      port: [http|https|ssh|dns OR "port number"]
      endPort: [port number]

  action: [Audit|Allow|Block]
  applyOnForward: [true|false]             # --> optional
```

## Policy Spec Description

Now, we will briefly explain how to define a host security policy.

* Common

  A security policy starts with the base information such as apiVersion, kind, and metadata. The apiVersion and kind would be the same in any security policies. In the case of metadata, you need to specify the name of a policy.

  ```text
    apiVersion: security.kubearmor.com/v1
    kind: KubeArmorNetworkPolicy
    metadata:
      name: [policy name]
  ```

  Make sure that you need to use `KubeArmorNetworkPolicy`.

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

* Ingress

  In the Ingress section, there are three types of matches: from, iface and ports. You can define source IP address ranges (IPv4 and IPv6) using the from. A list of network interfaces can be defined using iface. Destination port and protocol can be defined using ports. Port (string) can be defined using name or number, protocol using name and an optional endPort can be defined to specify a port range (from port to endPort).

  ```text
  ingress:
  - from:
    - ipBlock:
        cidr: [IP address range]
    iface: [if1, ...]
    ports:
    - protocol: [TCP|tcp|UDP|udp|SCTP|sctp]
      port: [http|https|ssh|dns OR "port number"]
      endPort: [port number]
  ```

  > **Note:** `from`, `iface` and `ports` in one entry must all match. If `from` lists only IPv4 (or only IPv6) CIDRs, the entry does not match traffic of the other IP family.

  > **Note:** `from` can list at most 1000 CIDRs and `ports` at most 1000 ports per entry. Kubernetes rejects a policy with more, and KubeArmor skips such an entry with a warning, e.g. for policies applied without Kubernetes. Split larger lists across several entries, or use `endPort` for a range of ports.

* Egress

  Similarly in the Egress section, there are three types of matches: to, iface and ports. You can define destination IP address ranges (IPv4 and IPv6) using the to. A list of network interfaces can be defined using iface. Destination port and protocol can be defined using ports. Port (string) can be defined using name or number, protocol using name and an optional endPort can be defined to specify a port range (from port to endPort).

  ```text
  egress:
  - to:
    - ipBlock:
        cidr: [IP address range]
    iface: [if1, ...]
    ports:
    - protocol: [TCP|tcp|UDP|udp|SCTP|sctp]
      port: [http|https|ssh|dns OR "port number"]
      endPort: [port number]
  ```

  > **Note:** `to`, `iface` and `ports` in one entry must all match. If `to` lists only IPv4 (or only IPv6) CIDRs, the entry does not match traffic of the other IP family.

  > **Note:** `to` can list at most 1000 CIDRs and `ports` at most 1000 ports per entry. Kubernetes rejects a policy with more, and KubeArmor skips such an entry with a warning, e.g. for policies applied without Kubernetes. Split larger lists across several entries, or use `endPort` for a range of ports.

* Action

  The action could be Audit, Allow or Block.

  ```text
    action: [Allow|Audit|Block]
  ```

* ApplyOnForward

  By default, host policy rules apply only to the node's own traffic. Pods have their own network namespace, so their traffic is forwarded through the node and does not pass the host rules. With `applyOnForward: true`, the Block and Audit rules of the policy are also applied to the forwarded traffic of the pods on the node: egress rules to traffic from these pods, ingress rules to traffic to them.

  ```text
    applyOnForward: [true|false]
  ```

  ```yaml
  apiVersion: security.kubearmor.com/v1
  kind: KubeArmorNetworkPolicy
  metadata:
    name: block-metadata-for-node
  spec:
    nodeSelector:
      matchLabels:
        kubernetes.io/hostname: node-1
    applyOnForward: true
    action: Block
    egress:
    - to:
      - ipBlock:
          cidr: 169.254.169.254/32
  ```

  * Only host policies (`nodeSelector`) support it; it is ignored with a warning on pod policies (`selector`).
  * Only Block and Audit rules with a CIDR or a port are applied to forwarded traffic. Allow rules, quota rules and rules with neither a CIDR nor a port are skipped with a warning. The default posture does not apply to forwarded traffic.
  * A port-only rule also matches traffic inside the cluster, e.g. blocking port 53 breaks DNS for the pods. Add `to`/`from` CIDRs to limit a rule to external addresses.
  * Rules for forwarded traffic use the level `node` in their log prefix, e.g. `block-metadata-for-node Egress Block node`. Their alerts show the pod that sent (egress) or received (ingress) the packet.
  * hostNetwork pods use the node's network, so their traffic is host traffic and is matched by the host rules, not as pod traffic.

  > **Note:** `applyOnForward` needs pod traffic to pass through the host's netfilter (nftables) forward hook. With CNIs that route pod traffic around netfilter, e.g. Cilium with eBPF host routing, it has no effect.

* Per-rule Overrides

  `severity`, `tags`, `message`, and `action` can be set on each ingress or egress rule. When a field is not set on the rule, it inherits the policy-level value. Unlike `KubeArmorPolicy`, `KubeArmorNetworkPolicy` has only two levels of precedence for ingress and egress rules: the value on the rule takes precedence over the value on the policy, and there is no section level in between. `tags` is replaced as a whole; a rule's tag list does not merge with the policy's tags.

  ```yaml
  apiVersion: security.kubearmor.com/v1
  kind: KubeArmorNetworkPolicy
  metadata:
    name: network-per-rule-overrides
  spec:
    severity: 1
    tags: ["POLICY"]
    action: Block
    nodeSelector:
      matchLabels:
        kubernetes.io/hostname: node-1
    ingress:
    - from:
      - ipBlock:
          cidr: 10.0.0.0/8
      ports:
      - protocol: TCP
        port: "8080"
      severity: 5
      tags: ["INGRESS"]
      message: "unexpected ingress"
      action: Audit
    egress:
    - to:
      - ipBlock:
          cidr: 0.0.0.0/0
      ports:
      - protocol: TCP
        port: "443"
  ```

  The ingress rule is audited with severity 5 and the `INGRESS` tag, and its tags replace the policy-level `POLICY` tag instead of merging with it. The egress rule has no rule-level values, so it inherits severity 1, the `POLICY` tag, and the `Block` action from the policy.
