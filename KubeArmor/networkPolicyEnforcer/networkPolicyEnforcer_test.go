// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package networkpolicyenforcer

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	"golang.org/x/sys/unix"
	"k8s.io/utils/ptr"
)

func TestGetProtocolName(t *testing.T) {
	tests := []struct {
		protocol uint8
		expected string
	}{
		{1, "ICMP"},
		{6, "TCP"},
		{17, "UDP"},
		{58, "ICMPv6"},
		{132, "SCTP"},
		{99, "Proto-99"}, // fallback case
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("Proto-%d", tt.protocol), func(t *testing.T) {
			result := getProtocolName(tt.protocol)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestResolvePort(t *testing.T) {
	tests := []struct {
		port     string
		expected string
	}{
		{"80", "80"},
		{"http", "80"},
		{"HTTP", "80"}, // test case insensitivity
		{"ssh", "22"},
		{"https", "443"},
		{"dns", "53"},
		{"unknown-svc", "unknown-svc"}, // fallback to original string
	}

	for _, tt := range tests {
		t.Run(tt.port, func(t *testing.T) {
			result := resolvePort(tt.port)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestGenerateRules(t *testing.T) {
	tests := []struct {
		name        string
		direction   string
		peers       []tp.NetworkPeer
		ports       []tp.PortType
		ifaces      []string
		action      string
		policyName  string
		limit       string
		duration    string
		ruleIdx     int
		podIPs      []string
		isPodPolicy bool
		policyLevel string
		expected    []NetworkRule
	}{
		{
			name:        "Single Port Allow",
			direction:   "Ingress",
			peers:       nil,
			ports:       []tp.PortType{{Port: "80", Protocol: "TCP"}},
			ifaces:      nil,
			action:      "Allow",
			policyName:  "test-allow",
			limit:       "",
			duration:    "",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "pod",
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "INPUT", RuleContent: "tcp dport 80 accept"},
				{TableFamily: "ip6", Chain: "INPUT", RuleContent: "tcp dport 80 accept"},
			},
		},
		{
			name:        "Port Range with CIDR Block",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "192.168.1.0/24"}}},
			ports:       []tp.PortType{{Port: "3000", EndPort: ptr.To(int32(4000)), Protocol: "UDP"}},
			ifaces:      nil,
			action:      "Block",
			policyName:  "test-block",
			limit:       "",
			duration:    "",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "pod",
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "OUTPUT", RuleContent: "ip daddr 192.168.1.0/24 udp dport 3000-4000 log prefix \"test-block Egress Block host\" group 0 drop"},
			},
		},
		{
			name:        "IPv6 with Interface Audit",
			direction:   "Ingress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "fe80::/10"}}},
			ports:       []tp.PortType{{Port: "ssh"}}, // missing protocol should default to tcp, ssh should resolve to 22
			ifaces:      []string{"eth0"},
			action:      "Audit",
			policyName:  "test-audit",
			limit:       "",
			duration:    "",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "pod",
			expected: []NetworkRule{
				{TableFamily: "ip6", Chain: "INPUT", RuleContent: "iifname \"eth0\" ip6 saddr fe80::/10 tcp dport 22 log prefix \"test-audit Ingress Audit host\" group 0 accept"},
			},
		},
		{
			name:        "Forwarded traffic: host egress rule at node level",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "1.1.1.0/24"}}},
			ports:       []tp.PortType{{Port: "443", Protocol: "TCP"}},
			action:      "Block",
			policyName:  "fwd-out",
			policyLevel: "node",
			podIPs:      []string{"10.42.0.5", "10.42.0.6"},
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "FORWARD", RuleContent: "ip saddr { 10.42.0.5, 10.42.0.6 } ip daddr 1.1.1.0/24 tcp dport 443 log prefix \"fwd-out Egress Block node\" group 0 drop"},
			},
		},
		{
			name:        "Forwarded traffic: port-only host rule at node level (both families)",
			direction:   "Egress",
			ports:       []tp.PortType{{Port: "25", Protocol: "TCP"}},
			action:      "Block",
			policyName:  "no-smtp",
			policyLevel: "node",
			podIPs:      []string{"10.42.0.5", "fd00::5"},
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "FORWARD", RuleContent: "ip saddr 10.42.0.5 tcp dport 25 log prefix \"no-smtp Egress Block node\" group 0 drop"},
				{TableFamily: "ip6", Chain: "FORWARD", RuleContent: "ip6 saddr fd00::5 tcp dport 25 log prefix \"no-smtp Egress Block node\" group 0 drop"},
			},
		},
		{
			name:        "Forwarded traffic: port-only ingress at node level, only families with pods",
			direction:   "Ingress",
			ports:       []tp.PortType{{Port: "8080", Protocol: "TCP"}},
			action:      "Block",
			policyName:  "no-8080",
			policyLevel: "node",
			podIPs:      []string{"10.42.0.5"},
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "FORWARD", RuleContent: "ip daddr 10.42.0.5 tcp dport 8080 log prefix \"no-8080 Ingress Block node\" group 0 drop"},
			},
		},
		{
			name:        "Forwarded traffic: no pods on the node, no rules",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "1.1.1.0/24"}}},
			action:      "Block",
			policyName:  "fwd-out",
			policyLevel: "node",
			expected:    nil,
		},
		{
			name:        "Forwarded traffic: host ingress rule at node level",
			direction:   "Ingress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "2001:db8::/32"}}},
			ifaces:      []string{"eth0"},
			action:      "Audit",
			policyName:  "fwd-in",
			policyLevel: "node",
			podIPs:      []string{"10.42.0.5", "fd00::5"},
			expected: []NetworkRule{
				{TableFamily: "ip6", Chain: "FORWARD", RuleContent: "iifname \"eth0\" ip6 daddr fd00::5 ip6 saddr 2001:db8::/32 log prefix \"fwd-in Ingress Audit node\" group 0 accept"},
			},
		},
		{
			name:        "IPv4-only CIDR Block without Ports",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "192.168.1.11/32"}}},
			ports:       nil,
			ifaces:      nil,
			action:      "Block",
			policyName:  "block-pvt-ip",
			limit:       "",
			duration:    "",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "host",
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "OUTPUT", RuleContent: "ip daddr 192.168.1.11/32 log prefix \"block-pvt-ip Egress Block host\" group 0 drop"},
			},
		},
		{
			name:      "Dual-Stack CIDRs Block",
			direction: "Egress",
			peers: []tp.NetworkPeer{
				{IPBlock: &tp.IPBlock{CIDR: "192.168.1.11/32"}},
				{IPBlock: &tp.IPBlock{CIDR: "2001:db8::1/128"}},
			},
			ports:       nil,
			ifaces:      nil,
			action:      "Block",
			policyName:  "block-dual",
			limit:       "",
			duration:    "",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "host",
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "OUTPUT", RuleContent: "ip daddr 192.168.1.11/32 log prefix \"block-dual Egress Block host\" group 0 drop"},
				{TableFamily: "ip6", Chain: "OUTPUT", RuleContent: "ip6 daddr 2001:db8::1/128 log prefix \"block-dual Egress Block host\" group 0 drop"},
			},
		},
		{
			name:        "Pod-level Quota",
			direction:   "Egress",
			peers:       nil,
			ports:       nil,
			ifaces:      nil,
			action:      "Block",
			policyName:  "pod-egress",
			limit:       "5MB",
			duration:    "16h",
			ruleIdx:     0,
			podIPs:      []string{"10.0.0.1", "10.0.0.2"},
			isPodPolicy: true,
			policyLevel: "pod",
			expected: []NetworkRule{
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.1 quota name \"quota_pod_egress_Egress_0_10_0_0_1\" log prefix \"pod-egress Egress Block pod 5MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.1 accept"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.2 quota name \"quota_pod_egress_Egress_0_10_0_0_2\" log prefix \"pod-egress Egress Block pod 5MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.2 accept"},
			},
		},
		{
			name:        "Policy-level Quota",
			direction:   "Egress",
			peers:       nil,
			ports:       nil,
			ifaces:      nil,
			action:      "Block",
			policyName:  "policy-egress",
			limit:       "5MB",
			duration:    "16h",
			ruleIdx:     0,
			podIPs:      []string{"10.0.0.1", "10.0.0.2"},
			isPodPolicy: true,
			policyLevel: "policy",
			expected: []NetworkRule{
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.1 quota name \"quota_policy_egress_Egress_0\" log prefix \"policy-egress Egress Block policy 5MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.1 accept"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.2 quota name \"quota_policy_egress_Egress_0\" log prefix \"policy-egress Egress Block policy 5MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "FORWARD", RuleContent: "ip saddr 10.0.0.2 accept"},
			},
		},
		{
			name:        "Host-level Global Quota",
			direction:   "Egress",
			peers:       nil,
			ports:       nil,
			ifaces:      []string{"eth0"}, // interface should be ignored for global host quota
			action:      "Block",
			policyName:  "host-egress",
			limit:       "500MB",
			duration:    "24h",
			ruleIdx:     0,
			podIPs:      nil,
			isPodPolicy: false,
			policyLevel: "host",
			expected: []NetworkRule{
				{TableFamily: "inet", Chain: "OUTPUT", RuleContent: "quota name \"quota_host_egress_Egress_0\" log prefix \"host-egress Egress Block host 500MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "OUTPUT", RuleContent: "accept"},
			},
		},
		{
			name:        "Host Quota with IPv6-only CIDR",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "2001:db8::/32"}}}, // quotas ignore CIDRs, so the quota must still be built
			action:      "Block",
			policyName:  "hq",
			limit:       "1MB",
			duration:    "1h",
			policyLevel: "host",
			expected: []NetworkRule{
				{TableFamily: "inet", Chain: "OUTPUT", RuleContent: "quota name \"quota_hq_Egress_0\" log prefix \"hq Egress Block host 1MB\" group 0 drop"},
				{TableFamily: "inet", Chain: "OUTPUT", RuleContent: "accept"},
			},
		},
		{
			name:        "Host IPv6-only with invalid duration skipped",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "2001:db8::/32"}}},
			action:      "Block",
			policyName:  "hq-bad-dur",
			limit:       "10MB",
			duration:    "bad",
			policyLevel: "host",
			expected:    nil,
		},
		{
			name:      "Host dual-stack with invalid duration skipped",
			direction: "Egress",
			peers: []tp.NetworkPeer{
				{IPBlock: &tp.IPBlock{CIDR: "10.0.0.0/8"}},
				{IPBlock: &tp.IPBlock{CIDR: "2001:db8::/32"}},
			},
			action:      "Block",
			policyName:  "hq-dual-bad",
			limit:       "10MB",
			duration:    "bad",
			policyLevel: "host",
			expected:    nil,
		},
		{
			name:        "Host global quota with zero duration skipped",
			direction:   "Egress",
			action:      "Block",
			policyName:  "hq-zero-dur",
			limit:       "10MB",
			duration:    "0s",
			policyLevel: "host",
			expected:    nil,
		},
		{
			name:        "Host global quota with sub-second duration skipped",
			direction:   "Egress",
			action:      "Block",
			policyName:  "hq-subsec-dur",
			limit:       "10MB",
			duration:    "500ms",
			policyLevel: "host",
			expected:    nil,
		},
		{
			name:        "Pod quota with invalid limit skipped",
			direction:   "Egress",
			action:      "Block",
			policyName:  "pq-bad-lim",
			limit:       "10XB",
			duration:    "1h",
			podIPs:      []string{"10.42.0.5"},
			isPodPolicy: true,
			policyLevel: "pod",
			expected:    nil,
		},
		{
			name:        "Pod quota with invalid duration skipped",
			direction:   "Egress",
			action:      "Block",
			policyName:  "pq-bad-dur",
			limit:       "10MB",
			duration:    "bad",
			podIPs:      []string{"10.42.0.5"},
			isPodPolicy: true,
			policyLevel: "pod",
			expected:    nil,
		},
		{
			name:        "Host CIDR rule with limit and empty duration omits quota suffix",
			direction:   "Egress",
			peers:       []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "10.0.0.0/8"}}},
			action:      "Block",
			policyName:  "no-dur",
			limit:       "10MB",
			duration:    "",
			policyLevel: "host",
			expected: []NetworkRule{
				{TableFamily: "ip", Chain: "OUTPUT", RuleContent: "ip daddr 10.0.0.0/8 log prefix \"no-dur Egress Block host\" group 0 drop"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var quotas []QuotaObj
			rules := generateRules(tt.direction, tt.peers, tt.ports, tt.ifaces, tt.action, tt.policyName, tt.limit, tt.duration, tt.ruleIdx, &quotas, tt.podIPs, tt.isPodPolicy, tt.policyLevel)

			if len(rules) != len(tt.expected) {
				t.Fatalf("expected %d rules, got %d", len(tt.expected), len(rules))
			}
			if len(tt.expected) == 0 && len(quotas) != 0 {
				t.Fatalf("expected no quotas, got %v", quotas)
			}

			for i, r := range rules {
				if r.TableFamily != tt.expected[i].TableFamily {
					t.Errorf("expected TableFamily %s, got %s", tt.expected[i].TableFamily, r.TableFamily)
				}
				if r.Chain != tt.expected[i].Chain {
					t.Errorf("expected Chain %s, got %s", tt.expected[i].Chain, r.Chain)
				}
				if r.RuleContent != tt.expected[i].RuleContent {
					t.Errorf("expected RuleContent:\n%q\ngot:\n%q", tt.expected[i].RuleContent, r.RuleContent)
				}
			}
		})
	}
}

func TestRulesEqualDetectsOrder(t *testing.T) {
	a := []NetworkRule{
		{TableFamily: "ip", Chain: "INPUT", RuleContent: "r1"},
		{TableFamily: "ip", Chain: "INPUT", RuleContent: "r2"},
	}
	if !rulesEqual(a, append([]NetworkRule(nil), a...)) {
		t.Fatal("expected identical rules to be equal")
	}
	// nft evaluates rules top to bottom, so a reorder is a change
	if rulesEqual(a, []NetworkRule{a[1], a[0]}) {
		t.Fatal("expected reordered rules to be detected")
	}
	if rulesEqual(a, []NetworkRule{a[0], {TableFamily: "ip", Chain: "INPUT", RuleContent: "changed"}}) {
		t.Fatal("expected changed rule to be detected")
	}
	if rulesEqual(a, a[:1]) {
		t.Fatal("expected length difference to be detected")
	}
	if !rulesEqual(nil, []NetworkRule{}) {
		t.Fatal("nil and empty should be equal")
	}
}

func TestGenerateRulesDeterministicOrder(t *testing.T) {
	ports := []tp.PortType{{Port: "80", Protocol: "TCP"}, {Port: "53", Protocol: "UDP"}, {Port: "9000", Protocol: "SCTP"}}
	var q []QuotaObj
	first := generateRules("Ingress", nil, ports, nil, "Block", "p", "", "", 0, &q, nil, false, "pod")
	for i := 0; i < 50; i++ {
		if got := generateRules("Ingress", nil, ports, nil, "Block", "p", "", "", 0, &q, nil, false, "pod"); !rulesEqual(first, got) {
			t.Fatalf("rule order changed between calls:\n%v\n%v", first, got)
		}
	}
}

func TestQuotasEqual(t *testing.T) {
	a := []QuotaObj{{Name: "q1", Limit: "1 mbytes"}, {Name: "q2", Limit: "2 mbytes"}}
	if !quotasEqual(a, []QuotaObj{a[1], a[0]}) {
		t.Fatal("expected equal regardless of order")
	}
	if quotasEqual(a, []QuotaObj{a[0], {Name: "q2", Limit: "3 mbytes"}}) {
		t.Fatal("expected limit change to be detected")
	}
	if quotasEqual(a, []QuotaObj{a[0], {Name: "q3", Limit: "2 mbytes"}}) {
		t.Fatal("expected name change to be detected")
	}
	// a policy-level quota is listed once per IP family; duplicates must not break equality
	dup := []QuotaObj{a[0], a[1], a[1]}
	if !quotasEqual(dup, append([]QuotaObj(nil), dup...)) || !quotasEqual(dup, a) {
		t.Fatal("expected duplicated quota names to compare equal")
	}
	if quotasEqual(a, []QuotaObj{a[0], a[0]}) {
		t.Fatal("expected a missing quota to be detected despite equal lengths")
	}
}

func TestApplyNFTablesSkipsWhenUnchanged(t *testing.T) {
	rules := []NetworkRule{{TableFamily: "ip", Chain: "INPUT", RuleContent: "r1"}}
	quotas := []QuotaObj{{Name: "q1", Limit: "1 mbytes"}}
	ne := &NetworkPolicyEnforcer{
		Rules:             rules,
		ActiveRules:       append([]NetworkRule(nil), rules...),
		ActiveQuotas:      append([]QuotaObj(nil), quotas...),
		ActiveChainPolicy: "accept",
		Initialized:       true,
	}
	applied, err := ne.applyNFTables(false, quotas)
	if err != nil || applied {
		t.Fatalf("expected skip without error, got applied=%v err=%v", applied, err)
	}
}

// helpers to build the expected expressions in the nftRuleExprs tests
func be16(v uint16) []byte { return binaryutil.BigEndian.PutUint16(v) }

func ifname(s string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, s)
	return b
}

// ifnameEnd is the exclusive interval end of an exact name: the padded name + 1
func ifnameEnd(s string) []byte {
	b := ifname(s)
	b[len(b)-1] = 1
	return b
}

func cmpEq(data []byte) expr.Any { return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data} }

func l4Dport(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		cmpEq([]byte{proto}),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
	}
}

func netAddr(nfproto byte, offset, size uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		cmpEq([]byte{nfproto}),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size},
	}
}

func masked(mask, network []byte) []expr.Any {
	return []expr.Any{
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(mask)), Mask: mask, Xor: make([]byte, len(mask))},
		cmpEq(network),
	}
}

var (
	accept    = &expr.Verdict{Kind: expr.VerdictAccept}
	drop      = &expr.Verdict{Kind: expr.VerdictDrop}
	lookupSet = &expr.Lookup{SourceRegister: 1, SetName: "__set%d", SetID: 1}
)

func cat(parts ...any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		switch v := p.(type) {
		case expr.Any:
			out = append(out, v)
		case []expr.Any:
			out = append(out, v...)
		}
	}
	return out
}

func TestNFTRuleExprs(t *testing.T) {
	logPrefix := &expr.Log{Key: 1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_GROUP, Group: 0, Data: []byte("p Egress Block host")}

	tests := []struct {
		name  string
		rule  string
		want  []expr.Any
		elems []nftables.SetElement // elements of the single anonymous set, if any
		key   nftables.SetDatatype
	}{
		{name: "single port", rule: "tcp dport 80 accept",
			want: cat(l4Dport(unix.IPPROTO_TCP), cmpEq(be16(80)), accept)},
		{name: "port range", rule: "udp dport 3000-4000 drop",
			want: cat(l4Dport(unix.IPPROTO_UDP), &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: be16(3000), ToData: be16(4000)}, drop)},
		{name: "sctp port", rule: "sctp dport 9000 accept",
			want: cat(l4Dport(unix.IPPROTO_SCTP), cmpEq(be16(9000)), accept)},
		{name: "port set with range", rule: "tcp dport { 80, 443, 8000-8100 } accept",
			want: cat(l4Dport(unix.IPPROTO_TCP), lookupSet, accept), key: nftables.TypeInetService,
			elems: []nftables.SetElement{{Key: be16(80)}, {Key: be16(81), IntervalEnd: true}, {Key: be16(443)}, {Key: be16(444), IntervalEnd: true},
				{Key: be16(8000)}, {Key: be16(8101), IntervalEnd: true}}},
		{name: "ipv4 host saddr", rule: "ip saddr 10.0.0.1 accept",
			want: cat(netAddr(unix.NFPROTO_IPV4, 12, 4), cmpEq([]byte{10, 0, 0, 1}), accept)},
		{name: "ipv4 cidr daddr", rule: "ip daddr 192.168.1.0/24 drop",
			want: cat(netAddr(unix.NFPROTO_IPV4, 16, 4), masked([]byte{255, 255, 255, 0}, []byte{192, 168, 1, 0}), drop)},
		{name: "ipv4 cidr not on network boundary is masked", rule: "ip daddr 10.1.2.3/8 drop",
			want: cat(netAddr(unix.NFPROTO_IPV4, 16, 4), masked([]byte{255, 0, 0, 0}, []byte{10, 0, 0, 0}), drop)},
		{name: "ipv6 cidr saddr", rule: "ip6 saddr fe80::/10 accept",
			want: cat(netAddr(unix.NFPROTO_IPV6, 8, 16),
				masked([]byte{0xff, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), accept)},
		{name: "ipv6 host daddr", rule: "ip6 daddr 2001:db8::1 drop",
			want: cat(netAddr(unix.NFPROTO_IPV6, 24, 16), cmpEq([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}), drop)},
		{name: "ipv4 cidr set", rule: "ip daddr { 10.0.0.0/8, 192.168.1.5 } drop",
			want: cat(netAddr(unix.NFPROTO_IPV4, 16, 4), lookupSet, drop), key: nftables.TypeIPAddr,
			elems: []nftables.SetElement{{Key: []byte{10, 0, 0, 0}}, {Key: []byte{11, 0, 0, 0}, IntervalEnd: true},
				{Key: []byte{192, 168, 1, 5}}, {Key: []byte{192, 168, 1, 6}, IntervalEnd: true}}},
		{name: "iifname exact", rule: `iifname "eth0" accept`,
			want: cat(&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, cmpEq(ifname("eth0")), accept)},
		{name: "oifname wildcard compares the prefix only", rule: `oifname "eth*" accept`,
			want: cat(&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, cmpEq([]byte("eth")), accept)},
		{name: "all-wildcard ifname matches every interface", rule: `oifname "*" tcp dport 80 accept`,
			want: cat(l4Dport(unix.IPPROTO_TCP), cmpEq(be16(80)), accept)},
		{name: "all-wildcard ifname in a set matches every interface", rule: `iifname { "eth0", "*" } accept`,
			want: cat(accept)},
		{name: "ifname set", rule: `iifname { "eth0", "lo" } accept`,
			want: cat(&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, lookupSet, accept), key: nftables.TypeIFName,
			elems: []nftables.SetElement{{Key: ifname("eth0")}, {Key: ifnameEnd("eth0"), IntervalEnd: true},
				{Key: ifname("lo")}, {Key: ifnameEnd("lo"), IntervalEnd: true}}},
		{name: "quota", rule: `quota name "quota_p_Egress_0" drop`,
			want: cat(&expr.Objref{Type: unix.NFT_OBJECT_QUOTA, Name: "quota_p_Egress_0"}, drop)},
		{name: "log prefix with spaces", rule: `log prefix "p Egress Block host" group 0 drop`,
			want: cat(logPrefix, drop)},
		{name: "ct state", rule: "ct state { established, related } accept",
			want: cat(&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: make([]byte, 4)},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)}, accept)},
		{name: "full generated rule", rule: `ip daddr 192.168.1.0/24 udp dport 3000-4000 log prefix "p Egress Block host" group 0 drop`,
			want: cat(netAddr(unix.NFPROTO_IPV4, 16, 4), masked([]byte{255, 255, 255, 0}, []byte{192, 168, 1, 0}),
				l4Dport(unix.IPPROTO_UDP), &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: be16(3000), ToData: be16(4000)}, logPrefix, drop)},
		{name: "bare verdict", rule: "accept", want: cat(accept)},
	}

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "kubearmor"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var setID uint32
			got, sets, err := nftRuleExprs(table, tt.rule, &setID)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("expressions mismatch\n got: %#v\nwant: %#v", got, tt.want)
			}
			if tt.elems == nil {
				if len(sets) != 0 {
					t.Fatalf("expected no sets, got %d", len(sets))
				}
				return
			}
			if len(sets) != 1 {
				t.Fatalf("expected 1 set, got %d", len(sets))
			}
			s := sets[0].set
			if !s.Anonymous || !s.Constant || !s.Interval || s.ID != 1 || s.Name != "__set%d" || s.KeyType != tt.key || s.Table != table {
				t.Fatalf("unexpected set definition: %+v", s)
			}
			if !reflect.DeepEqual(sets[0].elems, tt.elems) {
				t.Fatalf("set elements mismatch\n got: %v\nwant: %v", sets[0].elems, tt.elems)
			}
		})
	}
}

func TestNFTRuleExprsErrors(t *testing.T) {
	for _, rule := range []string{
		"foo accept",                             // unknown token
		"tcp dport 90-80 accept",                 // reversed range
		"tcp dport nosuchservice accept",         // unknown service
		"tcp sport 80 accept",                    // unsupported selector
		"tcp dport",                              // missing value
		"ip saddr 300.0.0.1 accept",              // invalid address
		"ip saddr fe80::1 accept",                // IPv6 address in an IPv4 match
		"ip6 daddr 10.0.0.1 accept",              // IPv4 address in an IPv6 match
		"ip ttl 64 accept",                       // unsupported ip selector
		`iifname "averyveryverylongname" accept`, // longer than IFNAMSIZ-1
		"iifname eth0 accept",                    // unquoted interface name
		"ct state { invalid } accept",            // unsupported ct state
		`quota "q1" drop`,                        // missing "name"
		`log group 0 drop`,                       // missing prefix
		`log prefix "x" group abc drop`,          // invalid group
	} {
		var setID uint32
		if _, _, err := nftRuleExprs(&nftables.Table{Name: "kubearmor"}, rule, &setID); err == nil {
			t.Errorf("expected an error for %q", rule)
		}
	}
}

func TestNFTRuleExprsSetIDs(t *testing.T) {
	// each anonymous set in a batch needs its own ID for the lookup to reference
	var setID uint32
	_, sets, err := nftRuleExprs(&nftables.Table{Name: "kubearmor"}, "ip daddr { 10.0.0.1, 10.0.0.2 } tcp dport { 80, 443 } accept", &setID)
	if err != nil || len(sets) != 2 || sets[0].set.ID != 1 || sets[1].set.ID != 2 || setID != 2 {
		t.Fatalf("expected two sets with IDs 1 and 2, got %d sets (err=%v)", len(sets), err)
	}
}

func TestTokenizeNFTRule(t *testing.T) {
	got := tokenizeNFTRule(`iifname { "eth0", "a b" } tcp dport { 80,443 } log prefix "p \"q\" r" group 0 drop`)
	want := []string{"iifname", "{", `"eth0"`, `"a b"`, "}", "tcp", "dport", "{", "80", "443", "}", "log", "prefix", `"p \"q\" r"`, "group", "0", "drop"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestParsePort(t *testing.T) {
	tests := []struct {
		in       string
		from, to uint16
	}{
		{"80", 80, 80},
		{"3000-4000", 3000, 4000},
		{"smtp", 25, 25}, // service name
	}
	for _, tt := range tests {
		r, err := parsePort("tcp", tt.in)
		if err != nil || !reflect.DeepEqual(r.from, be16(tt.from)) || !reflect.DeepEqual(r.to, be16(tt.to)) || r.mask != nil {
			t.Errorf("parsePort(%q) = %v, %v", tt.in, r, err)
		}
	}
}

func TestParseAddr(t *testing.T) {
	r, err := parseAddr("10.1.2.3/16", 4)
	if err != nil || !reflect.DeepEqual(r.from, []byte{10, 1, 0, 0}) || !reflect.DeepEqual(r.to, []byte{10, 1, 255, 255}) || !reflect.DeepEqual(r.mask, []byte{255, 255, 0, 0}) {
		t.Errorf("parseAddr /16 = %v, %v", r, err)
	}
	r, err = parseAddr("2001:db8::/127", 16)
	wantEnd := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	if err != nil || r.from[15] != 0 || !reflect.DeepEqual(r.to, wantEnd) {
		t.Errorf("parseAddr /127 = %v, %v", r, err)
	}
	r, err = parseAddr("0.0.0.0/0", 4)
	if err != nil || !reflect.DeepEqual(r.from, []byte{0, 0, 0, 0}) || !reflect.DeepEqual(r.to, []byte{255, 255, 255, 255}) {
		t.Errorf("parseAddr /0 = %v, %v", r, err)
	}
}

func TestParseIfname(t *testing.T) {
	r, err := parseIfname(`"eth0"`)
	if err != nil || !reflect.DeepEqual(r.from, ifname("eth0")) || !reflect.DeepEqual(r.to, ifname("eth0")) || r.mask != nil {
		t.Errorf("exact = %v, %v", r, err)
	}
	r, err = parseIfname(`"veth*"`)
	wantEnd := ifname("veth")
	for i := 4; i < len(wantEnd); i++ {
		wantEnd[i] = 0xff
	}
	if err != nil || !reflect.DeepEqual(r.from, ifname("veth")) || !reflect.DeepEqual(r.to, wantEnd) ||
		!reflect.DeepEqual(r.mask, append([]byte{0xff, 0xff, 0xff, 0xff}, make([]byte, 12)...)) {
		t.Errorf("wildcard = %v, %v", r, err)
	}
	if _, err := parseIfname(`"0123456789abcdef"`); err == nil { // 16 chars, no room for the NUL
		t.Error("expected error for a 16 char name")
	}
}

func TestIntervalElems(t *testing.T) {
	port := func(from, to uint16) valRange { return valRange{from: be16(from), to: be16(to)} }
	start := func(v uint16) nftables.SetElement { return nftables.SetElement{Key: be16(v)} }
	end := func(v uint16) nftables.SetElement { return nftables.SetElement{Key: be16(v), IntervalEnd: true} }

	tests := []struct {
		name   string
		ranges []valRange
		want   []nftables.SetElement
	}{
		{"disjoint, unsorted input", []valRange{port(443, 443), port(80, 80)}, []nftables.SetElement{start(80), end(81), start(443), end(444)}},
		{"overlapping and duplicates merge", []valRange{port(80, 80), port(79, 81), port(80, 80)}, []nftables.SetElement{start(79), end(82)}},
		{"adjacent ranges merge", []valRange{port(1, 2), port(3, 4)}, []nftables.SetElement{start(1), end(5)}},
		{"contained range", []valRange{port(10, 100), port(20, 30), port(101, 101)}, []nftables.SetElement{start(10), end(102)}},
		{"range to max has no end element", []valRange{port(65000, 65535), port(80, 80)}, []nftables.SetElement{start(80), end(81), start(65000)}},
		{"everything after max merges", []valRange{port(0, 65535), port(5, 6)}, []nftables.SetElement{start(0)}},
	}
	for _, tt := range tests {
		if got := intervalElems(tt.ranges); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s:\n got: %v\nwant: %v", tt.name, got, tt.want)
		}
	}
}

func TestNextKey(t *testing.T) {
	tests := []struct {
		in, want []byte
		overflow bool
	}{
		{[]byte{0, 1}, []byte{0, 2}, false},
		{[]byte{0, 0xff}, []byte{1, 0}, false},
		{[]byte{0xff, 0xff}, []byte{0, 0}, true},
	}
	for _, tt := range tests {
		in := append([]byte(nil), tt.in...)
		got, overflow := nextKey(in)
		if !reflect.DeepEqual(got, tt.want) || overflow != tt.overflow || !reflect.DeepEqual(in, tt.in) {
			t.Errorf("nextKey(%v) = %v, %v (input mutated: %v)", tt.in, got, overflow, !reflect.DeepEqual(in, tt.in))
		}
	}
}

func TestBuildKubeArmorLogNodeLevel(t *testing.T) {
	ne := &NetworkPolicyEnforcer{EndPointsLock: &sync.RWMutex{}, EndPoints: map[string]tp.EndPoint{
		"10.42.0.217": {NamespaceName: "default", EndPointName: "client", Labels: map[string]string{"app": "client"}},
	}}
	info := packetInfo{srcIP: "10.42.0.217", dstIP: "1.1.1.1", srcPort: 40000, dstPort: 443, protocol: 6}

	// a host rule applied to forwarded traffic reports the pod that sent the packet
	log := ne.buildKubeArmorLog(info, "fwd Egress Block node", strings.Fields("fwd Egress Block node"))
	if log.PodName != "client" || log.NamespaceName != "default" || log.Labels != "app=client" ||
		log.Type != "MatchedPolicy" || log.PolicyName != "fwd" || log.Action != "Block" || strings.Contains(log.Data, "QuotaLevel") {
		t.Fatalf("unexpected node-level log: %+v", log)
	}

	// host-level rules still don't map pod metadata
	if log := ne.buildKubeArmorLog(info, "fwd Egress Block host", strings.Fields("fwd Egress Block host")); log.PodName != "" {
		t.Fatalf("host-level log should not have pod metadata: %+v", log)
	}
}

func TestUpdateNetworkSecurityPoliciesListLimit(t *testing.T) {
	cidrs := func(n int) []tp.NetworkPeer {
		peers := make([]tp.NetworkPeer, n)
		for i := range peers {
			peers[i] = tp.NetworkPeer{IPBlock: &tp.IPBlock{CIDR: fmt.Sprintf("10.%d.%d.1/32", i/256, i%256)}}
		}
		return peers
	}
	ports := func(n int) []tp.PortType {
		list := make([]tp.PortType, n)
		for i := range list {
			list[i] = tp.PortType{Port: strconv.Itoa(2*i + 1)}
		}
		return list
	}

	tests := []struct {
		name     string
		cidrs    int
		ports    int
		wantRule bool
	}{
		{name: "CIDRs at the limit", cidrs: maxEntriesPerList, wantRule: true},
		{name: "CIDRs over the limit", cidrs: maxEntriesPerList + 1, wantRule: false},
		{name: "ports at the limit", ports: maxEntriesPerList, wantRule: true},
		{name: "ports over the limit", ports: maxEntriesPerList + 1, wantRule: false},
		{name: "ports over the limit with CIDRs", cidrs: 1, ports: maxEntriesPerList + 1, wantRule: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// no nftables connection: rules are generated, the apply fails and is only logged
			ne := &NetworkPolicyEnforcer{Logger: &fd.Feeder{}, RulesLock: &sync.RWMutex{}, QuotasLock: &sync.Mutex{}, EndPointsLock: &sync.RWMutex{}}
			policy := tp.NetworkSecurityPolicy{
				Metadata: map[string]string{"policyName": "big"},
				Spec: tp.NetworkSecuritySpec{
					NodeSelector: tp.NodeSelectorType{Identities: []string{"kubernetes.io/hostname=node"}},
					Action:       "Block",
					Ingress:      []tp.IngressType{{From: cidrs(tt.cidrs), Ports: ports(tt.ports), Action: "Block"}},
					Egress:       []tp.EgressType{{To: cidrs(tt.cidrs), Ports: ports(tt.ports), Action: "Block"}},
				},
			}
			ne.UpdateNetworkSecurityPolicies([]tp.NetworkSecurityPolicy{policy}, nil, nil)

			for _, dir := range []string{"Ingress", "Egress"} {
				got := slices.ContainsFunc(ne.Rules, func(r NetworkRule) bool {
					return strings.Contains(r.RuleContent, `"big `+dir+` Block host"`)
				})
				if got != tt.wantRule {
					t.Errorf("%s rule generated = %v, want %v", dir, got, tt.wantRule)
				}
			}
		})
	}
}

func TestUpdateNetworkSecurityPoliciesSkipsNodeIPs(t *testing.T) {
	// 127.0.0.1 is always a node address, like the pod IP of a hostNetwork pod
	endpoints := []tp.EndPoint{
		{EndPointName: "hostnet", PodIP: "127.0.0.1"},
		{EndPointName: "web", PodIP: "10.42.0.5"},
	}
	ne := &NetworkPolicyEnforcer{Logger: &fd.Feeder{}, RulesLock: &sync.RWMutex{}, QuotasLock: &sync.Mutex{}, EndPointsLock: &sync.RWMutex{}}
	policy := tp.NetworkSecurityPolicy{
		Metadata: map[string]string{"policyName": "fwd"},
		Spec: tp.NetworkSecuritySpec{
			NodeSelector:   tp.NodeSelectorType{Identities: []string{"kubernetes.io/hostname=node"}},
			Action:         "Block",
			ApplyOnForward: true,
			Egress:         []tp.EgressType{{To: []tp.NetworkPeer{{IPBlock: &tp.IPBlock{CIDR: "1.1.1.0/24"}}}, Action: "Block"}},
		},
	}
	ne.UpdateNetworkSecurityPolicies([]tp.NetworkSecurityPolicy{policy}, endpoints, nil)

	if _, ok := ne.EndPoints["127.0.0.1"]; ok || len(ne.EndPoints) != 1 {
		t.Errorf("hostNetwork pod should not be mapped, got endpoints %v", ne.EndPoints)
	}
	want := NetworkRule{TableFamily: "ip", Chain: "FORWARD", RuleContent: `ip saddr 10.42.0.5 ip daddr 1.1.1.0/24 log prefix "fwd Egress Block node" group 0 drop`}
	if !slices.Contains(ne.Rules, want) {
		t.Errorf("expected forward rule %v without the node address, got %v", want, ne.Rules)
	}
}

func TestUpdateNetworkSecurityPoliciesSkipsInvalidQuota(t *testing.T) {
	ne := &NetworkPolicyEnforcer{Logger: &fd.Feeder{}, RulesLock: &sync.RWMutex{}, QuotasLock: &sync.Mutex{}, EndPointsLock: &sync.RWMutex{}}
	policy := tp.NetworkSecurityPolicy{
		Metadata: map[string]string{"policyName": "pod-bad-quota"},
		Spec: tp.NetworkSecuritySpec{
			Selector: tp.SelectorType{Identities: []string{"app=web"}},
			Action:   "Block",
			Egress:   []tp.EgressType{{Limit: "10XB", Duration: "1h"}},
		},
	}
	endpoints := []tp.EndPoint{{EndPointName: "web", PodIP: "10.42.0.5", Identities: []string{"app=web"}}}
	ne.UpdateNetworkSecurityPolicies([]tp.NetworkSecurityPolicy{policy}, endpoints, nil)

	for _, r := range ne.Rules {
		if r.TableFamily == "inet" && r.Chain == "FORWARD" {
			t.Fatalf("invalid pod quota must not emit a FORWARD rule, got %v", r)
		}
	}
}
