// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package networkpolicyenforcer

import (
	"fmt"
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var quotas []QuotaObj
			rules := generateRules(tt.direction, tt.peers, tt.ports, tt.ifaces, tt.action, tt.policyName, tt.limit, tt.duration, tt.ruleIdx, &quotas, tt.podIPs, tt.isPodPolicy, tt.policyLevel)

			if len(rules) != len(tt.expected) {
				t.Fatalf("expected %d rules, got %d", len(tt.expected), len(rules))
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
