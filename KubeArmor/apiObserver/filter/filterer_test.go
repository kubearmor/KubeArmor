// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package filter

import "testing"

func TestIsHealthProbe(t *testing.T) {
	f := NewFilterer()
	defer f.Stop()

	tests := []struct {
		name         string
		url          string
		userAgent    string
		responseBody string
		want         bool
	}{
		{name: "exact /health", url: "/health", want: true},
		{name: "trailing slash /health/", url: "/health/", want: true},
		{name: "query /health?full=1", url: "/health?full=1", want: true},
		{name: "exact /healthz", url: "/healthz", want: true},
		{name: "subpath /readyz/check", url: "/readyz/check", want: true},
		{name: "exact /livez", url: "/livez", want: true},
		{name: "kube-probe UA", url: "/custom", userAgent: "kube-probe/1.30", want: true},
		{name: "GoogleHC UA", url: "/", userAgent: "GoogleHC/1.0", want: true},
		{name: "prefix collision /healthcare", url: "/healthcare", want: false},
		{name: "prefix collision /healthcheck", url: "/healthcheck", want: false},
		{name: "body with health key not dropped", url: "/api/v1/patients", responseBody: `{"health":["good"]}`, want: false},
		{name: "normal api path", url: "/api/v1/orders", userAgent: "curl/8.0", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.IsHealthProbe(tc.url, tc.userAgent, tc.responseBody); got != tc.want {
				t.Fatalf("IsHealthProbe(%q, %q, %q) = %v, want %v", tc.url, tc.userAgent, tc.responseBody, got, tc.want)
			}
		})
	}
}

func TestIsLoopbackTraffic(t *testing.T) {
	f := NewFilterer()
	defer f.Stop()

	tests := []struct {
		name  string
		srcIP string
		dstIP string
		want  bool
	}{
		{name: "private 192.168 LAN allowed", srcIP: "192.168.1.10", dstIP: "192.168.1.20", want: false},
		{name: "pod CIDR 10.x allowed", srcIP: "10.244.0.5", dstIP: "10.96.0.1", want: false},
		{name: "IPv4 loopback dropped", srcIP: "127.0.0.1", dstIP: "127.0.0.1", want: true},
		{name: "IPv6 loopback dropped", srcIP: "::1", dstIP: "10.42.0.5", want: true},
		{name: "IPv4-mapped loopback dropped", srcIP: "::ffff:127.0.0.1", dstIP: "10.42.0.5", want: true},
		{name: "unresolved allowed", srcIP: "", dstIP: "0.0.0.0", want: false},
		{name: "link-local dropped", srcIP: "10.244.0.5", dstIP: "169.254.169.254", want: true},
		{name: "multicast dropped", srcIP: "10.244.0.5", dstIP: "224.0.0.251", want: true},
		{name: "broadcast dropped", srcIP: "10.244.0.5", dstIP: "255.255.255.255", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.IsLoopbackTraffic(tc.srcIP, tc.dstIP); got != tc.want {
				t.Fatalf("IsLoopbackTraffic(%q, %q) = %v, want %v", tc.srcIP, tc.dstIP, got, tc.want)
			}
		})
	}
}

func TestIsDuplicateSeqID(t *testing.T) {
	f := NewFilterer()
	defer f.Stop()

	// Same request observed on client side (Service VIP) and server side (Pod IP) with same seqID=1 -> deduped.
	if f.IsDuplicate("10.42.0.10", "10.43.0.50", 54321, 80, 1, "GET", "/get", "200") {
		t.Fatal("first observation should not be duplicate")
	}
	if !f.IsDuplicate("10.42.0.10", "10.42.0.20", 54321, 8080, 1, "GET", "/get", "200") {
		t.Fatal("same-node server observation with identical seqID should be duplicate")
	}

	// Second request on same keep-alive/HTTP2/gRPC connection (seqID=3) -> NOT duplicate.
	if f.IsDuplicate("10.42.0.10", "10.43.0.50", 54321, 80, 3, "GET", "/get", "200") {
		t.Fatal("distinct request on same connection (seqID=3) must not be dropped as duplicate")
	}
}

func TestIsLoopbackTrafficObserveLoopbackEnabled(t *testing.T) {
	f := NewFilterer()
	defer f.Stop()
	f.SetObserveLoopback(true)

	tests := []struct {
		name  string
		srcIP string
		dstIP string
		want  bool
	}{
		{name: "IPv4 loopback allowed", srcIP: "127.0.0.1", dstIP: "127.0.0.1", want: false},
		{name: "IPv6 loopback allowed", srcIP: "::1", dstIP: "::1", want: false},
		{name: "IPv4-mapped loopback allowed", srcIP: "::ffff:127.0.0.1", dstIP: "127.0.0.1", want: false},
		{name: "link-local still dropped", srcIP: "10.0.0.1", dstIP: "169.254.169.254", want: true},
		{name: "multicast still dropped", srcIP: "10.0.0.1", dstIP: "224.0.0.251", want: true},
		{name: "broadcast still dropped", srcIP: "10.0.0.1", dstIP: "255.255.255.255", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.IsLoopbackTraffic(tc.srcIP, tc.dstIP); got != tc.want {
				t.Fatalf("IsLoopbackTraffic(%q, %q) with observeLoopback=true = %v, want %v", tc.srcIP, tc.dstIP, got, tc.want)
			}
		})
	}
}

func TestIsInfrastructureTrafficKubeArmorControlPlane(t *testing.T) {
	f := NewFilterer()
	defer f.Stop()

	infraCases := []string{
		"protobuf.APIObserverService",
		"feeder.LogService",
		"policy.PolicyService",
		"policy.ProbeService",
		"state_agent.StateAgent",
		"kvm.KVM",
	}
	for _, svc := range infraCases {
		if !f.IsInfrastructureTraffic("", svc) {
			t.Errorf("expected KubeArmor gRPC service %q to be filtered as infrastructure traffic", svc)
		}
	}

	workloadCases := []string{
		"proto.Greeter",
		"ping.PingService",
		"hipstershop.CartService",
	}
	for _, svc := range workloadCases {
		if f.IsInfrastructureTraffic("", svc) {
			t.Errorf("workload gRPC service %q must not be filtered as infrastructure traffic", svc)
		}
	}
}
