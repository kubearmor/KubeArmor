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
		{name: "loopback allowed for port-forward", srcIP: "127.0.0.1", dstIP: "127.0.0.1", want: false},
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
