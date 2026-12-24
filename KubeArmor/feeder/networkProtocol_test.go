// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import "testing"

func TestFetchProtocol(t *testing.T) {
	cases := []struct {
		resource string
		want     string
	}{
		// BPF-LSM events (one key per event)
		{"protocol=TCP type=SOCK_STREAM", "tcp"},
		{"protocol=UDP type=SOCK_DGRAM", "udp"},
		{"protocol=ICMP type=SOCK_RAW", "icmp"},
		{"protocol=IPv6-ICMP type=SOCK_RAW", "icmpv6"},
		{"protocol=SCTP type=SOCK_STREAM|SOCK_SEQPACKET", "sctp"},
		{"type=SOCK_STREAM", "stream"},
		{"type=SOCK_DGRAM", "dgram"},
		{"type=SOCK_RAW", "raw"},
		{"domain=AF_UNIX type=SOCK_STREAM", "stream"},
		{"domain=AF_NETLINK type=SOCK_RAW", "raw"},
		// system monitor socket() logs: protocol 0 is TCP/UDP only for IP sockets
		{"domain=AF_INET type=SOCK_STREAM protocol=HOPOPT", "tcp"},
		{"domain=AF_INET6 type=SOCK_DGRAM protocol=HOPOPT", "udp"},
		{"domain=AF_UNIX type=SOCK_STREAM protocol=HOPOPT", "stream"},
		{"domain=AF_UNIX type=SOCK_DGRAM protocol=HOPOPT", "dgram"},
		{"type=SOCK_STREAM protocol=HOPOPT", "tcp"},
	}
	for _, c := range cases {
		if got := fetchProtocol(c.resource); got != c.want {
			t.Errorf("fetchProtocol(%q) = %q, want %q", c.resource, got, c.want)
		}
	}
}

func TestFetchAddressFamily(t *testing.T) {
	cases := []struct {
		resource string
		want     string
		ip       bool
	}{
		{"domain=AF_UNIX type=SOCK_STREAM", "af_unix", false},
		{"domain=AF_RDS", "af_rds", false},
		{"domain=AF_INET type=SOCK_STREAM protocol=TCP", "af_inet", true},
		{"domain=AF_INET6 type=SOCK_DGRAM protocol=UDP", "af_inet6", true},
		{"protocol=TCP type=SOCK_STREAM", "", true},
		{"", "", true},
	}
	for _, c := range cases {
		if got := fetchAddressFamily(c.resource); got != c.want {
			t.Errorf("fetchAddressFamily(%q) = %q, want %q", c.resource, got, c.want)
		}
		if got := isIPFamily(c.resource); got != c.ip {
			t.Errorf("isIPFamily(%q) = %v, want %v", c.resource, got, c.ip)
		}
	}
}
