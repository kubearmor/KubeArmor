// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import "testing"

func TestSocketDomainNames(t *testing.T) {
	cases := []struct {
		name string
		num  uint32
		ok   bool
	}{
		{"AF_UNIX", 1, true},
		{"af_unix", 1, true},
		{"AF_LOCAL", 1, true},
		{"AF_INET", 2, true},
		{"AF_INET6", 10, true},
		{"AF_NETLINK", 16, true},
		{"AF_PACKET", 17, true},
		{"AF_RDS", 21, true},
		{"AF_VSOCK", 40, true},
		{"AF_XDP", 44, true},
		{"AF_NOPE", 0, false},
		{"tcp", 0, false},
	}
	for _, c := range cases {
		num, ok := GetSocketDomainNumber(c.name)
		if num != c.num || ok != c.ok {
			t.Errorf("GetSocketDomainNumber(%q) = %d, %v, want %d, %v", c.name, num, ok, c.num, c.ok)
		}
		back := "AF_UNIX"
		if c.name != "AF_LOCAL" && c.name != "af_unix" {
			back = c.name
		}
		if ok && GetSocketDomain(num) != back {
			t.Errorf("GetSocketDomain(%d) = %q, want %q", num, GetSocketDomain(num), back)
		}
	}
}
