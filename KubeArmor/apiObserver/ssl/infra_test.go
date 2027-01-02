// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package ssl

import "testing"

func TestCgroupIsContainer(t *testing.T) {
	cases := map[string]bool{
		"0::/system.slice/containerd.service\n":                             false,
		"0::/system.slice/docker.service\n":                                 false,
		"0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-abc.scope\n": true,
		"12:cpu:/docker/abcdef\n":                                           true,
		"0::/system.slice/docker-abc.scope\n":                               true,
		"0::/kubepods/besteffort/pod1/crio-abc\n":                           true,
	}
	for in, want := range cases {
		if got := cgroupIsContainer(in); got != want {
			t.Errorf("cgroupIsContainer(%q)=%v want %v", in, got, want)
		}
	}
}
