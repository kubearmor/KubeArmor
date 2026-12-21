// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSearchMountpointFromHost(t *testing.T) {
	tests := []struct {
		name      string
		mountinfo string
		want      string
	}{
		{
			name: "unified cgroup v2",
			mountinfo: `28 22 0:25 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
`,
			want: "/sys/fs/cgroup",
		},
		{
			name: "hybrid cgroup v1+v2 (Ubuntu 20.04 / Debian 11 / RHEL 8)",
			mountinfo: `29 23 0:25 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:4 - tmpfs tmpfs ro,mode=755
30 29 0:26 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:5 - cgroup2 cgroup2 rw,nsdelegate
31 29 0:27 / /sys/fs/cgroup/systemd rw,nosuid,nodev,noexec,relatime shared:6 - cgroup cgroup rw,xattr,name=systemd
`,
			want: "/sys/fs/cgroup/unified",
		},
		{
			name: "k8s pod private cgroup namespace viewing host /proc/1/mountinfo",
			mountinfo: `42 40 0:28 /../../../.. /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:7 - cgroup2 cgroup2 rw,nsdelegate
`,
			want: "/sys/fs/cgroup",
		},
		{
			name: "k8s pod private cgroup namespace on hybrid cgroup v1+v2 host",
			mountinfo: `29 23 0:25 / /sys/fs/cgroup ro - tmpfs tmpfs ro
42 29 0:28 /../../.. /sys/fs/cgroup/unified rw,nosuid,nodev,noexec shared:7 - cgroup2 cgroup2 rw,nsdelegate
`,
			want: "/sys/fs/cgroup/unified",
		},
		{
			name: "container namespaced cgroup2 ignored when host root exists",
			mountinfo: `100 22 0:25 /kubepods/burstable/pod1 /sys/fs/cgroup ro,nosuid - cgroup2 cgroup2 rw
101 22 0:25 / /host/cgroup rw,nosuid - cgroup2 cgroup2 rw
`,
			want: "/host/cgroup",
		},
		{
			name: "pure cgroup v1 with no cgroup2",
			mountinfo: `29 23 0:25 / /sys/fs/cgroup ro - tmpfs tmpfs ro
31 29 0:27 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu
`,
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "mountinfo")
			if err := os.WriteFile(p, []byte(tc.mountinfo), 0600); err != nil {
				t.Fatal(err)
			}
			if got := searchMountpointFromHost(p); got != tc.want {
				t.Fatalf("searchMountpointFromHost() = %q, want %q", got, tc.want)
			}
		})
	}
}
