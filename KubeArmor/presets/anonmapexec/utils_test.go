// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package anonmapexec

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseMemoryFlags(t *testing.T) {
	tests := []struct {
		name string
		flag uint64
		want string
	}{
		{"shared", unix.MAP_SHARED, "MAP_SHARED"},
		{"private", unix.MAP_PRIVATE, "MAP_PRIVATE"},
		{"fixed", unix.MAP_FIXED, "MAP_FIXED"},
		{"anonymous", unix.MAP_ANONYMOUS, "MAP_ANONYMOUS"},
		{"growsdown", unix.MAP_GROWSDOWN, "MAP_GROWSDOWN"},
		{"denywrite", unix.MAP_DENYWRITE, "MAP_DENYWRITE"},
		{"executable is not growsdown", unix.MAP_EXECUTABLE, ""},
		{"private anonymous growsdown", unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_GROWSDOWN, "MAP_PRIVATE|MAP_ANONYMOUS|MAP_GROWSDOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseMemoryFlags(tt.flag); got != tt.want {
				t.Errorf("ParseMemoryFlags(%#x) = %q, want %q", tt.flag, got, tt.want)
			}
		})
	}
}
