// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestGetFromSource(t *testing.T) {
	tests := []struct {
		src    tp.MatchSourceType
		source string
		isDir  bool
		ok     bool
	}{
		{tp.MatchSourceType{Path: "/usr/bin/cat"}, "/usr/bin/cat", false, true},
		{tp.MatchSourceType{Dir: "/abc/dev/"}, "/abc/dev/", true, true},
		{tp.MatchSourceType{Dir: "/abc/dev"}, "/abc/dev/", true, true},
		{tp.MatchSourceType{}, "", false, false},
	}
	for _, tc := range tests {
		source, isDir, ok := getFromSource(tc.src)
		if source != tc.source || isDir != tc.isDir || ok != tc.ok {
			t.Errorf("getFromSource(%+v) = (%q, %v, %v), want (%q, %v, %v)", tc.src, source, isDir, ok, tc.source, tc.isDir, tc.ok)
		}
	}
}

func TestMatchSourceDir(t *testing.T) {
	nonRecursive := tp.MatchPolicy{IsFromSource: true, SourceDir: true, Source: "/abc/dev/"}
	recursive := tp.MatchPolicy{IsFromSource: true, SourceDir: true, SourceRecursive: true, Source: "/abc/dev/"}

	tests := []struct {
		name   string
		policy tp.MatchPolicy
		exe    []string
		want   bool
	}{
		{"direct child", nonRecursive, []string{"/abc/dev/tool"}, true},
		{"nested child without recursive", nonRecursive, []string{"/abc/dev/sub/tool"}, false},
		{"nested child with recursive", recursive, []string{"/abc/dev/sub/tool"}, true},
		{"directory itself", recursive, []string{"/abc/dev/"}, false},
		{"sibling with common prefix", recursive, []string{"/abc/devtools/tool"}, false},
		{"outside directory", recursive, []string{"/usr/bin/cat"}, false},
		{"parent matches", nonRecursive, []string{"/abc/dev/tool", "/bin/bash"}, true},
		{"process matches", nonRecursive, []string{"/bin/bash", "/abc/dev/tool"}, true},
		{"empty", nonRecursive, []string{""}, false},
	}
	for _, tc := range tests {
		if got := matchSourceDir(tc.policy, tc.exe...); got != tc.want {
			t.Errorf("%s: matchSourceDir(%v) = %v, want %v", tc.name, tc.exe, got, tc.want)
		}
	}
}
