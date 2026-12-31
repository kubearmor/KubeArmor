// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"strings"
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
		// longer than the enforcer can match
		{tp.MatchSourceType{Dir: "/" + strings.Repeat("a", tp.MaxSourceDirLen-1)}, "", false, false},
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

func TestSortBySourceSpecificity(t *testing.T) {
	policies := []tp.MatchPolicy{
		{PolicyName: "global", Operation: "File"},
		{PolicyName: "opt-rec", Operation: "File", IsFromSource: true, SourceDir: true, SourceRecursive: true, Source: "/opt/"},
		{PolicyName: "device", Operation: "Device"},
		{PolicyName: "bin-rec", Operation: "File", IsFromSource: true, SourceDir: true, SourceRecursive: true, Source: "/opt/bin/"},
		{PolicyName: "bin", Operation: "Network", IsFromSource: true, SourceDir: true, Source: "/opt/bin/"},
		{PolicyName: "path", Operation: "Process", IsFromSource: true, Source: "/opt/bin/app"},
	}
	sortBySourceSpecificity(policies)

	var got []string
	for _, policy := range policies {
		got = append(got, policy.PolicyName)
	}
	want := "path bin bin-rec opt-rec global device"
	if strings.Join(got, " ") != want {
		t.Errorf("got order %v, want %s", got, want)
	}
}

func TestUpdateMatchedPolicyDirSourcePrecedence(t *testing.T) {
	optAudit := tp.FileDirectoryType{Directory: "/test-dir/", Recursive: true, Action: "Audit", FromSource: []tp.MatchSourceType{{Dir: "/opt/", Recursive: true}}}

	tests := []struct {
		name           string
		enforcer       string
		dirs           []tp.FileDirectoryType
		log            tp.Log
		wantType       string
		wantPolicyName string
		wantAction     string
	}{
		{
			name: "fromSource path Allow takes precedence over a dir Audit listed before it",
			dirs: []tp.FileDirectoryType{optAudit,
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/opt/bin/app"}}}},
			log:      fileLog("/opt/bin/app", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType: "",
		},
		{
			name: "more specific dir Allow takes precedence over a dir Audit for the same target",
			dirs: []tp.FileDirectoryType{optAudit,
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Dir: "/opt/bin/"}}}},
			log:      fileLog("/opt/bin/app", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType: "",
		},
		{
			name: "less specific dir rules still apply to other targets",
			dirs: []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Dir: "/opt/bin/"}}},
				{Directory: "/test-dir/secret/", Recursive: true, Action: "Audit", FromSource: []tp.MatchSourceType{{Dir: "/opt/", Recursive: true}}}},
			log:            fileLog("/opt/bin/app", "/test-dir/secret/key", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir",
			wantAction:     "Audit",
		},
		{
			name: "dir Allow is enforced with BPF-LSM",
			dirs: []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Dir: "/opt/bin/"}}}},
			log:            fileLog("/opt/bin/app", "/etc/other", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "DefaultPosture",
			wantAction:     "Audit",
		},
		{
			name:     "dir Allow is skipped with AppArmor",
			enforcer: "AppArmor",
			dirs: []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Dir: "/opt/bin/"}}}},
			log:      fileLog("/opt/bin/app", "/etc/other", "O_RDONLY", "Passed", ""),
			wantType: "HostLog",
		},
		{
			name:           "dir Audit still applies with AppArmor",
			enforcer:       "AppArmor",
			dirs:           []tp.FileDirectoryType{optAudit},
			log:            fileLog("/opt/bin/app", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir",
			wantAction:     "Audit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fd := newHostPolicyFeeder(t, []tp.HostSecurityPolicy{hostPolicy("test-dir", tt.dirs, nil)}, tp.DefaultPosture{})
			fd.Enforcer = "BPFLSM"
			if tt.enforcer != "" {
				fd.Enforcer = tt.enforcer
			}

			got := fd.UpdateMatchedPolicy(tt.log)

			if got.Type != tt.wantType || got.PolicyName != tt.wantPolicyName || got.Action != tt.wantAction {
				t.Errorf("got Type=%q PolicyName=%q Action=%q, want Type=%q PolicyName=%q Action=%q",
					got.Type, got.PolicyName, got.Action, tt.wantType, tt.wantPolicyName, tt.wantAction)
			}
		})
	}
}
