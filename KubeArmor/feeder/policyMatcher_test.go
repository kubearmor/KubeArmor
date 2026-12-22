// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"slices"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

const testHost = "test-host"

// newHostPolicyFeeder returns a feeder with the given host policies loaded into the policy matcher
func newHostPolicyFeeder(t *testing.T, policies []tp.HostSecurityPolicy, defaultPosture tp.DefaultPosture) *Feeder {
	t.Helper()

	origHost := cfg.GlobalCfg.Host
	origFilePosture := cfg.GlobalCfg.DefaultFilePosture
	origNetworkPosture := cfg.GlobalCfg.DefaultNetworkPosture
	t.Cleanup(func() {
		cfg.GlobalCfg.Host = origHost
		cfg.GlobalCfg.DefaultFilePosture = origFilePosture
		cfg.GlobalCfg.DefaultNetworkPosture = origNetworkPosture
	})
	cfg.GlobalCfg.Host = testHost
	cfg.GlobalCfg.DefaultFilePosture = "audit"
	cfg.GlobalCfg.DefaultNetworkPosture = "audit"

	fd := &Feeder{
		SecurityPolicies:     map[string]tp.MatchPolicies{},
		SecurityPoliciesLock: new(sync.RWMutex),
		DefaultPostures:      map[string]tp.DefaultPosture{"": defaultPosture},
		DefaultPosturesLock:  new(sync.RWMutex),
	}
	fd.Enforcer = "AppArmor"
	fd.EnforcerLock = new(sync.RWMutex)
	fd.Node = &tp.Node{
		NodeName:                 testHost,
		PolicyEnabled:            tp.KubeArmorPolicyEnabled,
		FileVisibilityEnabled:    true,
		NetworkVisibilityEnabled: true,
	}

	fd.UpdateHostSecurityPolicies("ADDED", policies)

	return fd
}

// hostPolicy returns a host policy with the given file directory and network protocol rules
func hostPolicy(name string, dirs []tp.FileDirectoryType, protocols []tp.NetworkProtocolType) tp.HostSecurityPolicy {
	return tp.HostSecurityPolicy{
		Metadata: map[string]string{"policyName": name},
		Spec: tp.HostSecuritySpec{
			File:    tp.FileType{MatchDirectories: dirs},
			Network: tp.NetworkType{MatchProtocols: protocols},
		},
	}
}

func fileLog(proc, resource, flags, result, tty string) tp.Log {
	return tp.Log{
		Operation:         "File",
		ProcessName:       proc,
		ParentProcessName: "/usr/bin/bash",
		Source:            proc,
		Resource:          resource,
		Data:              "syscall=SYS_OPENAT fd=-100 flags=" + flags,
		Result:            result,
		TTY:               tty,
	}
}

func networkLog(proc, result string) tp.Log {
	return tp.Log{
		Operation:         "Network",
		ProcessName:       proc,
		ParentProcessName: "/usr/bin/bash",
		Source:            proc + " example.com",
		Resource:          "domain=AF_INET type=SOCK_STREAM protocol=TCP",
		Data:              "syscall=SYS_SOCKET",
		Result:            result,
	}
}

func TestUpdateMatchedPolicyFromSourcePrecedence(t *testing.T) {
	ptsFalse := false

	// the global rule is defined before the fromSource rule on purpose, so the test also covers
	// the fromSource rules being evaluated first regardless of their order in the policy
	auditWithAllowedSources := hostPolicy("test-dir-audit", []tp.FileDirectoryType{
		{Directory: "/test-dir/", Recursive: true, Action: "Audit"},
		{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
	}, nil)

	tests := []struct {
		name           string
		policies       []tp.HostSecurityPolicy
		defaultPosture tp.DefaultPosture
		log            tp.Log
		wantType       string
		wantPolicyName string
		wantAction     string
	}{
		{
			name:     "fromSource Allow takes precedence over global Audit",
			policies: []tp.HostSecurityPolicy{auditWithAllowedSources},
			log:      fileLog("/usr/bin/head", "/test-dir/file", "O_RDONLY", "Passed", ""),
			// allowed host events are dropped
			wantType: "",
		},
		{
			name:           "global Audit applies to other sources",
			policies:       []tp.HostSecurityPolicy{auditWithAllowedSources},
			log:            fileLog("/usr/bin/cat", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-audit",
			wantAction:     "Audit",
		},
		{
			name: "fromSource Allow does not override another fromSource rule",
			policies: []tp.HostSecurityPolicy{hostPolicy("test-dir-secret", []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
				{Directory: "/test-dir/secret/", Recursive: true, Action: "Audit", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
			}, nil)},
			log:            fileLog("/usr/bin/head", "/test-dir/secret/key", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-secret",
			wantAction:     "Audit",
		},
		{
			name: "fromSource Audit does not hide global Block on a blocked event",
			policies: []tp.HostSecurityPolicy{hostPolicy("test-dir-block", []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Block"},
				{Directory: "/test-dir/", Recursive: true, Action: "Audit", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
			}, nil)},
			log:            fileLog("/usr/bin/head", "/test-dir/file", "O_RDONLY", "Permission denied", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-block",
			wantAction:     "Block",
		},
		{
			name: "fromSource Allow with pts false does not hide global Audit without a tty",
			policies: []tp.HostSecurityPolicy{hostPolicy("test-dir-pts", []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Audit"},
				{Directory: "/test-dir/", Recursive: true, Action: "Allow", Pts: &ptsFalse, FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
			}, nil)},
			log:            fileLog("/usr/bin/head", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-pts",
			wantAction:     "Audit",
		},
		{
			name: "fromSource readOnly Allow does not hide global Block on a blocked write",
			policies: []tp.HostSecurityPolicy{hostPolicy("test-dir-readonly", []tp.FileDirectoryType{
				{Directory: "/test-dir/", Recursive: true, Action: "Block"},
				{Directory: "/test-dir/", Recursive: true, ReadOnly: true, Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/head"}}},
			}, nil)},
			log:            fileLog("/usr/bin/head", "/test-dir/file", "O_WRONLY", "Permission denied", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-readonly",
			wantAction:     "Block",
		},
		{
			name:           "fromSource Allow does not hide global Audit when the default posture is allow",
			policies:       []tp.HostSecurityPolicy{auditWithAllowedSources},
			defaultPosture: tp.DefaultPosture{FileAction: "allow"},
			log:            fileLog("/usr/bin/head", "/test-dir/file", "O_RDONLY", "Passed", ""),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "test-dir-audit",
			wantAction:     "Audit",
		},
		{
			name: "fromSource network Allow takes precedence over global Audit",
			policies: []tp.HostSecurityPolicy{hostPolicy("tcp-audit", nil, []tp.NetworkProtocolType{
				{Protocol: "tcp", Action: "Audit"},
				{Protocol: "tcp", Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/curl"}}},
			})},
			log:      networkLog("/usr/bin/curl", "Passed"),
			wantType: "",
		},
		{
			name: "global network Audit applies to other sources",
			policies: []tp.HostSecurityPolicy{hostPolicy("tcp-audit", nil, []tp.NetworkProtocolType{
				{Protocol: "tcp", Action: "Audit"},
				{Protocol: "tcp", Action: "Allow", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/curl"}}},
			})},
			log:            networkLog("/usr/bin/wget", "Passed"),
			wantType:       "MatchedHostPolicy",
			wantPolicyName: "tcp-audit",
			wantAction:     "Audit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fd := newHostPolicyFeeder(t, tt.policies, tt.defaultPosture)

			got := fd.UpdateMatchedPolicy(tt.log)

			if got.Type != tt.wantType || got.PolicyName != tt.wantPolicyName || got.Action != tt.wantAction {
				t.Errorf("got Type=%q PolicyName=%q Action=%q, want Type=%q PolicyName=%q Action=%q",
					got.Type, got.PolicyName, got.Action, tt.wantType, tt.wantPolicyName, tt.wantAction)
			}
		})
	}
}

func TestUpdateMatchedPolicyNetworkBlockSetsATags(t *testing.T) {
	fd := &Feeder{
		BaseFeeder: BaseFeeder{
			EnforcerLock: new(sync.RWMutex),
		},
		SecurityPolicies:     make(map[string]tp.MatchPolicies),
		SecurityPoliciesLock: new(sync.RWMutex),
		DefaultPostures:      make(map[string]tp.DefaultPosture),
		DefaultPosturesLock:  new(sync.RWMutex),
	}

	tags := []string{"MITRE", "Network"}
	policy := tp.SecurityPolicy{
		Metadata: map[string]string{
			"namespaceName": "default",
			"policyName":    "block-tcp",
		},
		Spec: tp.SecuritySpec{
			Tags:     tags,
			Severity: 5,
			Action:   "Block",
			Network: tp.NetworkType{
				MatchProtocols: []tp.NetworkProtocolType{
					{Protocol: "tcp", Action: "Block", Tags: tags},
				},
			},
		},
	}

	fd.UpdateSecurityPolicies("ADDED", tp.EndPoint{
		NamespaceName:    "default",
		EndPointName:     "test-pod",
		SecurityPolicies: []tp.SecurityPolicy{policy},
	})

	log := tp.Log{
		NamespaceName: "default",
		PodName:       "test-pod",
		ContainerID:   "test-container-id",
		Operation:     "Network",
		Resource:      "domain=AF_INET type=SOCK_STREAM|SOCK_NONBLOCK protocol=TCP",
		Result:        "Permission denied",
		PolicyEnabled: tp.KubeArmorPolicyEnabled,
	}

	got := fd.UpdateMatchedPolicy(log)

	if got.Type != "MatchedPolicy" || got.PolicyName != "block-tcp" || got.Action != "Block" {
		t.Fatalf("unexpected match result: Type=%q PolicyName=%q Action=%q", got.Type, got.PolicyName, got.Action)
	}
	if got.Tags != "MITRE,Network" {
		t.Errorf("got Tags=%q, want %q", got.Tags, "MITRE,Network")
	}
	if !slices.Equal(got.ATags, tags) {
		t.Errorf("got ATags=%v, want %v", got.ATags, tags)
	}
}
