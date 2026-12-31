// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"strings"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	pb "github.com/kubearmor/KubeArmor/protobuf"
)

func newTestFeederWithMsgCapture(t *testing.T) (*Feeder, chan *pb.Message) {
	t.Helper()
	prevDebug := cfg.GlobalCfg.Debug
	cfg.GlobalCfg.Debug = true
	t.Cleanup(func() {
		cfg.GlobalCfg.Debug = prevDebug
	})

	node := tp.Node{
		NodeName:      "test-node",
		NodeIP:        "127.0.0.1",
		PolicyEnabled: tp.KubeArmorPolicyAudited,
	}
	msgCh := make(chan *pb.Message, 32)
	fd := &Feeder{
		BaseFeeder: BaseFeeder{
			Node: &node,
			EventStructs: &EventStructs{
				MsgStructs: map[string]EventStruct[pb.Message]{
					"test": {Broadcast: msgCh},
				},
			},
		},
		SecurityPolicies:     make(map[string]tp.MatchPolicies),
		SecurityPoliciesLock: new(sync.RWMutex),
	}
	return fd, msgCh
}

func drainWarnings(ch chan *pb.Message) []string {
	var warnings []string
	for {
		select {
		case m := <-ch:
			if m.Level == "WARN" {
				warnings = append(warnings, m.Message)
			}
		default:
			return warnings
		}
	}
}

func TestIsMonitoredSyscall(t *testing.T) {
	monitored := []string{
		"rmdir", "unlink", "unlinkat", "chown", "fchownat",
		"setuid", "setgid", "ptrace", "mount", "umount2",
		"UNLINK", "  setuid ",
	}
	for _, s := range monitored {
		if !isMonitoredSyscall(s) {
			t.Errorf("expected %q to be recognized as a monitored syscall", s)
		}
	}

	unmonitored := []string{"chmod", "fchmod", "fchmodat", "kill", "rename", "truncate", "umount", ""}
	for _, s := range unmonitored {
		if isMonitoredSyscall(s) {
			t.Errorf("expected %q to be flagged as an unmonitored syscall", s)
		}
	}
}

func TestUpdateHostSecurityPoliciesWarnsUnmonitoredSyscalls(t *testing.T) {
	fd, msgCh := newTestFeederWithMsgCapture(t)

	hostPolicies := []tp.HostSecurityPolicy{
		{
			Metadata: map[string]string{"policyName": "audit-chmod-host"},
			Spec: tp.HostSecuritySpec{
				Syscalls: tp.SyscallsType{
					MatchSyscalls: []tp.SyscallMatchType{
						{
							Syscalls: []string{"chmod", "fchmod", "fchmodat", "unlink", "chmod"},
						},
					},
					MatchPaths: []tp.SyscallMatchPathType{
						{
							Path:     "/tmp/testfile",
							Syscalls: []string{"kill", "fchmodat", "chown"},
						},
					},
				},
			},
		},
	}

	fd.UpdateHostSecurityPolicies("ADDED", hostPolicies)
	warnings := drainWarnings(msgCh)

	expected := []string{"chmod", "fchmod", "fchmodat", "kill"}
	if len(warnings) != len(expected) {
		t.Fatalf("expected %d warnings (%v), got %d: %v", len(expected), expected, len(warnings), warnings)
	}
	for _, sc := range expected {
		found := false
		for _, w := range warnings {
			if strings.Contains(w, "audit-chmod-host") && strings.Contains(w, `"`+sc+`"`) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected warning for unmonitored syscall %q, got: %v", sc, warnings)
		}
	}
}

func TestUpdateSecurityPoliciesWarnsUnmonitoredSyscalls(t *testing.T) {
	fd, msgCh := newTestFeederWithMsgCapture(t)

	endPoint := tp.EndPoint{
		NamespaceName: "default",
		EndPointName:  "app-pod",
		PolicyEnabled: tp.KubeArmorPolicyAudited,
		SecurityPolicies: []tp.SecurityPolicy{
			{
				Metadata: map[string]string{"policyName": "audit-monitored-only"},
				Spec: tp.SecuritySpec{
					Syscalls: tp.SyscallsType{
						MatchSyscalls: []tp.SyscallMatchType{
							{Syscalls: []string{"unlink", "setuid", "mount", "umount2"}},
						},
					},
				},
			},
			{
				Metadata: map[string]string{"policyName": "audit-unmonitored-pod"},
				Spec: tp.SecuritySpec{
					Syscalls: tp.SyscallsType{
						MatchSyscalls: []tp.SyscallMatchType{
							{Syscalls: []string{"rename", "truncate", "umount"}},
						},
					},
				},
			},
		},
	}

	fd.UpdateSecurityPolicies("ADDED", endPoint)
	warnings := drainWarnings(msgCh)

	if len(warnings) != 3 {
		t.Fatalf("expected 3 warnings (rename, truncate, umount), got %d: %v", len(warnings), warnings)
	}
	umountWarned := false
	for _, w := range warnings {
		if strings.Contains(w, "audit-unmonitored-pod") && strings.Contains(w, `"umount"`) {
			umountWarned = true
		}
	}
	if !umountWarned {
		t.Errorf("expected warning for unmonitored syscall %q, got: %v", "umount", warnings)
	}
	for _, w := range warnings {
		if strings.Contains(w, "audit-monitored-only") {
			t.Errorf("unexpected warning for monitored-only policy: %s", w)
		}
	}
}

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

func TestUpdateMatchedPolicyNetworkFirewallMetadata(t *testing.T) {
	fd := newHostPolicyFeeder(t, nil, tp.DefaultPosture{})
	fd.UpdateNetworkSecurityPolicies("ADDED", []tp.NetworkSecurityPolicy{{
		Metadata: map[string]string{"policyName": "net"},
		Spec: tp.NetworkSecuritySpec{
			Egress: []tp.EgressType{{Severity: 8, Tags: []string{"network"}, Message: "blocked egress", Action: "Block"}},
		},
	}})

	tests := []struct {
		name     string
		resource string
		pod      bool
		wantType string
	}{
		{name: "host alert", resource: "net Egress Block host", wantType: "MatchedHostPolicy"},
		{name: "forwarded traffic alert with pod metadata", resource: "net Egress Block node", pod: true, wantType: "MatchedPolicy"},
		{name: "pod quota alert with pod metadata", resource: "net Egress Block pod 5MB", pod: true, wantType: "MatchedPolicy"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := tp.Log{Operation: "NetworkFirewall", Resource: tt.resource, Result: "Permission denied", Type: "MatchedPolicy", PolicyName: "net", Action: "Block"}
			if tt.pod {
				log.NamespaceName, log.PodName, log.ContainerID = "default", "app-1", "abc"
			}

			got := fd.UpdateMatchedPolicy(log)
			if got.Severity != "8" || got.Tags != "network" || got.Message != "blocked egress" || got.Type != tt.wantType {
				t.Errorf("got Severity=%q Tags=%q Message=%q Type=%q, want 8, network, blocked egress, %s",
					got.Severity, got.Tags, got.Message, got.Type, tt.wantType)
			}
		})
	}
}
