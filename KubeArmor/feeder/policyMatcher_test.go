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
