// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"reflect"
	"sync"
	"testing"

	"github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestParseAndUpdateContainerSecurityPolicySyscallDefaults(t *testing.T) {
	dm := &KubeArmorDaemon{
		K8sEnabled:           true, // do not write policy backups to disk
		EndPointsLock:        &sync.RWMutex{},
		SecurityPoliciesLock: &sync.RWMutex{},
		DefaultPostures:      map[string]tp.DefaultPosture{},
		DefaultPosturesLock:  &sync.Mutex{},
		Logger:               &feeder.Feeder{},
	}

	event := tp.K8sKubeArmorPolicyEvent{Type: "ADDED"}
	event.Object.Metadata.Name = "syscall-defaults"
	event.Object.Spec = tp.SecuritySpec{
		Selector: tp.SelectorType{MatchLabels: map[string]string{"app": "test"}},
		Severity: 7,
		Message:  "spec message",
		Tags:     []string{"MITRE"},
		Syscalls: tp.SyscallsType{
			MatchSyscalls: []tp.SyscallMatchType{{Syscalls: []string{"unlink"}}},
			MatchPaths:    []tp.SyscallMatchPathType{{Path: "/etc/shadow", Syscalls: []string{"unlink"}}},
		},
	}

	dm.ParseAndUpdateContainerSecurityPolicy(event)

	if len(dm.SecurityPolicies) != 1 {
		t.Fatalf("got %d policies, want 1", len(dm.SecurityPolicies))
	}

	syscalls := dm.SecurityPolicies[0].Spec.Syscalls
	for _, rule := range []struct {
		name     string
		severity int
		message  string
		tags     []string
	}{
		{"matchSyscalls", syscalls.MatchSyscalls[0].Severity, syscalls.MatchSyscalls[0].Message, syscalls.MatchSyscalls[0].Tags},
		{"matchPaths", syscalls.MatchPaths[0].Severity, syscalls.MatchPaths[0].Message, syscalls.MatchPaths[0].Tags},
	} {
		if rule.severity != 7 || rule.message != "spec message" || !reflect.DeepEqual(rule.tags, []string{"MITRE"}) {
			t.Errorf("%s: got severity=%d message=%q tags=%v", rule.name, rule.severity, rule.message, rule.tags)
		}
	}
}
