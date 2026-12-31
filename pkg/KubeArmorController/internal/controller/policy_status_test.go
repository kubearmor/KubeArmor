// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"testing"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorController/api/security.kubearmor.com/v1"
)

func syscallsOf(match ...string) securityv1.SyscallsType {
	var list []securityv1.Syscall
	for _, m := range match {
		list = append(list, securityv1.Syscall(m))
	}
	return securityv1.SyscallsType{
		MatchSyscalls: []securityv1.SyscallMatchType{{Syscalls: list}},
	}
}

func TestEvaluateSyscallStatus(t *testing.T) {
	tests := []struct {
		name      string
		syscalls  securityv1.SyscallsType
		hasOther  bool
		wantState string
		wantCond  bool
	}{
		{"only unmonitored", syscallsOf("chmod", "fchmodat"), false, PolicyStatusInactive, true},
		{"monitored and unmonitored", syscallsOf("unlink", "chmod"), false, PolicyStatusPartiallyActive, true},
		{"unmonitored with other rules", syscallsOf("chmod"), true, PolicyStatusPartiallyActive, true},
		{"all monitored", syscallsOf("unlink", "umount2"), false, "", false},
		{"no syscalls", securityv1.SyscallsType{}, true, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var state string
			var conds []metav1.Condition
			evaluateSyscallStatus(1, tt.syscalls, tt.hasOther, &state, &conds)
			if state != tt.wantState {
				t.Fatalf("status = %q, want %q", state, tt.wantState)
			}
			if got := apimeta.FindStatusCondition(conds, ConditionSyscallsMonitored) != nil; got != tt.wantCond {
				t.Fatalf("condition present = %v, want %v", got, tt.wantCond)
			}
		})
	}
}

func TestEvaluateSyscallStatusMatchPaths(t *testing.T) {
	s := securityv1.SyscallsType{
		MatchSyscalls: syscallsOf("umount", "KILL").MatchSyscalls,
		MatchPaths:    []securityv1.SyscallMatchPathType{{Path: "/tmp/x", Syscalls: []securityv1.Syscall{"kill", "chmod"}}},
	}
	var state string
	var conds []metav1.Condition
	evaluateSyscallStatus(1, s, false, &state, &conds)
	if state != PolicyStatusInactive {
		t.Fatalf("status = %q, want Inactive", state)
	}
	c := apimeta.FindStatusCondition(conds, ConditionSyscallsMonitored)
	const want = "Syscalls [chmod, kill, umount] are not monitored by KubeArmor; the policy has no other active rules and will not take effect."
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != ReasonUnmonitoredSyscalls ||
		c.ObservedGeneration != 1 || c.LastTransitionTime.IsZero() || c.Message != want {
		t.Fatalf("unexpected syscall condition: %+v", c)
	}
}

func TestSyscallRecoveryPreservesOtherStatus(t *testing.T) {
	state := "Pending"
	other := metav1.Condition{Type: "Enforced", Status: metav1.ConditionUnknown, Reason: "Pending"}
	conds := []metav1.Condition{other}
	if evaluateSyscallStatus(1, syscallsOf("unlink"), false, &state, &conds) || state != "Pending" {
		t.Fatal("healthy policy must not overwrite another controller's status")
	}
	evaluateSyscallStatus(2, syscallsOf("rename"), true, &state, &conds)
	if !evaluateSyscallStatus(3, syscallsOf("umount2"), true, &state, &conds) ||
		state != "" || len(conds) != 1 || conds[0] != other {
		t.Fatalf("expected only the unrelated condition after recovery, got %q / %v", state, conds)
	}
	// Simulate an older CRD that pruned status.conditions.
	state = PolicyStatusInactive
	conds = nil
	if !evaluateSyscallStatus(4, syscallsOf("unlink"), false, &state, &conds) || state != "" {
		t.Fatal("stale summary must be cleared even when conditions are missing")
	}
}

func TestEvaluateSyscallStatusIdempotentAndRecovers(t *testing.T) {
	var state string
	var conds []metav1.Condition

	if !evaluateSyscallStatus(1, syscallsOf("chmod"), false, &state, &conds) {
		t.Fatal("first evaluation should report a change")
	}
	if evaluateSyscallStatus(1, syscallsOf("chmod"), false, &state, &conds) {
		t.Fatal("repeat evaluation must be a no-op")
	}
	// generation bump alone refreshes observedGeneration
	if !evaluateSyscallStatus(2, syscallsOf("chmod"), false, &state, &conds) {
		t.Fatal("new generation should update the condition")
	}
	// fixing the policy clears status and condition
	if !evaluateSyscallStatus(3, syscallsOf("unlink"), false, &state, &conds) {
		t.Fatal("fixing the policy should report a change")
	}
	if state != "" || len(conds) != 0 {
		t.Fatalf("expected cleared status, got %q / %v", state, conds)
	}
	if evaluateSyscallStatus(3, syscallsOf("unlink"), false, &state, &conds) {
		t.Fatal("healthy policy must not cause writes")
	}
}
