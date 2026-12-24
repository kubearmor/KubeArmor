// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"sync"
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

// TestUpdateMatchedPolicyContainerScoped: a pod with containers a and b; an Allow process
// policy scoped to container a only (kubearmor.io/container.name: "[a]"), nothing for b.
// Each container is its own endpoint, and b's endpoint is written to the feeder after a's.
// An exec in a that is not on a's list (flagged by BPF-LSM, audit posture) must still be
// reported as a DefaultPosture alert.
func TestUpdateMatchedPolicyContainerScoped(t *testing.T) {
	fd := &Feeder{}
	fd.SecurityPolicies = map[string]tp.MatchPolicies{}
	fd.SecurityPoliciesLock = new(sync.RWMutex)
	fd.DefaultPostures = map[string]tp.DefaultPosture{"ns": {FileAction: "audit", NetworkAction: "audit", CapabilitiesAction: "audit"}}
	fd.DefaultPosturesLock = new(sync.RWMutex)
	fd.EnforcerLock = new(sync.RWMutex)
	fd.Enforcer = "BPFLSM"

	allowA := tp.SecurityPolicy{
		Metadata: map[string]string{"namespaceName": "ns", "policyName": "allow-a"},
		Spec: tp.SecuritySpec{
			Action:  "Allow",
			Process: tp.ProcessType{MatchPaths: []tp.ProcessPathType{{Path: "/usr/bin/sleep", Action: "Allow"}}},
		},
	}
	epA := tp.EndPoint{NamespaceName: "ns", EndPointName: "pod", ContainerName: "a",
		PolicyEnabled: tp.KubeArmorPolicyEnabled, SecurityPolicies: []tp.SecurityPolicy{allowA}}
	epB := tp.EndPoint{NamespaceName: "ns", EndPointName: "pod", ContainerName: "b",
		PolicyEnabled: tp.KubeArmorPolicyEnabled}

	fd.UpdateSecurityPolicies("UPDATED", epA)
	fd.UpdateSecurityPolicies("UPDATED", epB) // sibling written last

	exec := func(ctr, path string) tp.Log {
		return fd.UpdateMatchedPolicy(tp.Log{
			ContainerID: "id-" + ctr, ContainerName: ctr, NamespaceName: "ns", PodName: "pod",
			Operation: "Process", ProcessName: path, Resource: path, Source: "/usr/bin/runc",
			ParentProcessName: "/usr/bin/runc", Result: "Passed", Enforcer: "BPFLSM",
			PolicyEnabled: tp.KubeArmorPolicyEnabled,
		})
	}

	if l := exec("a", "/usr/bin/id"); l.PolicyName != "DefaultPosture" {
		t.Errorf("container a, unlisted exec: want DefaultPosture alert, got PolicyName=%q Type=%q", l.PolicyName, l.Type)
	}
	if l := exec("b", "/usr/bin/id"); l.PolicyName == "DefaultPosture" {
		t.Errorf("container b has no Allow policy: want no DefaultPosture, got one")
	}
	// order reversed: a written last must not change b's result either
	fd.UpdateSecurityPolicies("UPDATED", epA)
	if l := exec("b", "/usr/bin/id"); l.PolicyName == "DefaultPosture" {
		t.Errorf("container b after a's update: want no DefaultPosture, got one")
	}
}
