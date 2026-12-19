// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"strings"
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestAppArmorOptionsRendering(t *testing.T) {
	ae := &AppArmorEnforcer{}

	policy := tp.SecurityPolicy{
		Metadata: map[string]string{
			"namespaceName": "default",
			"policyName":    "block-wget",
		},
		Spec: tp.SecuritySpec{
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{
					{Path: "/bin/wget", Action: "Block"},
				},
			},
		},
	}
	posture := tp.DefaultPosture{
		FileAction:         "audit",
		NetworkAction:      "audit",
		CapabilitiesAction: "audit",
	}

	cases := []struct {
		name        string
		opts        tp.AppArmorProfileOptions
		procDeny    bool
		sysDeny     bool
		denyMount   bool
		allowMount  bool
		allowUmount bool
		allowPtrace bool
		allowDbus   bool
		allowSignal bool
		allowUnix   bool
	}{
		{
			name:      "default_or_net_bind_service",
			opts:      tp.AppArmorProfileOptions{},
			procDeny:  true,
			sysDeny:   true,
			denyMount: true,
		},
		{
			name:        "sys_admin_allow_mount",
			opts:        tp.AppArmorProfileOptions{AllowMount: true},
			procDeny:    true,
			sysDeny:     true,
			allowMount:  true,
			allowUmount: true,
		},
		{
			name:        "sys_ptrace_allow_ptrace",
			opts:        tp.AppArmorProfileOptions{AllowPtrace: true},
			procDeny:    true,
			sysDeny:     true,
			denyMount:   true,
			allowPtrace: true,
		},
		{
			name:        "all_capabilities_without_privileged",
			opts:        tp.AppArmorProfileOptions{AllowMount: true, AllowPtrace: true},
			procDeny:    true,
			sysDeny:     true,
			allowMount:  true,
			allowUmount: true,
			allowPtrace: true,
		},
		{
			name:        "privileged_true",
			opts:        tp.AppArmorProfileOptions{Privileged: true, AllowMount: true, AllowPtrace: true},
			allowMount:  true,
			allowUmount: true,
			allowPtrace: true,
			allowDbus:   true,
			allowSignal: true,
			allowUnix:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profileName := "kubearmor-default-" + tc.name + "-app"

			defaultOut, err := ae.RenderDefaultAppArmorProfile(profileName, tc.opts)
			if err != nil {
				t.Fatalf("RenderDefaultAppArmorProfile failed: %v", err)
			}

			_, body := ae.GenerateProfileBodyWithOptions([]tp.SecurityPolicy{policy}, posture, tc.opts)
			body.Name = profileName
			policyOut, err := renderAppArmorTemplate(body)
			if err != nil {
				t.Fatalf("renderAppArmorTemplate failed: %v", err)
			}

			if !strings.Contains(policyOut, "deny /bin/wget x,") {
				t.Errorf("policy rule missing from rendered profile")
			}

			for label, out := range map[string]string{
				"default": defaultOut,
				"policy":  policyOut,
			} {
				assertRule(t, label, out, "deny @{PROC}/sysrq-trigger rwklx,", tc.procDeny)
				assertRule(t, label, out, "deny /sys/kernel/security/** rwklx,", tc.sysDeny)
				assertRule(t, label, out, "deny mount,", tc.denyMount)
				assertRule(t, label, out, "\tmount,", tc.allowMount)
				assertRule(t, label, out, "\tumount,", tc.allowUmount)
				assertRule(t, label, out, "\tptrace,", tc.allowPtrace)
				assertRule(t, label, out, "\tdbus,", tc.allowDbus)
				assertRule(t, label, out, "\tsignal,", tc.allowSignal)
				assertRule(t, label, out, "\tunix,", tc.allowUnix)
			}
		})
	}
}

func assertRule(t *testing.T, label, profile, rule string, want bool) {
	t.Helper()
	got := strings.Contains(profile, rule)
	if got != want {
		t.Errorf("[%s] rule %q present = %v, want %v", label, rule, got, want)
	}
}
