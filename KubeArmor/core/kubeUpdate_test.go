// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"os"
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func unsetEnvForTest(t *testing.T, key string) error {
	t.Helper()
	prev, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		return err
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
	return nil
}

func TestHandleNodeAnnotations_SELinuxAndBPF(t *testing.T) {
	dm := &KubeArmorDaemon{}

	tests := []struct {
		name               string
		inK8s              bool
		lsm                string
		initialAnnotation  string
		expectedAnnotation string
		expectedPolicy     int
	}{
		{
			name:               "k8s selinux+bpf stays enabled",
			inK8s:              true,
			lsm:                "capability,yama,selinux,bpf",
			initialAnnotation:  "enabled",
			expectedAnnotation: "enabled",
			expectedPolicy:     tp.KubeArmorPolicyEnabled,
		},
		{
			name:               "k8s selinux+bpf default annotation becomes enabled",
			inK8s:              true,
			lsm:                "lockdown,capability,yama,selinux,bpf",
			initialAnnotation:  "",
			expectedAnnotation: "enabled",
			expectedPolicy:     tp.KubeArmorPolicyEnabled,
		},
		{
			name:               "k8s selinux+bpf explicit audited stays audited",
			inK8s:              true,
			lsm:                "capability,yama,selinux,bpf",
			initialAnnotation:  "audited",
			expectedAnnotation: "audited",
			expectedPolicy:     tp.KubeArmorPolicyAudited,
		},
		{
			name:               "k8s selinux+bpf explicit disabled stays disabled",
			inK8s:              true,
			lsm:                "capability,yama,selinux,bpf",
			initialAnnotation:  "disabled",
			expectedAnnotation: "disabled",
			expectedPolicy:     tp.KubeArmorPolicyDisabled,
		},
		{
			name:               "k8s selinux only downgrades enabled to audited",
			inK8s:              true,
			lsm:                "capability,yama,selinux",
			initialAnnotation:  "enabled",
			expectedAnnotation: "audited",
			expectedPolicy:     tp.KubeArmorPolicyAudited,
		},
		{
			name:               "k8s bpf only stays enabled",
			inK8s:              true,
			lsm:                "bpf",
			initialAnnotation:  "enabled",
			expectedAnnotation: "enabled",
			expectedPolicy:     tp.KubeArmorPolicyEnabled,
		},
		{
			name:               "k8s apparmor only stays enabled",
			inK8s:              true,
			lsm:                "capability,yama,apparmor",
			initialAnnotation:  "enabled",
			expectedAnnotation: "enabled",
			expectedPolicy:     tp.KubeArmorPolicyEnabled,
		},
		{
			name:               "k8s no supported lsm downgrades enabled to audited",
			inK8s:              true,
			lsm:                "capability,yama",
			initialAnnotation:  "enabled",
			expectedAnnotation: "audited",
			expectedPolicy:     tp.KubeArmorPolicyAudited,
		},
		{
			name:               "non-k8s selinux only stays enabled",
			inK8s:              false,
			lsm:                "capability,yama,selinux",
			initialAnnotation:  "enabled",
			expectedAnnotation: "enabled",
			expectedPolicy:     tp.KubeArmorPolicyEnabled,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.inK8s {
				t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
			} else {
				t.Setenv("KUBERNETES_SERVICE_HOST", "")
				// Unset so os.LookupEnv returns false
				t.Cleanup(func() {})
				if err := unsetEnvForTest(t, "KUBERNETES_SERVICE_HOST"); err != nil {
					t.Fatalf("failed to unset KUBERNETES_SERVICE_HOST: %v", err)
				}
			}

			node := &tp.Node{
				Labels: map[string]string{
					"kubearmor.io/enforcer": tc.lsm,
				},
				Annotations: map[string]string{},
			}
			if tc.initialAnnotation != "" {
				node.Annotations["kubearmor-policy"] = tc.initialAnnotation
			}

			dm.HandleNodeAnnotations(node)

			if got := node.Annotations["kubearmor-policy"]; got != tc.expectedAnnotation {
				t.Errorf("annotation kubearmor-policy = %q, want %q", got, tc.expectedAnnotation)
			}
			if node.PolicyEnabled != tc.expectedPolicy {
				t.Errorf("node.PolicyEnabled = %d, want %d", node.PolicyEnabled, tc.expectedPolicy)
			}
		})
	}
}
