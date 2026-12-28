// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package v1_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	securityv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorController/api/security.kubearmor.com/v1"
)

func toSyscalls(names []string) []securityv1.Syscall {
	out := make([]securityv1.Syscall, 0, len(names))
	for _, n := range names {
		out = append(out, securityv1.Syscall(n))
	}
	return out
}

func syscallsSpec(field string, names []string) securityv1.SyscallsType {
	if field == "matchPaths" {
		return securityv1.SyscallsType{
			MatchPaths: []securityv1.SyscallMatchPathType{{Path: "/tmp/test", Syscalls: toSyscalls(names)}},
		}
	}
	return securityv1.SyscallsType{
		MatchSyscalls: []securityv1.SyscallMatchType{{Syscalls: toSyscalls(names)}},
	}
}

// TestSyscallCRDValidation applies policies to an API server running the generated CRDs and
// checks that only syscalls audited by the eBPF system monitor are accepted.
func TestSyscallCRDValidation(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is not set, skipping envtest")
	}

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stopping envtest: %v", err)
		}
	})

	if err := securityv1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}

	kinds := []struct {
		kind string
		obj  func(name string, s securityv1.SyscallsType) client.Object
	}{
		{"KubeArmorPolicy", func(name string, s securityv1.SyscallsType) client.Object {
			return &securityv1.KubeArmorPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec:       securityv1.KubeArmorPolicySpec{Syscalls: s},
			}
		}},
		{"KubeArmorHostPolicy", func(name string, s securityv1.SyscallsType) client.Object {
			return &securityv1.KubeArmorHostPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec:       securityv1.KubeArmorHostPolicySpec{Syscalls: s},
			}
		}},
		{"KubeArmorClusterPolicy", func(name string, s securityv1.SyscallsType) client.Object {
			return &securityv1.KubeArmorClusterPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec:       securityv1.KubeArmorClusterPolicySpec{Syscalls: s},
			}
		}},
	}

	cases := []struct {
		names    []string
		accepted bool
	}{
		{[]string{"unlink"}, true},
		{[]string{"rmdir", "unlink", "unlinkat", "chown", "fchownat", "setuid", "setgid", "ptrace", "mount", "umount2"}, true},
		{[]string{"chmod"}, false},
		{[]string{"fchmod"}, false},
		{[]string{"fchmodat"}, false},
		{[]string{"kill"}, false},
		{[]string{"rename"}, false},
		{[]string{"truncate"}, false},
		{[]string{"open"}, false},
		{[]string{"execve"}, false},
		{[]string{"umount"}, false},
		{[]string{"UNLINK"}, false},
		{[]string{"Unlink"}, false},
		{[]string{"not_a_syscall"}, false},
		{[]string{"unlink", "chmod"}, false},
	}

	ctx := context.Background()
	for _, k := range kinds {
		for _, field := range []string{"matchSyscalls", "matchPaths"} {
			for i, tc := range cases {
				name := fmt.Sprintf("syscall-test-%d", i)
				obj := k.obj(name, syscallsSpec(field, tc.names))
				err := c.Create(ctx, obj)
				label := fmt.Sprintf("%s %s %v", k.kind, field, tc.names)
				if tc.accepted {
					if err != nil {
						t.Errorf("%s: expected policy to be accepted, got: %v", label, err)
						continue
					}
					if err := c.Delete(ctx, obj); err != nil {
						t.Errorf("%s: cleanup failed: %v", label, err)
					}
					continue
				}
				if err == nil {
					t.Errorf("%s: expected policy to be rejected", label)
					_ = c.Delete(ctx, obj)
					continue
				}
				if !strings.Contains(err.Error(), "Unsupported value") {
					t.Errorf("%s: rejected for an unexpected reason: %v", label, err)
				}
			}
		}
	}
}
