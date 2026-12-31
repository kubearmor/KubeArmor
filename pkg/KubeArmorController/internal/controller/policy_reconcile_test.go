// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorController/api/security.kubearmor.com/v1"
)

func TestSyscallPolicyReconciliation(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := securityv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ksp := &securityv1.KubeArmorPolicy{}
	ksp.Namespace = "default"
	hsp := &securityv1.KubeArmorHostPolicy{}
	csp := &securityv1.KubeArmorClusterPolicy{}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ksp, hsp, csp).Build()

	for _, tc := range []struct {
		name       string
		policy     client.Object
		reconciler reconcile.Reconciler
		syscalls   *securityv1.SyscallsType
		file       *securityv1.FileType
		status     *string
	}{
		{"namespaced", ksp, &KubeArmorPolicyReconciler{Client: c}, &ksp.Spec.Syscalls, &ksp.Spec.File, &ksp.Status.PolicyStatus},
		{"host", hsp, &KubeArmorHostPolicyReconciler{Client: c}, &hsp.Spec.Syscalls, &hsp.Spec.File, &hsp.Status.PolicyStatus},
		{"cluster", csp, &KubeArmorClusterPolicyReconciler{Client: c}, &csp.Spec.Syscalls, &csp.Spec.File, &csp.Status.PolicyStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tc.policy.SetName("check-syscalls")
			*tc.syscalls = syscallsOf("unlink")
			if err := c.Create(ctx, tc.policy); err != nil {
				t.Fatal(err)
			}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tc.policy)}
			check := func(want string, expectWrite bool) {
				t.Helper()
				before := tc.policy.GetResourceVersion()
				if _, err := tc.reconciler.Reconcile(ctx, req); err != nil {
					t.Fatal(err)
				}
				if err := c.Get(ctx, req.NamespacedName, tc.policy); err != nil {
					t.Fatal(err)
				}
				wrote := tc.policy.GetResourceVersion() != before
				if *tc.status != want || wrote != expectWrite {
					t.Fatalf("status = %q, write = %t; want %q, %t", *tc.status, wrote, want, expectWrite)
				}
			}
			update := func() {
				t.Helper()
				tc.policy.SetGeneration(tc.policy.GetGeneration() + 1)
				if err := c.Update(ctx, tc.policy); err != nil {
					t.Fatal(err)
				}
			}
			check("", false)
			*tc.syscalls = syscallsOf("rename")
			update()
			check(PolicyStatusInactive, true)
			check(PolicyStatusInactive, false)
			tc.file.MatchPaths = []securityv1.FilePathType{{Path: "/etc/passwd"}}
			update()
			check(PolicyStatusPartiallyActive, true)
			*tc.syscalls = syscallsOf("umount2")
			update()
			check("", true)
			check("", false)
		})
	}
}
