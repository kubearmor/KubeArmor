// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import "testing"

// TestIsValidPolicyName checks that a policy name holding a path separator or a
// parent directory reference is rejected, so it cannot be used to build a path
// outside the policy backup dir
func TestIsValidPolicyName(t *testing.T) {
	for _, name := range []string{"hsp-test", "ksp.test", "ksp_test-1"} {
		if !IsValidPolicyName(name) {
			t.Errorf("policy name %q rejected", name)
		}
	}

	for _, name := range []string{"", "..", "../escaped", "../../../tmp/escaped", "sub/escaped", `..\escaped`, "a..b"} {
		if IsValidPolicyName(name) {
			t.Errorf("policy name %q accepted", name)
		}
	}
}
