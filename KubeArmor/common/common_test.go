// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import "testing"

func TestValidateAction(t *testing.T) {
	tests := []struct {
		name     string
		action   string
		wantNorm string
		wantOK   bool
	}{
		{"canonical allow", "Allow", "Allow", true},
		{"canonical audit", "Audit", "Audit", true},
		{"canonical block", "Block", "Block", true},
		{"lowercase allow", "allow", "Allow", true},
		{"lowercase audit", "audit", "Audit", true},
		{"lowercase block", "block", "Block", true},
		{"empty defaults to block", "", "Block", true},
		// Unrecognized actions must be rejected, not silently accepted and left
		// unenforced by the eBPF enforcer.
		{"deny is rejected", "Deny", "Deny", false},
		{"uppercase is rejected", "ALLOW", "ALLOW", false},
		{"typo is rejected", "Bock", "Bock", false},
		{"arbitrary is rejected", "foobar", "foobar", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotNorm, gotOK := ValidateAction(tt.action)
			if gotNorm != tt.wantNorm || gotOK != tt.wantOK {
				t.Errorf("ValidateAction(%q) = (%q, %v), want (%q, %v)",
					tt.action, gotNorm, gotOK, tt.wantNorm, tt.wantOK)
			}
		})
	}
}
