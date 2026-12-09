// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import "testing"

func TestAppArmorProfileFromAnnotation(t *testing.T) {
	tests := []struct {
		value string
		want  string
	}{
		{"localhost/kubearmor-default-web-nginx", "kubearmor-default-web-nginx"},
		{"localhost/custom", "custom"},
		{"runtime/default", "runtime/default"},
		{"unconfined", "unconfined"},
	}

	for _, tt := range tests {
		if got := appArmorProfileFromAnnotation(tt.value); got != tt.want {
			t.Errorf("appArmorProfileFromAnnotation(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}
