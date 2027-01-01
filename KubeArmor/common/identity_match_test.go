// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestMatchExpIdentities(t *testing.T) {
	tests := []struct {
		name  string
		in    []string // MatchExpIdentities (In)
		notIn []string // NonIdentities (NotIn)
		super []string // endpoint identities
		want  bool
	}{
		{
			name: "no expressions matches everything",
			want: true,
		},
		{
			name:  "In present",
			in:    []string{"app=web"},
			super: []string{"app=web", "tier=frontend"},
			want:  true,
		},
		{
			name:  "In absent",
			in:    []string{"app=web"},
			super: []string{"app=api"},
			want:  false,
		},
		{
			name:  "In is OR across values",
			in:    []string{"app=web", "app=api"},
			super: []string{"app=api"},
			want:  true,
		},
		{
			name:  "NotIn present excludes",
			notIn: []string{"env=prod"},
			super: []string{"env=prod"},
			want:  false,
		},
		{
			name:  "NotIn absent allows",
			notIn: []string{"env=prod"},
			super: []string{"env=dev"},
			want:  true,
		},
		{
			// Regression: with both In and NotIn, an absent In label must make
			// the selector fail even when the NotIn label is also absent. The
			// previous implementation returned true here (NotIn's final-iteration
			// branch clobbered the In result).
			name:  "In absent and NotIn absent must not match",
			in:    []string{"app=web"},
			notIn: []string{"env=prod"},
			super: []string{"app=api", "env=dev"},
			want:  false,
		},
		{
			name:  "In present and NotIn absent matches",
			in:    []string{"app=web"},
			notIn: []string{"env=prod"},
			super: []string{"app=web", "env=dev"},
			want:  true,
		},
		{
			name:  "In present but NotIn present excludes",
			in:    []string{"app=web"},
			notIn: []string{"env=prod"},
			super: []string{"app=web", "env=prod"},
			want:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sel := tp.SelectorType{MatchExpIdentities: tt.in, NonIdentities: tt.notIn}
			if got := MatchExpIdentities(sel, tt.super); got != tt.want {
				t.Errorf("MatchExpIdentities(in=%v, notIn=%v, super=%v) = %v, want %v",
					tt.in, tt.notIn, tt.super, got, tt.want)
			}
		})
	}
}
