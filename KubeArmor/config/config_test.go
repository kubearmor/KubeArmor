// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package config

import (
	"reflect"
	"testing"
)

func TestParseCSVList(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{name: "empty", in: "", want: []string{}},
		{name: "whitespace only", in: "   ,  , ", want: []string{}},
		{name: "single trimmed", in: " 6443 ", want: []string{"6443"}},
		{name: "spaces around commas", in: "6443, 2379 , 443", want: []string{"6443", "2379", "443"}},
		{name: "skips empty segments", in: "a,,b, ,c,", want: []string{"a", "b", "c"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseCSVList(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseCSVList(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}
