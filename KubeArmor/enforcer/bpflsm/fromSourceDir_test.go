// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package bpflsm

import (
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func markerKey(source string) InnerKey {
	var key InnerKey
	key.Path[0] = sourceDirKey
	copy(key.Source[:], []byte(source))
	return key
}

func TestFromSourceKey(t *testing.T) {
	tests := []struct {
		src    tp.MatchSourceType
		source string
		ok     bool
		marker bool
	}{
		{tp.MatchSourceType{Path: "/usr/bin/cat"}, "/usr/bin/cat", true, false},
		{tp.MatchSourceType{Dir: "/abc/dev/"}, "/abc/dev/*", true, true},
		{tp.MatchSourceType{Dir: "/abc/dev"}, "/abc/dev/*", true, true},
		{tp.MatchSourceType{Dir: "/abc/dev/", Recursive: true}, "/abc/dev/**", true, true},
		{tp.MatchSourceType{}, "", false, false},
	}
	for _, tc := range tests {
		m := map[InnerKey][2]uint16{}
		source, ok := fromSourceKey(tc.src, m)
		if source != tc.source || ok != tc.ok {
			t.Errorf("fromSourceKey(%+v) = (%q, %v), want (%q, %v)", tc.src, source, ok, tc.source, tc.ok)
		}
		if _, found := m[markerKey(tc.source)]; found != tc.marker {
			t.Errorf("fromSourceKey(%+v): marker present = %v, want %v", tc.src, found, tc.marker)
		}
		if !tc.marker && len(m) != 0 {
			t.Errorf("fromSourceKey(%+v): unexpected entries %v", tc.src, m)
		}
	}
}

func TestBuildRuleListDirFromSource(t *testing.T) {
	be := &BPFEnforcer{ContainerMap: map[string]ContainerKV{}}
	policies := []tp.SecurityPolicy{{
		Spec: tp.SecuritySpec{
			File: tp.FileType{
				MatchPaths: []tp.FilePathType{{
					Path:   "/etc/passwd",
					Action: "Block",
					FromSource: []tp.MatchSourceType{
						{Dir: "/abc/dev/"},
						{Dir: "/abc/tools/", Recursive: true},
						{},
					},
				}},
			},
			Network: tp.NetworkType{
				MatchProtocols: []tp.NetworkProtocolType{{
					Protocol:   "all",
					Action:     "Block",
					FromSource: []tp.MatchSourceType{{Dir: "/abc/dev/"}},
				}},
			},
		},
	}}

	rules := be.buildRuleList("test", policies)

	for _, source := range []string{"/abc/dev/*", "/abc/tools/**"} {
		var key InnerKey
		copy(key.Path[:], []byte("/etc/passwd"))
		copy(key.Source[:], []byte(source))
		val, ok := rules.FileRuleList[key]
		if !ok || val[FILE]&DENY == 0 {
			t.Errorf("expected a block rule for /etc/passwd from %s", source)
		}
		if _, ok := rules.FileRuleList[markerKey(source)]; !ok {
			t.Errorf("expected a marker for %s", source)
		}
	}

	// the empty fromSource entry must not turn into a rule for every process
	var global InnerKey
	copy(global.Path[:], []byte("/etc/passwd"))
	if _, ok := rules.FileRuleList[global]; ok {
		t.Errorf("expected no rule without fromSource for /etc/passwd")
	}

	// protocol: all keeps the dir source when it is expanded into socket type rules
	if _, ok := rules.NetworkRuleList[markerKey("/abc/dev/*")]; !ok {
		t.Errorf("expected a marker for /abc/dev/* in the network rules")
	}
	found := false
	for key := range rules.NetworkRuleList {
		if key.Path[0] == byte(TYPE) && key.Path[1] == netType["STREAM"] && string(key.Source[:len("/abc/dev/*")]) == "/abc/dev/*" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a stream socket rule from /abc/dev/* in the network rules")
	}
}
