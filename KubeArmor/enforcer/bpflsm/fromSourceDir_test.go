// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package bpflsm

import (
	"reflect"
	"strings"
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
		// longer than the enforcer can match
		{tp.MatchSourceType{Dir: "/" + strings.Repeat("a", tp.MaxSourceDirLen-1) + "/"}, "", false, false},
		{tp.MatchSourceType{Dir: "/" + strings.Repeat("a", tp.MaxSourceDirLen-2) + "/"}, "/" + strings.Repeat("a", tp.MaxSourceDirLen-2) + "/*", true, true},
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

func ruleKey(path, source string) InnerKey {
	var key InnerKey
	copy(key.Path[:], []byte(path))
	copy(key.Source[:], []byte(source))
	return key
}

func TestParentDirSources(t *testing.T) {
	tests := map[string][]string{
		"/opt/app/bin/*":  {"/opt/app/bin/**", "/opt/app/**", "/opt/**", "/**"},
		"/opt/app/bin/**": {"/opt/app/**", "/opt/**", "/**"},
		"/*":              {"/**"},
		"/**":             nil,
		"/usr/bin/cat":    nil,
	}
	for src, want := range tests {
		if got := parentDirSources(src); !reflect.DeepEqual(got, want) {
			t.Errorf("parentDirSources(%q) = %v, want %v", src, got, want)
		}
	}
}

func TestInheritDirSourceRules(t *testing.T) {
	be := &BPFEnforcer{ContainerMap: map[string]ContainerKV{}}
	appRec := []tp.MatchSourceType{{Dir: "/opt/app/", Recursive: true}}
	bin := []tp.MatchSourceType{{Dir: "/opt/app/bin/"}}
	policies := []tp.SecurityPolicy{{
		Spec: tp.SecuritySpec{
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{{Path: "/usr/bin/echo", Action: "Block", AllowedArgs: []string{"ok"}, FromSource: appRec}},
			},
			File: tp.FileType{
				MatchPaths: []tp.FilePathType{
					{Path: "/sensitive/secret.txt", Action: "Block", FromSource: appRec},
					{Path: "/etc/hostname", Action: "Block", FromSource: appRec},
					// rules of /opt/app/bin/ for other targets, and for the same one
					{Path: "/tmp/other.txt", Action: "Audit", FromSource: bin},
					{Path: "/etc/hostname", Action: "Audit", FromSource: bin},
				},
				MatchDirectories: []tp.FileDirectoryType{
					{Directory: "/data/", Recursive: true, Action: "Block", FromSource: appRec},
					{Directory: "/data/nested/", Recursive: true, Action: "Audit", FromSource: bin},
				},
			},
			// a rule of /opt/app/bin/ for another operation
			Network: tp.NetworkType{
				MatchProtocols: []tp.NetworkProtocolType{{Protocol: "udp", Action: "Block", FromSource: bin}},
			},
		},
	}}

	rules := be.buildRuleList("test", policies)

	// the rules of /opt/app/** apply to /opt/app/bin/* for the targets it has no rules for
	if val, ok := rules.FileRuleList[ruleKey("/sensitive/secret.txt", "/opt/app/bin/*")]; !ok || val[FILE]&DENY == 0 {
		t.Errorf("expected /opt/app/bin/* to inherit the block rule for /sensitive/secret.txt, got %v", val)
	}
	if val := rules.FileRuleList[ruleKey("/tmp/other.txt", "/opt/app/bin/*")]; val[FILE]&AUDIT == 0 {
		t.Errorf("expected /opt/app/bin/* to keep its audit rule for /tmp/other.txt, got %v", val)
	}

	// for the same target, the rule of the more specific source wins
	if val := rules.FileRuleList[ruleKey("/etc/hostname", "/opt/app/bin/*")]; val[FILE]&AUDIT == 0 || val[FILE]&DENY != 0 {
		t.Errorf("expected the audit rule of /opt/app/bin/* for /etc/hostname, got %v", val)
	}

	// the hint of /opt/app/bin/* for /data/ becomes the block rule of /opt/app/** with the hint kept,
	// so that /data/nested/ is still reached
	if val := rules.FileRuleList[ruleKey("/data/", "/opt/app/bin/*")]; val[FILE]&DIR == 0 || val[FILE]&DENY == 0 || val[FILE]&HINT == 0 {
		t.Errorf("expected /data/ in /opt/app/bin/* to be the inherited block rule with a hint, got %v", val)
	}
	if val := rules.FileRuleList[ruleKey("/data/nested/", "/opt/app/bin/*")]; val[FILE]&AUDIT == 0 {
		t.Errorf("expected the audit rule of /opt/app/bin/* for /data/nested/, got %v", val)
	}

	// process rules are inherited with their arguments
	key := ruleKey("/usr/bin/echo", "/opt/app/bin/*")
	if val := rules.ProcessRuleList[key]; val[PROCESS]&ARGSET == 0 {
		t.Errorf("expected /opt/app/bin/* to inherit the process rule for /usr/bin/echo, got %v", val)
	}
	if args := rules.ArgumentsList[ArgListKey{InnerKey: key}]; !reflect.DeepEqual(args, []string{"ok"}) {
		t.Errorf("expected the allowed arguments of the inherited rule, got %v", args)
	}

	// the rules of /opt/app/bin/* don't go to /opt/app/**
	if _, ok := rules.FileRuleList[ruleKey("/tmp/other.txt", "/opt/app/**")]; ok {
		t.Errorf("expected no rule for /tmp/other.txt in /opt/app/**")
	}
}
