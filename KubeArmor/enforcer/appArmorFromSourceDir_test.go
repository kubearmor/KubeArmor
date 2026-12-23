// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"testing"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestAppArmorSkipsDirFromSource(t *testing.T) {
	ae := &AppArmorEnforcer{}
	policies := []tp.SecurityPolicy{{
		Spec: tp.SecuritySpec{
			File: tp.FileType{
				MatchPaths: []tp.FilePathType{{
					Path:   "/etc/passwd",
					Action: "Block",
					FromSource: []tp.MatchSourceType{
						{Dir: "/abc/dev/"},
						{Path: "/usr/bin/cat"},
					},
				}},
			},
		},
	}}

	if !hasDirFromSource(policies[0].Spec) {
		t.Errorf("expected the policy to be reported as having a dir fromSource")
	}

	_, profile := ae.GenerateProfileBody(policies, tp.DefaultPosture{}, false)

	// the dir source must neither get a subprofile nor turn into a rule for every process
	if len(profile.FromSource) != 1 {
		t.Errorf("expected only the /usr/bin/cat subprofile, got %v", profile.FromSource)
	}
	if _, ok := profile.FromSource["/usr/bin/cat"]; !ok {
		t.Errorf("expected a subprofile for /usr/bin/cat")
	}
	if _, ok := profile.FilePaths["/etc/passwd"]; ok {
		t.Errorf("expected no global rule for /etc/passwd")
	}
}

func TestHasDirFromSource(t *testing.T) {
	if hasDirFromSource(tp.SecuritySpec{
		Network: tp.NetworkType{MatchProtocols: []tp.NetworkProtocolType{{Protocol: "tcp", FromSource: []tp.MatchSourceType{{Path: "/usr/bin/curl"}}}}},
	}) {
		t.Errorf("expected no dir fromSource for path entries")
	}
	if !hasDirFromSource(tp.SecuritySpec{
		Capabilities: tp.CapabilitiesType{MatchCapabilities: []tp.CapabilitiesCapabilityType{{Capability: "net_raw", FromSource: []tp.MatchSourceType{{Dir: "/abc/", Recursive: true}}}}},
	}) {
		t.Errorf("expected a dir fromSource in capabilities")
	}
}

func TestAppArmorDirOnlyAllowKeepsPosture(t *testing.T) {
	ae := &AppArmorEnforcer{}
	dirOnly := []tp.MatchSourceType{{Dir: "/abc/dev/", Recursive: true}}
	block := tp.DefaultPosture{FileAction: "block", NetworkAction: "block", CapabilitiesAction: "block"}

	policies := []tp.SecurityPolicy{{
		Spec: tp.SecuritySpec{
			Process: tp.ProcessType{
				MatchPaths:       []tp.ProcessPathType{{Path: "/bin/ls", Action: "Allow", FromSource: dirOnly}},
				MatchDirectories: []tp.ProcessDirectoryType{{Directory: "/bin/", Action: "Allow", FromSource: dirOnly}},
			},
			File: tp.FileType{
				MatchPaths:       []tp.FilePathType{{Path: "/etc/passwd", Action: "Allow", FromSource: dirOnly}},
				MatchDirectories: []tp.FileDirectoryType{{Directory: "/etc/", Action: "Allow", FromSource: dirOnly}},
			},
			Network:      tp.NetworkType{MatchProtocols: []tp.NetworkProtocolType{{Protocol: "tcp", Action: "Allow", FromSource: dirOnly}}},
			Capabilities: tp.CapabilitiesType{MatchCapabilities: []tp.CapabilitiesCapabilityType{{Capability: "net_raw", Action: "Allow", FromSource: dirOnly}}},
		},
	}}

	// a rule with only dir sources is skipped, so it must not switch the profile to an
	// allow list, which would block everything with nothing allowed
	_, profile := ae.GenerateProfileBody(policies, block, false)
	if !profile.File || !profile.Network || !profile.Capabilities {
		t.Errorf("expected file, network and capability to stay allowed, got file=%v network=%v capability=%v",
			profile.File, profile.Network, profile.Capabilities)
	}
	if len(profile.FromSource) != 0 {
		t.Errorf("expected no subprofiles, got %v", profile.FromSource)
	}

	// a path source next to the dir source is still enforced as before
	policies[0].Spec.File.MatchPaths[0].FromSource = append(dirOnly, tp.MatchSourceType{Path: "/usr/bin/cat"})
	_, profile = ae.GenerateProfileBody(policies, block, false)
	if profile.File {
		t.Errorf("expected the /usr/bin/cat allow rule to apply the block posture")
	}
	if _, ok := profile.FromSource["/usr/bin/cat"].FilePaths["/etc/passwd"]; !ok {
		t.Errorf("expected /etc/passwd in the /usr/bin/cat subprofile")
	}
}
