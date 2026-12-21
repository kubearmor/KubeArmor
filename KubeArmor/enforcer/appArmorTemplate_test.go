// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

const hostProfileName = "kubearmor.host /{usr/,}bin/*sh"

// profileWithFromSource returns a profile that blocks TCP for /usr/bin/bash
// through a fromSource sub-profile
func profileWithFromSource(name string) Profile {
	var p Profile
	p.Init()
	p.Privileged = true
	p.Name = name

	var fs FromSourceConfig
	fs.ProfileHeader.Init()
	fs.Rules.Init()
	fs.NetworkRules["tcp"] = RuleConfig{Deny: true}
	p.FromSource["/usr/bin/bash"] = fs

	return p
}

func TestHostFromSourceSubProfileAttachesToBinary(t *testing.T) {
	p := profileWithFromSource(hostProfileName)
	markHostProfile(&p)

	out, err := renderAppArmorProfile(p)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	// kubearmor/KubeArmor#3137: the sub-profile must attach to the binary,
	// otherwise a bash not started from a kubearmor.host shell escapes it
	header := "profile kubearmor_usrbinbash /usr/bin/bash flags=(attach_disconnected,mediate_deleted) {"
	if !strings.Contains(out, header) {
		t.Fatalf("host sub-profile header %q not found in:\n%s", header, out)
	}

	// the dispatcher keeps handing bash over from kubearmor.host
	if !strings.Contains(out, "/usr/bin/bash px -> kubearmor_usrbinbash,") {
		t.Errorf("dispatcher rule missing from host profile:\n%s", out)
	}

	sub := out[strings.Index(out, header):]
	if !strings.Contains(sub, "deny network tcp,") {
		t.Errorf("deny rule missing from host sub-profile:\n%s", sub)
	}

	// attached host sub-profiles get the privileged baseline of kubearmor.host
	for _, rule := range []string{"signal,", "unix,", "ptrace,", "dbus,"} {
		if !strings.Contains(sub, rule) {
			t.Errorf("host sub-profile is missing %q:\n%s", rule, sub)
		}
	}
}

func TestContainerFromSourceSubProfileHasNoAttachment(t *testing.T) {
	// container sub-profiles must never attach, or they would confine host binaries
	p := profileWithFromSource("kubearmor-default-ubuntu-1")

	out, err := renderAppArmorProfile(p)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	header := "profile kubearmor-default-ubuntu-1_usrbinbash {"
	if !strings.Contains(out, header) {
		t.Fatalf("container sub-profile header %q not found in:\n%s", header, out)
	}

	sub := out[strings.Index(out, header):]
	if strings.Contains(sub, "## == For privileged workloads == ##") {
		t.Errorf("container sub-profile unexpectedly got the privileged baseline:\n%s", sub)
	}
}

func TestStaleAppArmorProfiles(t *testing.T) {
	ae := &AppArmorEnforcer{rgx: regexp.MustCompile(appArmorProfileHeaderPattern)}

	withSub := profileWithFromSource(hostProfileName)
	markHostProfile(&withSub)
	oldProfile, err := renderAppArmorProfile(withSub)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	var withoutSub Profile
	withoutSub.Init()
	withoutSub.Privileged = true
	withoutSub.Name = hostProfileName
	markHostProfile(&withoutSub)
	newProfile, err := renderAppArmorProfile(withoutSub)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	stale := ae.StaleAppArmorProfiles(oldProfile, newProfile)
	want := []string{"profile kubearmor_usrbinbash /usr/bin/bash flags=(attach_disconnected,mediate_deleted) {"}
	if !slices.Equal(stale, want) {
		t.Errorf("stale profiles = %q, want %q", stale, want)
	}

	if got := ae.StaleAppArmorProfiles(oldProfile, oldProfile); len(got) != 0 {
		t.Errorf("unchanged profile reported stale profiles %q", got)
	}

	// kubearmor.host itself must never be unloaded
	for _, s := range ae.StaleAppArmorProfiles(oldProfile, "") {
		if strings.Contains(s, "kubearmor.host") {
			t.Errorf("kubearmor.host reported as stale: %q", s)
		}
	}
}
