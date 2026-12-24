// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestAppArmorOptionsRendering(t *testing.T) {
	ae := &AppArmorEnforcer{}

	policy := tp.SecurityPolicy{
		Metadata: map[string]string{
			"namespaceName": "default",
			"policyName":    "block-wget",
		},
		Spec: tp.SecuritySpec{
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{
					{Path: "/bin/wget", Action: "Block"},
				},
			},
		},
	}
	posture := tp.DefaultPosture{
		FileAction:         "audit",
		NetworkAction:      "audit",
		CapabilitiesAction: "audit",
	}

	cases := []struct {
		name        string
		opts        tp.AppArmorProfileOptions
		procDeny    bool
		sysDeny     bool
		denyMount   bool
		allowMount  bool
		allowUmount bool
		allowPtrace bool
		allowDbus   bool
		allowSignal bool
		allowUnix   bool
	}{
		{
			name:      "default_or_net_bind_service",
			opts:      tp.AppArmorProfileOptions{},
			procDeny:  true,
			sysDeny:   true,
			denyMount: true,
		},
		{
			name:        "sys_admin_allow_mount",
			opts:        tp.AppArmorProfileOptions{AllowMount: true},
			procDeny:    true,
			sysDeny:     true,
			allowMount:  true,
			allowUmount: true,
		},
		{
			name:        "sys_ptrace_allow_ptrace",
			opts:        tp.AppArmorProfileOptions{AllowPtrace: true},
			procDeny:    true,
			sysDeny:     true,
			denyMount:   true,
			allowPtrace: true,
		},
		{
			name:        "all_capabilities_without_privileged",
			opts:        tp.AppArmorProfileOptions{AllowMount: true, AllowPtrace: true, AllowBPF: true},
			procDeny:    true,
			sysDeny:     true,
			allowMount:  true,
			allowUmount: true,
			allowPtrace: true,
		},
		{
			name:      "bpf_allow_bpf",
			opts:      tp.AppArmorProfileOptions{AllowBPF: true},
			procDeny:  true,
			sysDeny:   true,
			denyMount: true,
		},
		{
			name:        "privileged_true",
			opts:        tp.AppArmorProfileOptions{Privileged: true, AllowMount: true, AllowPtrace: true, AllowBPF: true},
			allowMount:  true,
			allowUmount: true,
			allowPtrace: true,
			allowDbus:   true,
			allowSignal: true,
			allowUnix:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profileName := "kubearmor-default-" + tc.name + "-app"

			defaultOut, err := ae.RenderDefaultAppArmorProfile(profileName, tc.opts)
			if err != nil {
				t.Fatalf("RenderDefaultAppArmorProfile failed: %v", err)
			}

			_, body := ae.GenerateProfileBody([]tp.SecurityPolicy{policy}, posture, tc.opts)
			body.Name = profileName
			policyOut, err := renderAppArmorTemplate(body)
			if err != nil {
				t.Fatalf("renderAppArmorTemplate failed: %v", err)
			}

			if !strings.Contains(policyOut, "deny /bin/wget x,") {
				t.Errorf("policy rule missing from rendered profile")
			}

			for label, out := range map[string]string{
				"default": defaultOut,
				"policy":  policyOut,
			} {
				assertRule(t, label, out, "deny @{PROC}/sysrq-trigger rwklx,", tc.procDeny)
				assertRule(t, label, out, "deny /sys/kernel/security/** rwklx,", tc.sysDeny)
				assertRule(t, label, out, "deny mount,", tc.denyMount)
				assertRule(t, label, out, "\tmount,", tc.allowMount)
				assertRule(t, label, out, "\tumount,", tc.allowUmount)
				assertRule(t, label, out, "\tptrace,", tc.allowPtrace)
				assertRule(t, label, out, "\tdbus,", tc.allowDbus)
				assertRule(t, label, out, "\tsignal,", tc.allowSignal)
				assertRule(t, label, out, "\tunix,", tc.allowUnix)
			}
		})
	}
}

func assertRule(t *testing.T, label, profile, rule string, want bool) {
	t.Helper()
	got := strings.Contains(profile, rule)
	if got != want {
		t.Errorf("[%s] rule %q present = %v, want %v", label, rule, got, want)
	}
}

func TestRegisterUnregisterProfileOptionsLifecycle(t *testing.T) {
	origDebug := cfg.GlobalCfg.Debug
	origK8sEnv := cfg.GlobalCfg.K8sEnv
	cfg.GlobalCfg.Debug = false
	cfg.GlobalCfg.K8sEnv = false
	defer func() {
		cfg.GlobalCfg.Debug = origDebug
		cfg.GlobalCfg.K8sEnv = origK8sEnv
	}()

	dir := t.TempDir()
	reloads := 0
	ae := &AppArmorEnforcer{
		Logger:                     &fd.Feeder{},
		AppArmorProfiles:           map[string][]string{},
		AppArmorProfilesLock:       &sync.RWMutex{},
		AppArmorProfileOptions:     map[string]tp.AppArmorProfileOptions{},
		AppArmorProfileOptionsLock: &sync.RWMutex{},
		rgx:                        regexp.MustCompile("profile kubearmor-.* {"),
		profileDir:                 dir,
		reloadProfile: func(string) error {
			reloads++
			return nil
		},
	}

	profileName := "kubearmor-default-web-app"
	profilePath := filepath.Join(dir, profileName)
	readDisk := func() string {
		t.Helper()
		b, err := os.ReadFile(profilePath)
		if err != nil {
			t.Fatalf("failed reading profile %s: %v", profilePath, err)
		}
		return string(b)
	}

	privOpts := tp.AppArmorProfileOptions{Privileged: true, AllowMount: true, AllowPtrace: true}
	if !ae.RegisterAppArmorProfile("web-1", profileName, privOpts) {
		t.Fatalf("initial RegisterAppArmorProfile failed")
	}
	assertRule(t, "initial_priv", readDisk(), "deny @{PROC}/sysrq-trigger rwklx,", true)
	assertRule(t, "initial_priv", readDisk(), "deny mount,", false)
	assertRule(t, "initial_priv", readDisk(), "\nsignal,", true)
	assertRule(t, "initial_priv", readDisk(), "dbus,", false)

	// Rolling update: new pod drops privileged while old pod still exists.
	if !ae.RegisterAppArmorProfile("web-2", profileName, tp.AppArmorProfileOptions{}) {
		t.Fatalf("rolling RegisterAppArmorProfile (tighten) failed")
	}
	assertRule(t, "tightened", readDisk(), "deny @{PROC}/sysrq-trigger rwklx,", true)
	assertRule(t, "tightened", readDisk(), "deny mount,", true)
	assertRule(t, "tightened", readDisk(), "\tsignal,", false)
	assertRule(t, "tightened", readDisk(), "\tdbus,", false)
	if got := ae.profileOptionsFor(profileName); got != (tp.AppArmorProfileOptions{}) {
		t.Fatalf("profileOptionsFor after tightening = %+v, want zero", got)
	}

	// Rolling update: new pod adds SYS_ADMIN (AllowMount) while existing pods remain.
	mountOpts := tp.AppArmorProfileOptions{AllowMount: true}
	if !ae.RegisterAppArmorProfile("web-3", profileName, mountOpts) {
		t.Fatalf("rolling RegisterAppArmorProfile (AllowMount) failed")
	}
	assertRule(t, "allow_mount", readDisk(), "deny @{PROC}/sysrq-trigger rwklx,", true)
	assertRule(t, "allow_mount", readDisk(), "deny mount,", false)
	assertRule(t, "allow_mount", readDisk(), "\tmount,", true)
	assertRule(t, "allow_mount", readDisk(), "\tptrace,", false)

	// Policy update must pick up the updated AllowMount options.
	ep := tp.EndPoint{
		NamespaceName: "default",
		EndPointName:  "web",
		DefaultPosture: tp.DefaultPosture{
			FileAction:         "audit",
			NetworkAction:      "audit",
			CapabilitiesAction: "audit",
		},
	}
	pol := tp.SecurityPolicy{
		Metadata: map[string]string{"namespaceName": "default", "policyName": "block-wget"},
		Spec: tp.SecuritySpec{
			Process: tp.ProcessType{
				MatchPaths: []tp.ProcessPathType{{Path: "/bin/wget", Action: "Block"}},
			},
		},
	}
	ae.UpdateAppArmorProfile(ep, profileName, []tp.SecurityPolicy{pol})
	assertRule(t, "policy_after_rolling", readDisk(), "deny /bin/wget x,", true)
	assertRule(t, "policy_after_rolling", readDisk(), "\tmount,", true)
	assertRule(t, "policy_after_rolling", readDisk(), "deny @{PROC}/sysrq-trigger rwklx,", true)

	// Unregistering non-last pods keeps profile and stored options intact.
	if !ae.UnregisterAppArmorProfile("web-1", profileName, tp.AppArmorProfileOptions{}) {
		t.Fatalf("unregister web-1 failed")
	}
	if !ae.UnregisterAppArmorProfile("web-2", profileName, tp.AppArmorProfileOptions{}) {
		t.Fatalf("unregister web-2 failed")
	}
	if got := ae.profileOptionsFor(profileName); got != mountOpts {
		t.Fatalf("profileOptionsFor while web-3 remains = %+v, want %+v", got, mountOpts)
	}

	// Unregistering the last pod clears map entries and resets profile to strict default.
	if !ae.UnregisterAppArmorProfile("web-3", profileName, tp.AppArmorProfileOptions{}) {
		t.Fatalf("unregister last pod web-3 failed")
	}
	if _, exists := ae.AppArmorProfiles[profileName]; exists {
		t.Fatalf("expected AppArmorProfiles[%s] to be deleted after last pod left", profileName)
	}
	if _, exists := ae.AppArmorProfileOptions[profileName]; exists {
		t.Fatalf("expected AppArmorProfileOptions[%s] to be deleted after last pod left", profileName)
	}
	assertRule(t, "reset_after_last_pod", readDisk(), "deny mount,", true)
	assertRule(t, "reset_after_last_pod", readDisk(), "\tmount,", false)

	// A new pod starting afterwards picks up its own options cleanly.
	ptraceOpts := tp.AppArmorProfileOptions{AllowPtrace: true}
	if !ae.RegisterAppArmorProfile("web-4", profileName, ptraceOpts) {
		t.Fatalf("re-register web-4 after empty list failed")
	}
	assertRule(t, "reregister_ptrace", readDisk(), "\tptrace,", true)
	assertRule(t, "reregister_ptrace", readDisk(), "deny mount,", true)
	if reloads == 0 {
		t.Fatalf("expected apparmor reload callback to be invoked")
	}
}

func appArmorGlobToRegex(t *testing.T, glob string) *regexp.Regexp {
	t.Helper()
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(glob); i++ {
		switch glob[i] {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '[':
			end := strings.IndexByte(glob[i:], ']')
			if end == -1 {
				t.Fatalf("unclosed bracket in AppArmor glob %q", glob)
			}
			cls := glob[i : i+end+1]
			if strings.HasPrefix(cls, "[^") {
				cls = "[^/" + cls[2:]
			}
			b.WriteString(cls)
			i += end
		default:
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		}
	}
	b.WriteByte('$')
	return regexp.MustCompile(b.String())
}

func TestAppArmorBPFCarveOut(t *testing.T) {
	ae := &AppArmorEnforcer{}
	profileName := "kubearmor-default-ebpf-agent-app"
	opts := tp.AppArmorProfileOptions{AllowBPF: true}

	rendered, err := ae.RenderDefaultAppArmorProfile(profileName, opts)
	if err != nil {
		t.Fatalf("RenderDefaultAppArmorProfile failed: %v", err)
	}

	// Verify parser acceptance if apparmor_parser and base includes exist on host.
	if parserPath, err := exec.LookPath("apparmor_parser"); err == nil {
		if _, err := os.Stat("/etc/apparmor.d/abstractions/base"); err == nil {
			tmpDir := t.TempDir()
			tmpFile := filepath.Join(tmpDir, profileName)
			cacheDir := filepath.Join(tmpDir, "cache")
			if err := os.MkdirAll(cacheDir, 0o700); err != nil {
				t.Fatalf("failed creating temp cache dir: %v", err)
			}
			if err := os.WriteFile(tmpFile, []byte(rendered), 0o600); err != nil {
				t.Fatalf("failed writing temp profile: %v", err)
			}
			if out, err := exec.Command(parserPath, "-Q", "-K", "-L", cacheDir, tmpFile).CombinedOutput(); err != nil {
				t.Fatalf("apparmor_parser -Q -K failed: %v\n%s", err, string(out))
			}
		}
	}

	var sysDenyGlobs []*regexp.Regexp
	for line := range strings.SplitSeq(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "deny /sys/") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			t.Fatalf("unexpected deny rule format: %q", trimmed)
		}
		sysDenyGlobs = append(sysDenyGlobs, appArmorGlobToRegex(t, fields[1]))
	}
	if len(sysDenyGlobs) == 0 {
		t.Fatalf("expected /sys deny rules in rendered profile")
	}

	isDenied := func(path string) bool {
		for _, re := range sysDenyGlobs {
			if re.MatchString(path) {
				return true
			}
		}
		return false
	}

	allowedPaths := []string{
		"/sys/fs/bpf/map",
		"/sys/fs/bpf/cilium/tc/globals/map",
		"/sys/fs/cgroup/kubepods/memory.current",
	}
	for _, p := range allowedPaths {
		if isDenied(p) {
			t.Errorf("expected %q to be allowed under AllowBPF, but it matched a /sys deny rule", p)
		}
	}

	deniedPaths := []string{
		"/sys/fs/btrfs/uuid/label",
		"/sys/fs/fuse/connections",
		"/sys/kernel/security/apparmor/profiles",
		"/sys/firmware/efi/efivars/SecureBoot",
		"/sys/class/net/eth0/mtu",
	}
	for _, p := range deniedPaths {
		if !isDenied(p) {
			t.Errorf("expected %q to stay denied under AllowBPF, but no /sys deny rule matched", p)
		}
	}
}
