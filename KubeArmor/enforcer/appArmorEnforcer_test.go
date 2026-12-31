// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"os"
	"strings"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	"github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestAppArmorEnforcer(t *testing.T) {
	// check AppArmor
	if _, err := os.Stat("/sys/kernel/security/lsm"); err != nil {
		t.Log("[INFO] Unable to access /sys/kernel/security/lsm")
	}
	lsm, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Log("[INFO] Unable to read /sys/kernel/security/lsm")
		return
	}
	if !strings.Contains(string(lsm), "apparmor") {
		t.Log("[INFO] AppArmor is not enabled")
		return
	}

	// node
	node := tp.Node{}
	nodeLock := new(sync.RWMutex)

	// load configuration
	if err := cfg.LoadConfig(); err != nil {
		t.Log("[FAIL] Failed to load configuration")
		return
	}

	// configuration
	cfg.GlobalCfg.Policy = true
	cfg.GlobalCfg.HostPolicy = true

	// create logger
	logger := feeder.NewFeeder(&node, &nodeLock)
	if logger == nil {
		t.Log("[FAIL] Failed to create logger")
		return
	}
	t.Log("[PASS] Created logger")

	// create AppArmor Enforcer
	enforcer := NewAppArmorEnforcer(node, logger)
	if enforcer == nil {
		t.Log("[FAIL] Failed to create AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Created AppArmor Enforcer")

	// destroy AppArmor Enforcer
	if err := enforcer.DestroyAppArmorEnforcer(); err != nil {
		t.Log("[FAIL] Failed to destroy AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Destroyed AppArmor Enforcer")

	// destroy logger
	if err := logger.DestroyFeeder(); err != nil {
		t.Log("[FAIL] Failed to destroy logger")
		return
	}
	t.Log("[PASS] Destroyed logger")
}

func TestAppArmorProfile(t *testing.T) {
	// check AppArmor
	if _, err := os.Stat("/sys/kernel/security/lsm"); err != nil {
		t.Log("[INFO] Unable to access /sys/kernel/security/lsm")
	}
	lsm, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Log("[INFO] Unable to read /sys/kernel/security/lsm")
		return
	}
	if !strings.Contains(string(lsm), "apparmor") {
		t.Log("[INFO] AppArmor is not enabled")
		return
	}

	// node
	node := tp.Node{}
	nodeLock := new(sync.RWMutex)

	// configuration
	cfg.GlobalCfg.Policy = true
	cfg.GlobalCfg.HostPolicy = false

	// create logger
	logger := feeder.NewFeeder(&node, &nodeLock)
	if logger == nil {
		t.Log("[FAIL] Failed to create logger")
		return
	}
	t.Log("[PASS] Created logger")

	// create AppArmor Enforcer
	enforcer := NewAppArmorEnforcer(node, logger)
	if enforcer == nil {
		t.Log("[FAIL] Failed to create AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Created AppArmor Enforcer")

	// register AppArmorProfile
	if ok := enforcer.RegisterAppArmorProfile("test", "test-profile", true); !ok {
		t.Log("[FAIL] Failed to register AppArmorProfile")

		if err := enforcer.DestroyAppArmorEnforcer(); err != nil {
			t.Log("[FAIL] Failed to destroy AppArmor Enforcer")

			if err := logger.DestroyFeeder(); err != nil {
				t.Log("[FAIL] Failed to destroy logger")
				return
			}

			return
		}

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Registered AppArmorProfile")

	// unregister AppArmorProfile
	if ok := enforcer.UnregisterAppArmorProfile("test", "test-profile", true); !ok {
		t.Log("[FAIL] Failed to unregister AppArmorProfile")

		if err := enforcer.DestroyAppArmorEnforcer(); err != nil {
			t.Log("[FAIL] Failed to destroy AppArmor Enforcer")

			if err := logger.DestroyFeeder(); err != nil {
				t.Log("[FAIL] Failed to destroy logger")
				return
			}

			return
		}

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Unregister AppArmorProfile")

	// destroy AppArmor Enforcer
	if err := enforcer.DestroyAppArmorEnforcer(); err != nil {
		t.Log("[FAIL] Failed to destroy AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Destroyed AppArmor Enforcer")

	// destroy logger
	if err := logger.DestroyFeeder(); err != nil {
		t.Log("[FAIL] Failed to destroy logger")
		return
	}
	t.Log("[PASS] Destroyed logger")
}

func TestHostAppArmorProfile(t *testing.T) {
	// check AppArmor
	if _, err := os.Stat("/sys/kernel/security/lsm"); err != nil {
		t.Log("[INFO] Unable to access /sys/kernel/security/lsm")
	}
	lsm, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Log("[INFO] Unable to read /sys/kernel/security/lsm")
		return
	}
	if !strings.Contains(string(lsm), "apparmor") {
		t.Log("[INFO] AppArmor is not enabled")
		return
	}

	// node
	node := tp.Node{}
	nodeLock := new(sync.RWMutex)

	// configuration
	cfg.GlobalCfg.Policy = false
	cfg.GlobalCfg.HostPolicy = true

	// create logger
	logger := feeder.NewFeeder(&node, &nodeLock)
	if logger == nil {
		t.Log("[FAIL] Failed to create logger")
		return
	}
	t.Log("[PASS] Created logger")

	// create AppArmor Enforcer
	enforcer := NewAppArmorEnforcer(node, logger)
	if enforcer == nil {
		t.Log("[FAIL] Failed to create AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Created AppArmor Enforcer")

	// destroy AppArmor Enforcer
	if err := enforcer.DestroyAppArmorEnforcer(); err != nil {
		t.Log("[FAIL] Failed to destroy AppArmor Enforcer")

		if err := logger.DestroyFeeder(); err != nil {
			t.Log("[FAIL] Failed to destroy logger")
			return
		}

		return
	}
	t.Log("[PASS] Destroyed AppArmor Enforcer")

	// destroy logger
	if err := logger.DestroyFeeder(); err != nil {
		t.Log("[FAIL] Failed to destroy logger")
		return
	}
	t.Log("[PASS] Destroyed logger")
}

func TestAppArmorAllowedArgsSkipped(t *testing.T) {
	prevDebug := cfg.GlobalCfg.Debug
	cfg.GlobalCfg.Debug = false
	defer func() {
		cfg.GlobalCfg.Debug = prevDebug
	}()

	enforcers := []struct {
		name string
		ae   *AppArmorEnforcer
	}{
		{name: "nil logger", ae: &AppArmorEnforcer{}},
		{name: "non-nil logger", ae: &AppArmorEnforcer{Logger: &feeder.Feeder{}}},
	}

	for _, enf := range enforcers {
		t.Run(enf.name+"/block path with allowedArgs is skipped", func(t *testing.T) {
			policies := []tp.SecurityPolicy{
				{
					Spec: tp.SecuritySpec{
						Process: tp.ProcessType{
							MatchPaths: []tp.ProcessPathType{
								{
									Path:        "/usr/bin/echo",
									AllowedArgs: []string{"allowed_token"},
									Action:      "Block",
								},
							},
						},
					},
				},
			}

			count, prof := enf.ae.GenerateProfileBody(policies, tp.DefaultPosture{FileAction: "audit"}, false)
			if count != 0 {
				t.Fatalf("expected 0 rules, got %d", count)
			}
			if len(prof.ProcessPaths) != 0 {
				t.Fatalf("expected empty ProcessPaths, got %+v", prof.ProcessPaths)
			}
			if len(prof.FromSource) != 0 {
				t.Fatalf("expected empty FromSource, got %+v", prof.FromSource)
			}
			if !prof.File {
				t.Fatalf("expected prof.File to remain true")
			}
		})

		t.Run(enf.name+"/block execName with allowedArgs is skipped", func(t *testing.T) {
			policies := []tp.SecurityPolicy{
				{
					Spec: tp.SecuritySpec{
						Process: tp.ProcessType{
							MatchPaths: []tp.ProcessPathType{
								{
									ExecName:    "echo",
									AllowedArgs: []string{"allowed_token"},
									Action:      "Block",
								},
							},
						},
					},
				},
			}

			count, prof := enf.ae.GenerateProfileBody(policies, tp.DefaultPosture{FileAction: "audit"}, false)
			if count != 0 || len(prof.ProcessPaths) != 0 {
				t.Fatalf("expected execName rule with allowedArgs to be skipped, got count=%d ProcessPaths=%+v", count, prof.ProcessPaths)
			}
		})

		t.Run(enf.name+"/allow with allowedArgs does not flip prof.File to default-deny", func(t *testing.T) {
			policies := []tp.SecurityPolicy{
				{
					Spec: tp.SecuritySpec{
						Process: tp.ProcessType{
							MatchPaths: []tp.ProcessPathType{
								{
									Path:        "/usr/bin/echo",
									AllowedArgs: []string{"allowed_token"},
									Action:      "Allow",
								},
							},
						},
					},
				},
			}

			count, prof := enf.ae.GenerateProfileBody(policies, tp.DefaultPosture{FileAction: "block"}, false)
			if count != 0 {
				t.Fatalf("expected 0 rules, got %d", count)
			}
			if !prof.File {
				t.Fatalf("expected prof.File to remain true so profile does not switch to empty allowlist/default-deny")
			}
			if len(prof.ProcessPaths) != 0 {
				t.Fatalf("expected empty ProcessPaths, got %+v", prof.ProcessPaths)
			}
		})

		t.Run(enf.name+"/fromSource with allowedArgs creates no subprofile", func(t *testing.T) {
			policies := []tp.SecurityPolicy{
				{
					Spec: tp.SecuritySpec{
						Process: tp.ProcessType{
							MatchPaths: []tp.ProcessPathType{
								{
									Path:        "/usr/bin/echo",
									AllowedArgs: []string{"allowed_token"},
									FromSource:  []tp.MatchSourceType{{Path: "/bin/bash"}},
									Action:      "Allow",
								},
							},
						},
					},
				},
			}

			count, prof := enf.ae.GenerateProfileBody(policies, tp.DefaultPosture{FileAction: "block"}, false)
			if count != 0 || len(prof.FromSource) != 0 || !prof.File {
				t.Fatalf("expected FromSource rule with allowedArgs to be skipped cleanly, got count=%d FromSource=%+v File=%v", count, prof.FromSource, prof.File)
			}
		})

		t.Run(enf.name+"/mixed policy keeps supported rules and skips allowedArgs rule", func(t *testing.T) {
			policies := []tp.SecurityPolicy{
				{
					Spec: tp.SecuritySpec{
						Process: tp.ProcessType{
							MatchPaths: []tp.ProcessPathType{
								{
									Path:   "/usr/bin/curl",
									Action: "Block",
								},
								{
									Path:        "/usr/bin/echo",
									AllowedArgs: []string{"allowed_token"},
									Action:      "Block",
								},
							},
						},
					},
				},
			}

			count, prof := enf.ae.GenerateProfileBody(policies, tp.DefaultPosture{FileAction: "audit"}, false)
			if count != 1 {
				t.Fatalf("expected 1 rule, got %d", count)
			}
			if rule, ok := prof.ProcessPaths["/usr/bin/curl"]; !ok || !rule.Deny {
				t.Fatalf("expected /usr/bin/curl deny rule to be present, got %+v", prof.ProcessPaths)
			}
			if _, ok := prof.ProcessPaths["/usr/bin/echo"]; ok {
				t.Fatalf("expected /usr/bin/echo rule with allowedArgs to be skipped, got %+v", prof.ProcessPaths)
			}
		})
	}
}
