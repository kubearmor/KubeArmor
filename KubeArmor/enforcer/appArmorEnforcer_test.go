// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package enforcer

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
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

	// register second pod sharing the same AppArmorProfile
	if ok := enforcer.RegisterAppArmorProfile("test-2", "test-profile", true); !ok {
		t.Fatalf("Failed to register second pod on AppArmorProfile")
	}

	// unregister first pod; profile should remain while second pod is active
	if ok := enforcer.UnregisterAppArmorProfile("test", "test-profile", true); !ok {
		t.Fatalf("Failed to unregister first pod from AppArmorProfile")
	}
	if _, err := os.Stat("/etc/apparmor.d/test-profile"); err != nil {
		t.Fatalf("Expected /etc/apparmor.d/test-profile to remain while pods still use it: %v", err)
	}

	// unregister last pod; profile file and map entries should be removed
	if ok := enforcer.UnregisterAppArmorProfile("test-2", "test-profile", true); !ok {
		t.Fatalf("Failed to unregister last pod from AppArmorProfile")
	}
	if _, err := os.Stat("/etc/apparmor.d/test-profile"); !os.IsNotExist(err) {
		t.Fatalf("Expected /etc/apparmor.d/test-profile to be deleted, got err=%v", err)
	}
	if _, exists := enforcer.AppArmorProfiles["test-profile"]; exists {
		t.Fatalf("Expected test-profile to be removed from AppArmorProfiles")
	}

	// Ensure concurrent/late policy update after pod deletion does not recreate the profile
	origK8sEnv := cfg.GlobalCfg.K8sEnv
	cfg.GlobalCfg.K8sEnv = true
	enforcer.UpdateAppArmorProfile(tp.EndPoint{NamespaceName: "default", EndPointName: "test"}, "test-profile", nil)
	cfg.GlobalCfg.K8sEnv = origK8sEnv
	if _, err := os.Stat("/etc/apparmor.d/test-profile"); !os.IsNotExist(err) {
		t.Fatalf("Expected /etc/apparmor.d/test-profile not to be recreated after pod deletion, got err=%v", err)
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

func TestUnregisterAppArmorProfileCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := t.TempDir()
	profileName := "kubearmor-test-profile"
	profilePath := filepath.Join(tmpDir, profileName)
	profilesFile := filepath.Join(tmpDir, "kernel-profiles")
	argsLog := filepath.Join(binDir, "parser.args")
	failFlag := filepath.Join(binDir, "fail")

	origDir := appArmorDir
	origProfilesFile := appArmorProfilesFile
	appArmorDir = tmpDir + string(os.PathSeparator)
	appArmorProfilesFile = profilesFile
	t.Cleanup(func() {
		appArmorDir = origDir
		appArmorProfilesFile = origProfilesFile
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to allocate free port: %v", err)
	}
	freePort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("Failed to close temporary listener: %v", err)
	}

	origGRPC := cfg.GlobalCfg.GRPC
	origLogPath := cfg.GlobalCfg.LogPath
	origK8sEnv := cfg.GlobalCfg.K8sEnv
	cfg.GlobalCfg.GRPC = freePort
	cfg.GlobalCfg.LogPath = "none"
	t.Cleanup(func() {
		cfg.GlobalCfg.GRPC = origGRPC
		cfg.GlobalCfg.LogPath = origLogPath
		cfg.GlobalCfg.K8sEnv = origK8sEnv
	})

	if err := os.WriteFile(profilePath, []byte("## == Managed by KubeArmor == ##\n"), 0600); err != nil {
		t.Fatalf("Failed to create temp profile: %v", err)
	}
	if err := os.WriteFile(profilesFile, []byte(profileName+" (enforce)\n"), 0600); err != nil {
		t.Fatalf("Failed to create temp kernel profiles file: %v", err)
	}

	parserScript := "#!/bin/sh\n" +
		"echo \"$*\" >> \"" + argsLog + "\"\n" +
		"if [ -f \"" + failFlag + "\" ]; then exit 1; fi\n" +
		"exit 0\n"
	parserPath := filepath.Join(binDir, "apparmor_parser")
	if err := os.WriteFile(parserPath, []byte(parserScript), 0700); err != nil {
		t.Fatalf("Failed to create mock apparmor_parser: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	node := tp.Node{}
	nodeLock := new(sync.RWMutex)
	logger := feeder.NewFeeder(&node, &nodeLock)
	if logger == nil {
		t.Fatalf("Failed to create logger")
	}
	t.Cleanup(func() {
		if err := logger.DestroyFeeder(); err != nil {
			t.Errorf("Failed to destroy logger: %v", err)
		}
	})

	ae := &AppArmorEnforcer{
		Logger:                         logger,
		ApparmorDefault:                "## == Managed by KubeArmor == ##\nprofile apparmor-default {}\n",
		ApparmorDefaultPrivileged:      "## == Managed by KubeArmor == ##\nprofile apparmor-default {}\n",
		AppArmorProfiles:               map[string][]string{},
		AppArmorProfilesLock:           new(sync.RWMutex),
		AppArmorPrivilegedProfiles:     map[string]struct{}{profileName: {}},
		AppArmorPrivilegedProfilesLock: new(sync.RWMutex),
	}

	// Missing profile returns false
	if ok := ae.UnregisterAppArmorProfile("ns1/web", "missing-profile", false); ok {
		t.Fatalf("Expected false for missing profile")
	}

	// Two pods with the same name in different namespaces share the profile
	ae.AppArmorProfiles[profileName] = []string{"ns1/web"}
	if ok := ae.RegisterAppArmorProfile("ns2/web", profileName, true); !ok {
		t.Fatalf("Expected RegisterAppArmorProfile to succeed for ns2/web")
	}
	if len(ae.AppArmorProfiles[profileName]) != 2 {
		t.Fatalf("Expected 2 namespaced pods tracked, got %v", ae.AppArmorProfiles[profileName])
	}

	// Deleting ns1/web keeps the profile file active for ns2/web
	if ok := ae.UnregisterAppArmorProfile("ns1/web", profileName, true); !ok {
		t.Fatalf("Expected true when unregistering ns1/web while ns2/web remains")
	}
	if _, err := os.Stat(profilePath); err != nil {
		t.Fatalf("Expected profile file to stay while ns2/web remains: %v", err)
	}

	// Last pod with failing apparmor_parser -R returns false, keeps file, and clears map entries
	if err := os.WriteFile(failFlag, []byte("1"), 0600); err != nil {
		t.Fatalf("Failed to create fail flag: %v", err)
	}
	if ok := ae.UnregisterAppArmorProfile("ns2/web", profileName, true); ok {
		t.Fatalf("Expected false when apparmor_parser -R fails")
	}
	if _, err := os.Stat(profilePath); err != nil {
		t.Fatalf("Expected profile file to remain after detach failure: %v", err)
	}
	if _, exists := ae.AppArmorProfiles[profileName]; exists {
		t.Fatalf("Expected profile to be cleared from AppArmorProfiles after detach failure")
	}
	if _, exists := ae.AppArmorPrivilegedProfiles[profileName]; exists {
		t.Fatalf("Expected profile to be cleared from AppArmorPrivilegedProfiles after detach failure")
	}

	// Re-registering after a failed cleanup must reload via apparmor_parser -r -W
	if err := os.Remove(failFlag); err != nil {
		t.Fatalf("Failed to remove fail flag: %v", err)
	}
	if ok := ae.RegisterAppArmorProfile("ns3/web", profileName, true); !ok {
		t.Fatalf("Expected RegisterAppArmorProfile to succeed for ns3/web after failed cleanup")
	}
	argsBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("Failed to read parser args log: %v", err)
	}
	if !strings.Contains(string(argsBytes), "-r -W "+profilePath) {
		t.Fatalf("Expected apparmor_parser -r -W %s to run on re-register, got:\n%s", profilePath, string(argsBytes))
	}

	// Already-unloaded profile skips -R and still deletes the orphaned file and map entries
	if err := os.WriteFile(profilesFile, []byte("other-profile (enforce)\n"), 0600); err != nil {
		t.Fatalf("Failed to update temp kernel profiles file: %v", err)
	}
	if err := os.WriteFile(argsLog, []byte(""), 0600); err != nil {
		t.Fatalf("Failed to clear parser args log: %v", err)
	}
	if err := os.WriteFile(failFlag, []byte("1"), 0600); err != nil {
		t.Fatalf("Failed to create fail flag: %v", err)
	}
	if ok := ae.UnregisterAppArmorProfile("ns3/web", profileName, true); !ok {
		t.Fatalf("Expected true when cleaning up an already-unloaded profile")
	}
	if _, err := os.Stat(profilePath); !os.IsNotExist(err) {
		t.Fatalf("Expected orphaned profile file to be deleted, got err=%v", err)
	}
	if _, exists := ae.AppArmorProfiles[profileName]; exists {
		t.Fatalf("Expected profile to be removed from AppArmorProfiles")
	}
	if _, exists := ae.AppArmorPrivilegedProfiles[profileName]; exists {
		t.Fatalf("Expected profile to be removed from AppArmorPrivilegedProfiles")
	}
	argsBytes, err = os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("Failed to read parser args log: %v", err)
	}
	if strings.Contains(string(argsBytes), "-R ") {
		t.Fatalf("Expected apparmor_parser -R to be skipped for unloaded profile, got:\n%s", string(argsBytes))
	}

	// RemoveSafe failure still clears map entries so next register reloads the profile
	if os.Geteuid() != 0 {
		roDir := t.TempDir()
		roProfile := filepath.Join(roDir, profileName)
		if err := os.WriteFile(roProfile, []byte("## == Managed by KubeArmor == ##\n"), 0600); err != nil {
			t.Fatalf("Failed to create ro profile: %v", err)
		}
		if err := os.Chmod(roDir, 0500); err != nil {
			t.Fatalf("Failed to chmod temp dir read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0700) })

		appArmorDir = roDir + string(os.PathSeparator)
		ae.AppArmorProfiles[profileName] = []string{"ns4/web"}
		ae.AppArmorPrivilegedProfiles[profileName] = struct{}{}
		if ok := ae.UnregisterAppArmorProfile("ns4/web", profileName, true); ok {
			t.Fatalf("Expected false when RemoveSafe fails on read-only directory")
		}
		if _, exists := ae.AppArmorProfiles[profileName]; exists {
			t.Fatalf("Expected profile to be cleared from AppArmorProfiles after RemoveSafe failure")
		}
		if _, exists := ae.AppArmorPrivilegedProfiles[profileName]; exists {
			t.Fatalf("Expected profile to be cleared from AppArmorPrivilegedProfiles after RemoveSafe failure")
		}
		appArmorDir = tmpDir + string(os.PathSeparator)
	}

	// UpdateAppArmorProfile guard skips recreating deleted profile in K8s mode
	cfg.GlobalCfg.K8sEnv = true
	ae.UpdateAppArmorProfile(tp.EndPoint{NamespaceName: "default", EndPointName: "ns3/web"}, profileName, nil)
	if _, err := os.Stat(profilePath); !os.IsNotExist(err) {
		t.Fatalf("Expected profile file not to be recreated by UpdateAppArmorProfile, got err=%v", err)
	}
}
