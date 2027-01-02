// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package usbdevicehandler

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	"k8s.io/utils/ptr"
)

const (
	massStorage = "8/6/80"
	keyboard    = "3/1/1"
	printer     = "7/1/2"
)

func newTestHandler(t *testing.T, posture string) *USBDeviceHandler {
	t.Helper()

	old := cfg.GlobalCfg.HostDefaultDevicePosture
	cfg.GlobalCfg.HostDefaultDevicePosture = posture
	t.Cleanup(func() { cfg.GlobalCfg.HostDefaultDevicePosture = old })

	return &USBDeviceHandler{
		Logger:             &fd.Feeder{},
		RulesLock:          &sync.RWMutex{},
		BlockedDevices:     make(map[string]usbDevice),
		BlockedDevicesLock: &sync.RWMutex{},
	}
}

// plugIn creates a fake sysfs entry that is authorized, like a newly attached device, and reports it
func plugIn(t *testing.T, de *USBDeviceHandler, root, name, info string) string {
	t.Helper()

	sysPath := filepath.Join(root, name)
	if err := os.MkdirAll(sysPath, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysPath, "authorized"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	de.handleDeviceAdd(sysPath, info)
	return sysPath
}

func expectAuthorized(t *testing.T, sysPath string, want bool) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(sysPath, "authorized")) // #nosec G304
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data) == "1"; got != want {
		t.Errorf("%s: authorized = %v, want %v", filepath.Base(sysPath), got, want)
	}
}

func devicePolicy(devices ...tp.DeviceMatchType) tp.HostSecurityPolicy {
	return tp.HostSecurityPolicy{Spec: tp.HostSecuritySpec{Device: tp.DeviceType{MatchDevice: devices}}}
}

func TestUnblockAllDevicesOfDeletedRule(t *testing.T) {
	de := newTestHandler(t, "audit")
	root := t.TempDir()

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{
		devicePolicy(tp.DeviceMatchType{Class: "MASS-STORAGE", Action: "Block"}),
	})
	first := plugIn(t, de, root, "1-1:1.0", massStorage)
	second := plugIn(t, de, root, "1-2:1.0", massStorage)
	expectAuthorized(t, first, false)
	expectAuthorized(t, second, false)

	de.UpdateHostSecurityPolicies(nil)
	expectAuthorized(t, first, true)
	expectAuthorized(t, second, true)
}

func TestUnblockAllDevicesOnDestroy(t *testing.T) {
	de := newTestHandler(t, "audit")
	root := t.TempDir()

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{
		devicePolicy(tp.DeviceMatchType{Class: "MASS-STORAGE", Action: "Block"}),
	})
	first := plugIn(t, de, root, "1-1:1.0", massStorage)
	second := plugIn(t, de, root, "1-2:1.0", massStorage)

	if err := de.DestroyUSBDeviceHandler(); err != nil {
		t.Fatal(err)
	}
	expectAuthorized(t, first, true)
	expectAuthorized(t, second, true)
}

func TestDefaultPostureBlockSurvivesPolicyUpdate(t *testing.T) {
	de := newTestHandler(t, "block")
	root := t.TempDir()
	allowKeyboard := devicePolicy(tp.DeviceMatchType{Class: "HID", Action: "Allow"})

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{allowKeyboard})
	storage := plugIn(t, de, root, "1-1:1.0", massStorage)
	prn := plugIn(t, de, root, "1-2:1.0", printer)
	kbd := plugIn(t, de, root, "1-3:1.0", keyboard)
	expectAuthorized(t, storage, false)
	expectAuthorized(t, prn, false)
	expectAuthorized(t, kbd, true)

	// a host policy without device rules does not change what is blocked
	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{allowKeyboard, {}})
	expectAuthorized(t, storage, false)
	expectAuthorized(t, prn, false)

	// only the device that is allowed now is unblocked
	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{
		allowKeyboard,
		devicePolicy(tp.DeviceMatchType{Class: "PRINTER", Action: "Allow"}),
	})
	expectAuthorized(t, storage, false)
	expectAuthorized(t, prn, true)

	// without any allow rule the default posture does not apply
	de.UpdateHostSecurityPolicies(nil)
	expectAuthorized(t, storage, true)
}

func TestDeviceStaysBlockedByAnotherRule(t *testing.T) {
	de := newTestHandler(t, "audit")
	blockAll := devicePolicy(tp.DeviceMatchType{Class: "MASS-STORAGE", Action: "Block"})
	blockOne := devicePolicy(tp.DeviceMatchType{Class: "MASS-STORAGE", SubClass: ptr.To(int32(6)), Action: "Block"})

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{blockAll, blockOne})
	storage := plugIn(t, de, t.TempDir(), "1-1:1.0", massStorage)
	expectAuthorized(t, storage, false)

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{blockAll})
	expectAuthorized(t, storage, false)
}

func TestRemovedDeviceIsForgotten(t *testing.T) {
	de := newTestHandler(t, "audit")

	de.UpdateHostSecurityPolicies([]tp.HostSecurityPolicy{
		devicePolicy(tp.DeviceMatchType{Class: "MASS-STORAGE", Action: "Block"}),
	})
	storage := plugIn(t, de, t.TempDir(), "1-1:1.0", massStorage)
	if len(de.BlockedDevices) != 1 {
		t.Fatalf("expected 1 blocked device, got %d", len(de.BlockedDevices))
	}

	de.handleDeviceRemove(storage, massStorage)
	if len(de.BlockedDevices) != 0 {
		t.Errorf("expected no blocked devices after removal, got %d", len(de.BlockedDevices))
	}
}
