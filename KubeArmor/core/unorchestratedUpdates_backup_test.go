// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"os"
	"testing"
)

func usePolicyBackupDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir() + "/"
	old := policyBackupDir
	policyBackupDir = dir
	t.Cleanup(func() { policyBackupDir = old })
	return dir
}

func backupKind(t *testing.T, fname string) string {
	t.Helper()
	data, err := os.ReadFile(fname)
	if err != nil {
		t.Fatalf("reading %s: %v", fname, err)
	}
	var backup struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(data, &backup); err != nil {
		t.Fatalf("parsing %s: %v", fname, err)
	}
	return backup.Kind
}

func TestBackupPoliciesWithSameName(t *testing.T) {
	usePolicyBackupDir(t)
	dm := &KubeArmorDaemon{}
	metadata := map[string]string{"policyName": "same-name"}
	kinds := []string{KubeArmorHostPolicy, KubeArmorPolicy, KubeArmorNetworkPolicy}

	for _, kind := range kinds {
		dm.backupPolicy(kind, metadata, map[string]string{"action": "Audit"})
	}
	for _, kind := range kinds {
		if got := backupKind(t, policyBackupFile(kind, "same-name")); got != kind {
			t.Errorf("backup of %s holds %s", kind, got)
		}
	}

	dm.removeBackUpPolicy(KubeArmorHostPolicy, "same-name")

	if _, err := os.Stat(policyBackupFile(KubeArmorHostPolicy, "same-name")); !os.IsNotExist(err) {
		t.Errorf("host policy backup still exists after delete")
	}
	for _, kind := range []string{KubeArmorPolicy, KubeArmorNetworkPolicy} {
		if _, err := os.Stat(policyBackupFile(kind, "same-name")); err != nil {
			t.Errorf("backup of %s removed with the host policy: %v", kind, err)
		}
	}
}

func TestLegacyPolicyBackup(t *testing.T) {
	dir := usePolicyBackupDir(t)
	dm := &KubeArmorDaemon{}
	metadata := map[string]string{"policyName": "same-name"}
	legacy := dir + "same-name.yaml"

	writeLegacy := func() {
		t.Helper()
		data := `{"kind":"KubeArmorNetworkPolicy","metadata":{"policyName":"same-name"},"spec":{}}`
		if err := os.WriteFile(legacy, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	legacyExists := func() bool {
		_, err := os.Stat(legacy)
		return err == nil
	}

	// a policy of another kind with the same name leaves the old backup alone
	writeLegacy()
	dm.backupPolicy(KubeArmorHostPolicy, metadata, nil)
	dm.removeBackUpPolicy(KubeArmorHostPolicy, "same-name")
	if !legacyExists() {
		t.Fatalf("old network policy backup removed by a host policy")
	}

	// backing up the same kind moves it to the new file name
	dm.backupPolicy(KubeArmorNetworkPolicy, metadata, nil)
	if legacyExists() {
		t.Errorf("old network policy backup not removed after backing it up again")
	}
	if got := backupKind(t, policyBackupFile(KubeArmorNetworkPolicy, "same-name")); got != KubeArmorNetworkPolicy {
		t.Errorf("new backup holds %s", got)
	}

	// deleting the policy also removes an old backup of the same kind
	writeLegacy()
	dm.removeBackUpPolicy(KubeArmorNetworkPolicy, "same-name")
	if legacyExists() {
		t.Errorf("old network policy backup not removed on delete")
	}
}
