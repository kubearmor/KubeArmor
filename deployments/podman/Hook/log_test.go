// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenLogFileIsOwnerOnly(t *testing.T) {
	logOutputPath = filepath.Join(t.TempDir(), "ka-hook.log")

	f, err := openLogFile()
	if err != nil {
		t.Fatalf("openLogFile: %v", err)
	}
	defer f.Close()

	info, err := os.Stat(logOutputPath)
	if err != nil {
		t.Fatalf("stat %s: %v", logOutputPath, err)
	}
	if mode := info.Mode().Perm(); mode != 0600 {
		t.Errorf("log file mode = %04o, want 0600", mode)
	}
}

func TestOpenLogFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatalf("write %s: %v", target, err)
	}

	logOutputPath = filepath.Join(dir, "ka-hook.log")
	if err := os.Symlink(target, logOutputPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	f, err := openLogFile()
	if err == nil {
		f.Close()
		t.Fatal("openLogFile followed a symlink, want an error")
	}
}

func TestOpenLogFileTightensExistingMode(t *testing.T) {
	logOutputPath = filepath.Join(t.TempDir(), "ka-hook.log")
	if err := os.WriteFile(logOutputPath, nil, 0666); err != nil {
		t.Fatalf("write %s: %v", logOutputPath, err)
	}
	if err := os.Chmod(logOutputPath, 0666); err != nil {
		t.Fatalf("chmod %s: %v", logOutputPath, err)
	}

	f, err := openLogFile()
	if err != nil {
		t.Fatalf("openLogFile: %v", err)
	}
	defer f.Close()

	info, err := os.Stat(logOutputPath)
	if err != nil {
		t.Fatalf("stat %s: %v", logOutputPath, err)
	}
	if mode := info.Mode().Perm(); mode != 0600 {
		t.Errorf("log file mode = %04o, want 0600", mode)
	}
}
