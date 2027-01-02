// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package elfutil

import (
	"debug/elf"
	"os"
	"testing"
)

func TestReadSectionCap(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Skip("not ELF")
	}
	defer f.Close()
	sec := f.Section(".text")
	if sec == nil {
		t.Skip("no .text")
	}
	if _, err := ReadSection(sec, sec.Size-1); err == nil {
		t.Fatal("expected cap error")
	}
	if b, err := ReadSection(sec, sec.Size); err != nil || uint64(len(b)) != sec.Size {
		t.Fatalf("read failed: %v", err)
	}
}
