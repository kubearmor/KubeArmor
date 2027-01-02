// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package apiobserver

import "testing"

func TestNextInsnAddr(t *testing.T) {
	// 48 89 e5 = mov rbp, rsp (3 bytes)
	if got, err := nextInsnAddr("amd64", 0x1000, []byte{0x48, 0x89, 0xe5, 0x90}); err != nil || got != 0x1003 {
		t.Fatalf("got 0x%x err %v, want 0x1003", got, err)
	}
	// c3 = ret
	if _, err := nextInsnAddr("amd64", 0x1000, []byte{0xc3, 0x90}); err == nil {
		t.Fatal("expected error for RET")
	}
	// arm64 nop: d503201f
	if got, err := nextInsnAddr("arm64", 0x1000, []byte{0x1f, 0x20, 0x03, 0xd5}); err != nil || got != 0x1004 {
		t.Fatalf("arm64 got 0x%x err %v", got, err)
	}
	if _, err := nextInsnAddr("riscv64", 0, []byte{0}); err == nil {
		t.Fatal("expected unsupported arch error")
	}
}
