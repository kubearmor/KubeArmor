// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package apiobserver

import (
	"debug/elf"
	"fmt"
	"math"
	"runtime"

	"golang.org/x/arch/arm64/arm64asm"
	"golang.org/x/arch/x86/x86asm"
)

// maxInsnLen is the longest valid x86-64 instruction.
const maxInsnLen = 15

// nextInstructionAddr returns the virtual address of the instruction that
// follows the one at vaddr in the ELF binary at binPath.
//
// A uprobe must be placed on an instruction boundary; retrying at vaddr+1
// can land in the middle of an instruction and corrupt the traced process.
// An error is returned (and the caller must NOT retry) if the bytes cannot be
// read or decoded, or if the instruction is a RET — stepping past a RET
// would put an exit probe on code that is not a function exit.
func nextInstructionAddr(binPath string, vaddr uint64) (uint64, error) {
	f, err := elf.Open(binPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var buf [maxInsnLen]byte
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || vaddr < p.Vaddr || vaddr >= p.Vaddr+p.Filesz {
			continue
		}
		off := vaddr - p.Vaddr
		if off > math.MaxInt64 {
			return 0, fmt.Errorf("offset 0x%x out of range", off)
		}
		n, err = p.ReadAt(buf[:], int64(off)) // #nosec G115 -- bounded by off <= math.MaxInt64
		if n == 0 {
			return 0, fmt.Errorf("read insn at 0x%x: %v", vaddr, err)
		}
		break
	}
	if n == 0 {
		return 0, fmt.Errorf("address 0x%x not in a loadable segment", vaddr)
	}
	return nextInsnAddr(runtime.GOARCH, vaddr, buf[:n])
}

func nextInsnAddr(goarch string, vaddr uint64, code []byte) (uint64, error) {
	switch goarch {
	case "amd64":
		inst, err := x86asm.Decode(code, 64)
		if err != nil {
			return 0, fmt.Errorf("decode x86 insn at 0x%x: %w", vaddr, err)
		}
		if inst.Op == x86asm.RET {
			return 0, fmt.Errorf("insn at 0x%x is RET, not retrying", vaddr)
		}
		if inst.Len <= 0 {
			return 0, fmt.Errorf("invalid x86 insn length %d at 0x%x", inst.Len, vaddr)
		}
		return vaddr + uint64(inst.Len), nil // #nosec G115 -- inst.Len > 0
	case "arm64":
		if len(code) < 4 {
			return 0, fmt.Errorf("short read at 0x%x", vaddr)
		}
		inst, err := arm64asm.Decode(code[:4])
		if err != nil {
			return 0, fmt.Errorf("decode arm64 insn at 0x%x: %w", vaddr, err)
		}
		if inst.Op == arm64asm.RET {
			return 0, fmt.Errorf("insn at 0x%x is RET, not retrying", vaddr)
		}
		return vaddr + 4, nil
	}
	return 0, fmt.Errorf("unsupported arch %s", goarch)
}
