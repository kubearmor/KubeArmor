// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package elfutil provides bounded ELF helpers so that a crafted binary
// inside a pod cannot make the agent allocate unbounded memory.
package elfutil

import (
	"debug/elf"
	"fmt"
	"io"
	"math"
)

// Size caps for sections read into memory.
const (
	MaxRodataSize  = 64 << 20  // .rodata / .dynsym style lookups
	MaxPclntabSize = 256 << 20 // .gopclntab / .gosymtab
	MaxSymbolSize  = 1 << 20   // a single function symbol to disassemble
)

// ReadSection reads sec fully, refusing sections larger than maxSize.
// Compressed sections are read through sec.Open, and the decompressed
// stream is also capped by maxSize.
func ReadSection(sec *elf.Section, maxSize uint64) ([]byte, error) {
	if sec == nil {
		return nil, fmt.Errorf("nil section")
	}
	if maxSize >= math.MaxInt64 {
		return nil, fmt.Errorf("invalid section cap %d", maxSize)
	}
	if sec.Type == elf.SHT_NOBITS {
		return nil, fmt.Errorf("section %s has no file data", sec.Name)
	}
	if sec.Size > maxSize {
		return nil, fmt.Errorf("section %s too large (%d > %d)", sec.Name, sec.Size, maxSize)
	}
	data, err := io.ReadAll(io.LimitReader(sec.Open(), int64(maxSize)+1)) // #nosec G115 -- bounded by maxSize < math.MaxInt64
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > maxSize {
		return nil, fmt.Errorf("section %s exceeds %d bytes once decompressed", sec.Name, maxSize)
	}
	return data, nil
}
