// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// SyscallContext must match the packed sys_context_t in BPF/system_monitor.c
// byte for byte: it is decoded with binary.Read and the syscall arguments follow
// it in the same buffer.
func TestSyscallContextMatchesBPFLayout(t *testing.T) {
	// packed sys_context_t: ts, start_time, parent_start_time (3*u64) + pid_id, mnt_id,
	// host_ppid, host_pid, ppid, pid, uid, event_id, argnum (9*u32) + retval (s64)
	// + comm[16] + cwd[80] + tty[64] + oid (u32) + exec_id (u64) + hash (u8)
	const want = 3*8 + 9*4 + 8 + 16 + 80 + 64 + 4 + 8 + 1 // 241
	if got := binary.Size(SyscallContext{}); got != want {
		t.Fatalf("SyscallContext is %d bytes, packed sys_context_t is %d", got, want)
	}

	// build a buffer in the C field order and decode it
	var buf bytes.Buffer
	le := binary.LittleEndian
	w := func(v any) { _ = binary.Write(&buf, le, v) }
	w(uint64(111))        // ts
	w(uint64(222))        // start_time
	w(uint64(333))        // parent_start_time
	w(uint32(1))          // pid_id
	w(uint32(2))          // mnt_id
	w(uint32(3))          // host_ppid
	w(uint32(4))          // host_pid
	w(uint32(5))          // ppid
	w(uint32(6))          // pid
	w(uint32(7))          // uid
	w(int32(8))           // event_id
	w(int32(9))           // argnum
	w(int64(-10))         // retval
	w([16]byte{'c'})      // comm
	w([80]byte{'/'})      // cwd
	w([64]byte{'p'})      // tty
	w(uint32(12))         // oid
	w(uint64(13))         // exec_id
	w(uint8(1))           // hash
	w([]byte{0xAA, 0xBB}) // first bytes of the arguments that follow

	if buf.Len()-2 != binary.Size(SyscallContext{}) {
		t.Fatalf("C layout is %d bytes, Go SyscallContext is %d bytes", buf.Len()-2, binary.Size(SyscallContext{}))
	}

	r := bytes.NewReader(buf.Bytes())
	ctx, err := readContextFromBuff(r)
	if err != nil {
		t.Fatal(err)
	}

	if ctx.Ts != 111 || ctx.StartTime != 222 || ctx.ParentStartTime != 333 {
		t.Fatalf("time fields decoded wrong: %+v", ctx)
	}
	if ctx.PidID != 1 || ctx.MntID != 2 || ctx.HostPPID != 3 || ctx.HostPID != 4 ||
		ctx.PPID != 5 || ctx.PID != 6 || ctx.UID != 7 || ctx.EventID != 8 || ctx.Argnum != 9 || ctx.Retval != -10 {
		t.Fatalf("id fields decoded wrong: %+v", ctx)
	}
	if ctx.OID != 12 || ctx.ExecID != 13 || ctx.Hash != 1 {
		t.Fatalf("trailing fields decoded wrong: oid=%d exec=%d hash=%d", ctx.OID, ctx.ExecID, ctx.Hash)
	}
	if next, _ := r.ReadByte(); next != 0xAA {
		t.Fatalf("the arguments must start right after the context, got %#x", next)
	}
}
