// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const tick = uint64(time.Second / clockTicksPerSecond) // 10ms

func TestProcessGUIDFormatAndDeterminism(t *testing.T) {
	a := processGUID("node-a", "boot-1", 4242, 123*tick)
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("expected 64 lowercase hex chars (sha256), got %q", a)
	}
	if b := processGUID("node-a", "boot-1", 4242, 123*tick); a != b {
		t.Fatalf("same input gave different IDs: %s vs %s", a, b)
	}
}

func TestProcessGUIDChangesWithEachInput(t *testing.T) {
	base := processGUID("node-a", "boot-1", 4242, 123*tick)
	others := map[string]string{
		"node":      processGUID("node-b", "boot-1", 4242, 123*tick),
		"boot":      processGUID("node-a", "boot-2", 4242, 123*tick),
		"pid":       processGUID("node-a", "boot-1", 4243, 123*tick),
		"startTime": processGUID("node-a", "boot-1", 4242, 124*tick), // PID reuse: same PID, later start
	}
	for what, id := range others {
		if id == base {
			t.Errorf("changing the %s did not change the ID", what)
		}
	}
}

// The start time is reduced to clock ticks, the resolution of /proc/<pid>/stat,
// so the kernel's nanosecond value and the procfs value give the same ID.
func TestProcessGUIDUsesClockTicks(t *testing.T) {
	fromProcfs := processGUID("n", "b", 7, 500*tick)
	fromKernel := processGUID("n", "b", 7, 500*tick+tick-1) // same tick, nanosecond precision
	if fromProcfs != fromKernel {
		t.Fatalf("start times within the same clock tick must give the same ID")
	}
}

func TestProcessGUIDUnknownInputs(t *testing.T) {
	if id := ProcessGUID("n", 0, 123*tick); id != "" {
		t.Fatalf("pid 0 must give an empty ID, got %q", id)
	}
	if id := ProcessGUID("n", 42, 0); id != "" {
		t.Fatalf("unknown start time must give an empty ID, got %q", id)
	}
	if id := ProcessGUID("n", 42, 123*tick); id != processGUID("n", getBootID(), 42, 123*tick) {
		t.Fatalf("ProcessGUID must use the current boot ID")
	}
}

// Cross-check with procfs: the ID built from this process's /proc/self/stat
// starttime (in ticks) equals the one built from the same time in nanoseconds.
func TestProcessGUIDMatchesProcfs(t *testing.T) {
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skipf("no procfs: %v", err)
	}
	// fields after the command name (which is in parentheses and may contain spaces)
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	startTicks, err := strconv.ParseUint(fields[19], 10, 64) // field 22 overall
	if err != nil {
		t.Fatalf("parse starttime: %v", err)
	}
	pid := uint32(os.Getpid())

	got := ProcessGUID("node", pid, startTicks*tick+tick/2) // kernel ns value inside that tick
	want := processGUID("node", getBootID(), pid, startTicks*tick)
	if got != want {
		t.Fatalf("procfs-based and kernel-based IDs differ")
	}
}
