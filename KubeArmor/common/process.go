// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// clockTicksPerSecond is USER_HZ, the unit /proc/<pid>/stat uses for "starttime"
const clockTicksPerSecond = 100

// readBootID returns the ID of the current boot. It is kernel-wide, so it is the
// same inside and outside of containers.
var readBootID = func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

var (
	bootIDOnce sync.Once
	bootID     string
)

func getBootID() string {
	bootIDOnce.Do(func() { bootID = readBootID() })
	return bootID
}

// ProcessGUID returns a stable identifier of one process run: the SHA-256 of the
// node ID, the boot ID, the host PID and the process start time.
//
// PIDs are reused, but a PID together with the process start time is unique
// within one boot; the boot ID and node ID make it unique across reboots and
// nodes. The parent PID and namespaces are deliberately not part of it, since
// they can change while the process runs.
//
// startTimeNs is the process start time as reported by the kernel events
// (task->start_time, CLOCK_MONOTONIC ns). It is reduced to clock ticks, the
// resolution of /proc/<pid>/stat "starttime", so that the same ID can also be
// computed from procfs (whose start time uses the boot-time clock; the two match
// on systems that have not been suspended).
// It returns "" if the PID or the start time is unknown.
func ProcessGUID(nodeID string, hostPID uint32, startTimeNs uint64) string {
	if hostPID == 0 || startTimeNs == 0 {
		return ""
	}
	return processGUID(nodeID, getBootID(), hostPID, startTimeNs)
}

func processGUID(nodeID, bootID string, hostPID uint32, startTimeNs uint64) string {
	ticks := startTimeNs / uint64(time.Second/clockTicksPerSecond)
	key := nodeID + ":" + bootID + ":" + strconv.FormatUint(uint64(hostPID), 10) + ":" + strconv.FormatUint(ticks, 10)
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
