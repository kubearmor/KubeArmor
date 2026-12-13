// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package grpcc

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/ssl"
)

type libFileKey struct {
	dev uint64
	ino uint64
}

// offsetsCache memoises successful OffsetsForLib results keyed by (dev, ino)
// so containers with different libgrpc builds at the same path never collide,
// and in-place upgrades or transient errors are never stuck in cache.
var (
	offsetsCacheMu sync.Mutex
	offsetsCache   = map[libFileKey]GRPCCOffsets{}
)

func cachedOffsetsForLib(hostPath string) (GRPCCOffsets, error) {
	var st syscall.Stat_t
	hasKey := syscall.Stat(hostPath, &st) == nil
	key := libFileKey{dev: uint64(st.Dev), ino: st.Ino}

	if hasKey {
		offsetsCacheMu.Lock()
		if offsets, ok := offsetsCache[key]; ok {
			offsetsCacheMu.Unlock()
			return offsets, nil
		}
		offsetsCacheMu.Unlock()
	}

	offsets, err := OffsetsForLib(hostPath)
	if err != nil {
		// Do not cache failures — transient ENOENT or mid-upgrade libraries
		// should be retried on subsequent scans.
		return offsets, err
	}

	if hasKey {
		offsetsCacheMu.Lock()
		offsetsCache[key] = offsets
		offsetsCacheMu.Unlock()
	}
	return offsets, nil
}

// ScanPID inspects /proc/<pid>/maps of a single process for libgrpc.so and
// returns a GRPCCTarget per distinct library. Unlike ScanProc it does NOT walk
// every process on the host, so it is safe to call once per newly discovered
// PID from the unified proc walker.
func ScanPID(pid int) ([]GRPCCTarget, error) {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/maps", ssl.ProcRoot, pid)) // #nosec G304 -- integer PID
	if err != nil {
		return nil, err // process may have exited
	}
	// Cheap pre-check avoids splitting the whole maps file for the
	// overwhelming majority of processes that do not use libgrpc.
	if !strings.Contains(string(data), "libgrpc.so") {
		return nil, nil
	}

	var targets []GRPCCTarget
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "libgrpc.so") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || seen[fields[5]] {
			continue
		}
		seen[fields[5]] = true
		hostPath := ssl.HostPath(pid, fields[5])
		offsets, err := cachedOffsetsForLib(hostPath)
		if err != nil {
			continue // unsupported version or unreadable — caller treats as not-a-target
		}
		targets = append(targets, GRPCCTarget{PID: pid, LibPath: hostPath, Offsets: offsets})
	}
	return targets, nil
}

// GRPCCTarget is a process that has libgrpc.so loaded with known struct offsets.
type GRPCCTarget struct {
	PID     int
	LibPath string
	Offsets GRPCCOffsets
}

// ScanProc walks /proc/*/maps for processes using libgrpc.so and returns
// GRPCCTarget entries for each (pid, libPath) pair whose gRPC-C version is
// in the versionOffsets table.
func ScanProc() ([]GRPCCTarget, error) {
	dirs, err := os.ReadDir(ssl.ProcRoot)
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", ssl.ProcRoot, err)
	}

	var targets []GRPCCTarget
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue // not a PID directory
		}
		pidTargets, err := ScanPID(pid)
		if err != nil {
			continue
		}
		targets = append(targets, pidTargets...)
	}
	return targets, nil
}
