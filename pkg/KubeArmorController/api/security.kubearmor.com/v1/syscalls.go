// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package v1

import (
	"sort"
	"strings"
)

// monitoredSyscalls lists the syscall names for which the eBPF system monitor
// emits Operation="Syscall" events. Policies referencing any other syscall are
// accepted but never produce alerts. Note that SysUmount emits SYS_UMOUNT2, so
// only "umount2" is monitored, not "umount".
var monitoredSyscalls = map[string]struct{}{
	"rmdir":    {},
	"unlink":   {},
	"unlinkat": {},
	"chown":    {},
	"fchownat": {},
	"setuid":   {},
	"setgid":   {},
	"ptrace":   {},
	"mount":    {},
	"umount2":  {},
}

// IsMonitoredSyscall reports whether the given syscall name is monitored.
func IsMonitoredSyscall(name string) bool {
	_, ok := monitoredSyscalls[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// MonitoredSyscallNames returns the sorted list of monitored syscall names.
func MonitoredSyscallNames() []string {
	names := make([]string, 0, len(monitoredSyscalls))
	for n := range monitoredSyscalls {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// FindUnmonitoredSyscalls scans matchSyscalls and matchPaths and returns the
// number of monitored syscall references and the sorted, de-duplicated list of
// unmonitored syscall names.
func FindUnmonitoredSyscalls(s SyscallsType) (monitoredCount int, unmonitored []string) {
	seen := map[string]struct{}{}
	check := func(list []Syscall) {
		for _, sc := range list {
			name := strings.ToLower(strings.TrimSpace(string(sc)))
			if name == "" {
				continue
			}
			if IsMonitoredSyscall(name) {
				monitoredCount++
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			unmonitored = append(unmonitored, name)
		}
	}
	for _, m := range s.MatchSyscalls {
		check(m.Syscalls)
	}
	for _, m := range s.MatchPaths {
		check(m.Syscalls)
	}
	sort.Strings(unmonitored)
	return monitoredCount, unmonitored
}
