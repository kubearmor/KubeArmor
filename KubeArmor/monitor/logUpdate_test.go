// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import (
	"sync"
	"testing"
	"time"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestProcessExitData(t *testing.T) {
	tests := []struct {
		name string
		code int64 // task->exit_code, in wait-status format
		want string
	}{
		{"exit 0", 0, "tracepoint=sched_process_exit exitCode=0 signal=0"},
		{"exit 3", 3 << exitStatusShift, "tracepoint=sched_process_exit exitCode=3 signal=0"},
		{"exit 255", 255 << exitStatusShift, "tracepoint=sched_process_exit exitCode=255 signal=0"},
		{"killed by SIGKILL", 9, "tracepoint=sched_process_exit exitCode=0 signal=9"},
		{"SIGSEGV with core dump", 11 | exitCoreDumpBit, "tracepoint=sched_process_exit exitCode=0 signal=11 coreDumped=true"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := processExitData(tc.code); got != tc.want {
				t.Fatalf("processExitData(%#x) = %q, want %q", tc.code, got, tc.want)
			}
		})
	}
}

func TestRetryUnresolved(t *testing.T) {
	pidMap := map[string]tp.PidMap{}
	pidMapLock := new(sync.RWMutex)
	mon := &SystemMonitor{ActiveHostPidMap: &pidMap, ActivePidMapLock: &pidMapLock}

	now := time.Now()
	ev := unresolvedLog{
		msg:      ContextCombined{ContextSys: SyscallContext{HostPID: 4242, HostPPID: 1}},
		log:      tp.Log{Operation: "Process"},
		deadline: now.Add(UnresolvedRetryTimeout),
	}

	var pushed []unresolvedLog
	push := func(e unresolvedLog) { pushed = append(pushed, e) }

	// the execve of the process has not been read yet: the event keeps waiting
	queue := mon.retryUnresolved([]unresolvedLog{ev}, now, push)
	if len(queue) != 1 || len(pushed) != 0 {
		t.Fatalf("before the execve: queue=%d pushed=%d, want 1 and 0", len(queue), len(pushed))
	}

	// the execve has been read: the next retry resolves the process and pushes the event
	pidMap[""] = tp.PidMap{4242: tp.PidNode{HostPID: 4242, ExecPath: "/usr/bin/true"}}
	queue = mon.retryUnresolved(queue, now.Add(UnresolvedRetryInterval), push)
	if len(queue) != 0 || len(pushed) != 1 {
		t.Fatalf("after the execve: queue=%d pushed=%d, want 0 and 1", len(queue), len(pushed))
	}
	if got := pushed[0].log.ProcessName; got != "/usr/bin/true" {
		t.Fatalf("resolved process name = %q, want /usr/bin/true", got)
	}
}
