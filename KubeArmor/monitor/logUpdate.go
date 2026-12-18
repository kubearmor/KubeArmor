// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	kl "github.com/kubearmor/KubeArmor/KubeArmor/common"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

// ========== //
// == Logs == //
// ========== //

// UpdateContainerInfoByContainerID Function
func (mon *SystemMonitor) UpdateContainerInfoByContainerID(log tp.Log) tp.Log {
	Containers := *(mon.Containers)
	ContainersLock := *(mon.ContainersLock)

	ContainersLock.RLock()
	defer ContainersLock.RUnlock()

	if val, ok := Containers[log.ContainerID]; ok {
		// update pod info
		log.NamespaceName = val.NamespaceName
		log.Owner = &val.Owner
		log.PodName = val.EndPointName
		mon.PodLabelsMapLock.RLock()
		log.Labels = mon.PodLabelsMap[val.EndPointName]
		mon.PodLabelsMapLock.RUnlock()

		// update container info
		log.ContainerName = val.ContainerName
		log.ContainerImage = val.ContainerImage

		// update policy flag
		log.PolicyEnabled = val.PolicyEnabled

		// update visibility flags
		log.ProcessVisibilityEnabled = val.ProcessVisibilityEnabled
		log.FileVisibilityEnabled = val.FileVisibilityEnabled
		log.NetworkVisibilityEnabled = val.NetworkVisibilityEnabled
		log.CapabilitiesVisibilityEnabled = val.CapabilitiesVisibilityEnabled
	}

	return log
}

// BuildLogBase Function
func (mon *SystemMonitor) BuildLogBase(eventID int32, msg ContextCombined, readlink bool) tp.Log {
	log := tp.Log{}

	timestamp, updatedTime := kl.GetDateTimeNow()

	log.Timestamp = timestamp
	log.UpdatedTime = updatedTime
	log.ContainerID = msg.ContainerID

	if log.ContainerID != "" {
		log = mon.UpdateContainerInfoByContainerID(log)
	} else {
		// update host policy flag
		nodeLock := *mon.NodeLock
		nodeLock.RLock()
		log.PolicyEnabled = mon.Node.PolicyEnabled
		// update host visibility flags
		log.ProcessVisibilityEnabled = mon.Node.ProcessVisibilityEnabled
		log.FileVisibilityEnabled = mon.Node.FileVisibilityEnabled
		log.NetworkVisibilityEnabled = mon.Node.NetworkVisibilityEnabled
		log.CapabilitiesVisibilityEnabled = mon.Node.CapabilitiesVisibilityEnabled
		nodeLock.RUnlock()
	}

	if eventID != int32(DropAlert) {
		log.HostPPID = int32(msg.ContextSys.HostPPID)
		log.HostPID = int32(msg.ContextSys.HostPID)

		log.PPID = int32(msg.ContextSys.PPID)
		log.PID = int32(msg.ContextSys.PID)
		log.UID = int32(msg.ContextSys.UID)

		log.ProcessName = mon.GetExecPath(msg.ContainerID, msg.ContextSys, readlink)
		log.ParentProcessName = mon.GetParentExecPath(msg.ContainerID, msg.ContextSys, readlink, false)

		if msg.ContextSys.EventID == SysExecve || msg.ContextSys.EventID == SysExecveAt {
			log.Source = mon.GetParentExecPath(msg.ContainerID, msg.ContextSys, readlink, false)
		} else {
			log.Source = mon.GetCommand(msg.ContainerID, msg.ContextSys, readlink)
		}

		log.Cwd = strings.TrimRight(string(msg.ContextSys.Cwd[:]), "\x00") + "/"
		log.TTY = strings.TrimRight(string(msg.ContextSys.TTY[:]), "\x00")
		log.OID = int32(msg.ContextSys.OID)

		// update ima hashes
		updateHashData(&log, msg.HashData)
	}

	return log
}

// UpdateLogBase Function (SYS_EXECVE, SYS_EXECVEAT)
func (mon *SystemMonitor) UpdateLogBase(ctx SyscallContext, log tp.Log) tp.Log {

	// update the process paths, since we would have received actual exec paths from bprm hook
	// in case bprm hook has not populated the map with full path, we will fallback to reading from procfs
	// else we will send out relative path

	processName := mon.GetExecPath(log.ContainerID, ctx, true)
	if processName != "" {
		log.ProcessName = processName
	}

	parentProcessName := mon.GetParentExecPath(log.ContainerID, ctx, true, false)
	if parentProcessName != "" {
		log.ParentProcessName = parentProcessName
		log.Source = parentProcessName
	}

	return log
}

// UpdateExitLogs Function
// Builds and pushes process exit logs. Exit events have their own channel and
// goroutine (fed by TraceSyscall with a non-blocking send), so a burst of
// exits can never delay the ContextChan consumer that produces alerts.
func (mon *SystemMonitor) UpdateExitLogs() {
	// exits read before the execve of their (short-lived) process; see unresolvedLog
	unresolved := make([]unresolvedLog, 0)
	retryTicker := time.NewTicker(UnresolvedRetryInterval)
	defer retryTicker.Stop()

	for {
		select {
		case <-StopChan:
			return

		case now := <-retryTicker.C:
			unresolved = mon.retryUnresolved(unresolved, now, func(ev unresolvedLog) {
				ev.log.Resource = ev.log.ProcessName
				// TraceSyscall marked the pid as exited before its execve was read, and
				// the execve then added it again as running: mark it as exited again
				mon.DeleteActivePid(ev.msg.ContainerID, ev.msg.ContextSys)
				mon.finalizeAndPushLog(ev.msg, ev.log)
			})

		case msg, valid := <-mon.ExitChan:
			if !valid {
				return
			}

			log := mon.BuildLogBase(msg.ContextSys.EventID, msg, true)
			log.Operation = "Process"
			log.Resource = log.ProcessName
			log.Data = processExitData(msg.ContextSys.Retval)

			if log.ProcessName == "" {
				if len(unresolved) >= UnresolvedQueueSize {
					mon.Logger.Debug("Process exit event dropped: process information missing and retry queue is full")
					continue
				}
				unresolved = append(unresolved, unresolvedLog{
					msg:      msg,
					log:      log,
					deadline: time.Now().Add(UnresolvedRetryTimeout),
				})
				continue
			}

			mon.finalizeAndPushLog(msg, log)
		}
	}
}

// unresolvedLog is an event whose process is not in the pid map yet. The perf buffer
// is per-CPU and gives no ordering across CPUs, so an event can be read before the
// execve enter of its own process; it is retried until that arrives.
type unresolvedLog struct {
	msg      ContextCombined
	log      tp.Log
	deadline time.Time
}

// retryUnresolved retries the queued events whose process is known by now and hands
// them to push. It drops the expired events and returns the ones still waiting.
func (mon *SystemMonitor) retryUnresolved(unresolved []unresolvedLog, now time.Time, push func(unresolvedLog)) []unresolvedLog {
	if len(unresolved) == 0 {
		return unresolved
	}

	// entries are queued in arrival order with the same timeout and keep that order,
	// so the expired ones are always at the front: drop them without any lookup
	expired := 0
	for expired < len(unresolved) && now.After(unresolved[expired].deadline) {
		mon.Logger.Debugf("%s Event dropped: process information still missing after %s", unresolved[expired].log.Operation, UnresolvedRetryTimeout)
		expired++
	}

	// retry at most UnresolvedRetryBatch entries per tick, so a long queue can't stall
	// the calling goroutine; the rest wait for the next tick
	pending := unresolved[:0]
	for i, ev := range unresolved[expired:] {
		if i >= UnresolvedRetryBatch {
			pending = append(pending, unresolved[expired+i:]...)
			break
		}

		// one cheap lookup first; the full resolution only once the process is known
		if !mon.HasActivePid(ev.msg.ContainerID, ev.msg.ContextSys.HostPID) {
			pending = append(pending, ev)
			continue
		}

		mon.resolveProcessInfo(&ev.log, ev.msg)
		if mon.isProcessInformationMissing(&ev.log) {
			continue
		}
		push(ev)
	}
	clear(unresolved[len(pending):])
	return pending
}

// UpdateLogs Function
func (mon *SystemMonitor) UpdateLogs() {
	// failed file/network events (potential alerts) whose process is not in the pid map yet
	unresolved := make([]unresolvedLog, 0)
	retryTicker := time.NewTicker(UnresolvedRetryInterval)
	defer retryTicker.Stop()

	for {
		select {
		case <-StopChan:
			return

		case now := <-retryTicker.C:
			unresolved = mon.retryUnresolved(unresolved, now, func(ev unresolvedLog) {
				mon.finalizeAndPushLog(ev.msg, ev.log)
			})

		case msg, valid := <-mon.ContextChan:
			if !valid {
				continue
			}

			// generate a log
			log := mon.BuildLogBase(msg.ContextSys.EventID, msg, true)

			switch msg.ContextSys.EventID {
			case SysOpen:
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fileName string
				var fileOpenFlags string

				if val, ok := msg.ContextArgs[0].(string); ok {
					fileName = val
				}
				if val, ok := msg.ContextArgs[1].(string); ok {
					fileOpenFlags = val
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " flags=" + fileOpenFlags

			case SysOpenAt:
				if len(msg.ContextArgs) != 3 {
					continue
				}

				var fd string
				var fileName string
				var fileOpenFlags string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}
				if val, ok := msg.ContextArgs[1].(string); ok {
					fileName = val
				}
				if val, ok := msg.ContextArgs[2].(string); ok {
					fileOpenFlags = val
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd + " flags=" + fileOpenFlags

			case SysUnlink:
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fileName string
				if val, ok := msg.ContextArgs[1].(string); ok {
					fileName = val
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID))

			case SysUnlinkAt:
				if len(msg.ContextArgs) != 3 {
					continue
				}

				var fileName string
				var fileUnlinkAtFlags string

				if val, ok := msg.ContextArgs[1].(string); ok {
					fileName = val
				}
				if val, ok := msg.ContextArgs[2].(string); ok {
					fileUnlinkAtFlags = val
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " flags=" + fileUnlinkAtFlags

			case SysRmdir:
				if len(msg.ContextArgs) != 1 {
					continue
				}

				var fileName string
				if val, ok := msg.ContextArgs[0].(string); ok {
					fileName = val
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID))

			case SysChown:
				if len(msg.ContextArgs) != 3 {
					continue
				}
				var fileName string
				if val, ok := msg.ContextArgs[0].(string); ok {
					fileName = val
				}
				var uid int
				if val, ok := msg.ContextArgs[1].(int32); ok {
					uid = int(val)
				}

				var guid int
				if val, ok := msg.ContextArgs[2].(int32); ok {
					guid = int(val)
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " userid=" + strconv.Itoa(uid) + " group=" + strconv.Itoa(guid)

			case SysFChownAt:
				if len(msg.ContextArgs) != 5 {
					continue
				}
				var fileName string
				var uid int
				var guid int
				var mode int

				if val, ok := msg.ContextArgs[1].(string); ok {
					fileName = val
				}

				if val, ok := msg.ContextArgs[2].(int32); ok {
					uid = int(val)
				}

				if val, ok := msg.ContextArgs[3].(int32); ok {
					guid = int(val)
				}

				if val, ok := msg.ContextArgs[4].(int32); ok {
					mode = int(val)
				}

				log.Operation = "File"
				log.Resource = fileName
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " userid=" + strconv.Itoa(uid) + " group=" + strconv.Itoa(guid) + " mode=" + strconv.Itoa(mode)

			case SysSetuid, SysSetgid:
				if len(msg.ContextArgs) != 1 {
					continue
				}

				var uid int
				if val, ok := msg.ContextArgs[0].(int32); ok {
					uid = int(val)
				}
				log.Operation = "Syscall"
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " userid=" + strconv.Itoa(uid)

			case SysMount:
				if len(msg.ContextArgs) != 5 {
					continue
				}
				var source, target, fstype, data string
				var flags int

				if val, ok := msg.ContextArgs[0].(string); ok {
					source = val
				}
				if val, ok := msg.ContextArgs[1].(string); ok {
					target = val
				}
				if val, ok := msg.ContextArgs[2].(string); ok {
					fstype = val
				}
				if val, ok := msg.ContextArgs[3].(int32); ok {
					flags = int(val)
				}
				if val, ok := msg.ContextArgs[4].(string); ok {
					data = val
				}

				log.Operation = "Syscall"
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " source=" + source + " target=" + target + " filesystem=" + fstype + " mountflag=" + strconv.Itoa(flags) + " data=" + data

			case SysUmount:
				if len(msg.ContextArgs) != 2 {
					continue
				}
				var target string
				var flags int

				if val, ok := msg.ContextArgs[0].(string); ok {
					target = val
				}
				if val, ok := msg.ContextArgs[1].(int32); ok {
					flags = int(val)
				}

				log.Operation = "Syscall"
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " target=" + target + " flag=" + strconv.Itoa(flags)

			case SysClose:
				if len(msg.ContextArgs) != 1 {
					continue
				}

				var fd string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}

				log.Operation = "File"
				log.Resource = ""
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd

			case SysPtrace:
				if len(msg.ContextArgs) != 3 {
					continue
				}

				var request string
				var pid string
				var binary string

				if val, ok := msg.ContextArgs[0].(string); ok {
					request = val
				}

				if val, ok := msg.ContextArgs[1].(int32); ok {
					pid = strconv.Itoa(int(val))
				}

				if val, ok := msg.ContextArgs[2].(string); ok {
					binary = val
				}

				log.Resource = binary
				log.Operation = "Process"
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " request=" + request + " pid=" + pid + " process=" + binary

			case SysSocket: // domain, type, proto
				if len(msg.ContextArgs) != 3 {
					continue
				}

				var sockDomain string
				var sockType string
				var sockProtocol int32

				if val, ok := msg.ContextArgs[0].(string); ok {
					sockDomain = val
				}
				if val, ok := msg.ContextArgs[1].(string); ok {
					sockType = val
				}
				if val, ok := msg.ContextArgs[2].(int32); ok {
					sockProtocol = val
				}

				log.Operation = "Network"
				log.Resource = "domain=" + sockDomain + " type=" + sockType + " protocol=" + GetProtocol(sockProtocol)
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID))

			case TCPConnect, TCPConnectv6, TCPAccept, TCPAcceptv6:
				if len(msg.ContextArgs) != 2 {
					continue
				}
				var sockAddr map[string]string
				var protocol string
				if val, ok := msg.ContextArgs[0].(string); ok {
					protocol = val
				}

				if val, ok := msg.ContextArgs[1].(map[string]string); ok {
					sockAddr = val
				}

				log.Operation = "Network"
				log.Resource = "remoteip=" + sockAddr["sin_addr"] + " port=" + sockAddr["sin_port"] + " protocol=" + protocol
				if msg.ContextSys.EventID == TCPConnect || msg.ContextSys.EventID == TCPConnectv6 {
					log.Data = "kprobe=tcp_connect"
				} else {
					log.Data = "kprobe=tcp_accept"
				}
				log.Data = log.Data + " domain=" + sockAddr["sa_family"]

				// the probe always reads the protocol name (TCP/TCPv6) from the
				// kernel: an empty one means the eBPF side failed to read it
				if protocol == "" {
					mon.Logger.Debugf("%s event with empty protocol (pid=%d, comm=%s)", log.Data, msg.ContextSys.HostPID, strings.TrimRight(string(msg.ContextSys.Comm[:]), "\x00"))
				}

			case SysConnect: // fd, sockaddr
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fd string
				var sockAddr map[string]string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}
				if val, ok := msg.ContextArgs[1].(map[string]string); ok {
					sockAddr = val
				}

				log.Operation = "Network"
				log.Resource = ""

				for k, v := range sockAddr {
					if log.Resource == "" {
						log.Resource = k + "=" + v
					} else {
						log.Resource = log.Resource + " " + k + "=" + v
					}
				}

				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd

			case SysAccept: // fd, sockaddr
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fd string
				var sockAddr map[string]string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}
				if val, ok := msg.ContextArgs[1].(map[string]string); ok {
					sockAddr = val
				}

				log.Operation = "Network"
				log.Resource = ""
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd

				for k, v := range sockAddr {
					if log.Resource == "" {
						log.Resource = k + "=" + v
					} else {
						log.Resource = log.Resource + " " + k + "=" + v
					}
				}

			case SysBind: // fd, sockaddr
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fd string
				var sockAddr map[string]string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}
				if val, ok := msg.ContextArgs[1].(map[string]string); ok {
					sockAddr = val
				}

				log.Operation = "Network"
				log.Resource = ""

				for k, v := range sockAddr {
					if log.Resource == "" {
						log.Resource = k + "=" + v
					} else {
						log.Resource = log.Resource + " " + k + "=" + v
					}
				}

				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd

			case SysListen: // fd
				if len(msg.ContextArgs) != 2 {
					continue
				}

				var fd string

				if val, ok := msg.ContextArgs[0].(int32); ok {
					fd = strconv.Itoa(int(val))
				}

				log.Operation = "Network"
				log.Resource = ""
				log.Data = "syscall=" + GetSyscallName(int32(msg.ContextSys.EventID)) + " fd=" + fd

			case UDPSendMsg, UDPSendSkb:
				if len(msg.ContextArgs) != 3 {
					continue
				}
				domains := ""
				if val, ok := msg.ContextArgs[1].(string); ok {
					domains = val
				}
				var sockAddr map[string]string
				if val, ok := msg.ContextArgs[0].(map[string]string); ok {
					sockAddr = val
				}
				qtype := ""
				if val, ok := msg.ContextArgs[2].(uint16); ok {
					if val == 1 {
						qtype = "A"
					}
					if val == 28 {
						qtype = "AAAA"
					}
				}
				kfunc := "kfunc=UDP_SENDSKB"
				// UDPSendMsg is disabled.
				if msg.ContextSys.EventID == UDPSendMsg {
					kfunc = "kfunc=UDP_SENDMSG"

				}
				log.Data = kfunc + " domain=" + domains[:len(domains)-1] + // removed trailing . from domain name
					" daddr=" + sockAddr["sin_addr"] +
					" qtype=" + qtype
				log.Operation = "Network"
				log.Resource = "sa_family=" + sockAddr["sa_family"] + " sin_port=53"

			case DropAlert: // throttling alert
				log.Operation = "AlertThreshold"
				log.Type = "SystemEvent"
				log.MaxAlertsPerSec = cfg.GlobalCfg.MaxAlertPerSec
				log.DroppingAlertsInterval = cfg.GlobalCfg.ThrottleSec
				if mon.Logger != nil {
					log.Enforcer = mon.Logger.GetEnforcer()
				}

			default:
				continue
			}

			if mon.isProcessInformationMissing(&log) {
				// a file/network event denied by an enforcer is a potential alert: instead of
				// dropping it, wait for the (possibly late) execve of its process. Only EPERM
				// (BPF-LSM) and EACCES (AppArmor, SELinux) are queued: the policy matcher only
				// turns "Passed", "Operation not permitted" and "Permission denied" into
				// alerts, so other failures (ENOENT, ECONNREFUSED, ...) can never be one
				if (msg.ContextSys.Retval == -int64(syscall.EPERM) || msg.ContextSys.Retval == -int64(syscall.EACCES)) &&
					(log.Operation == "File" || log.Operation == "Network") {
					if len(unresolved) >= UnresolvedQueueSize {
						mon.Logger.Debugf("%s Event dropped: process information missing and retry queue is full", log.Operation)
						continue
					}
					unresolved = append(unresolved, unresolvedLog{
						msg:      msg,
						log:      log,
						deadline: time.Now().Add(UnresolvedRetryTimeout),
					})
				}
				continue
			}

			mon.finalizeAndPushLog(msg, log)
		}
	}
}

// resolveProcessInfo re-reads the process fields of a non-exec log from the pid map
func (mon *SystemMonitor) resolveProcessInfo(log *tp.Log, msg ContextCombined) {
	// readlink is false: the process has usually exited already, and if it were still
	// alive the first (readlink) attempt would have resolved it
	log.ProcessName = mon.GetExecPath(msg.ContainerID, msg.ContextSys, false)
	log.ParentProcessName = mon.GetParentExecPath(msg.ContainerID, msg.ContextSys, false, false)
	log.Source = mon.GetCommand(msg.ContainerID, msg.ContextSys, false)
}

// finalizeAndPushLog fills the remaining fields of a log and pushes it to the feeder
func (mon *SystemMonitor) finalizeAndPushLog(msg ContextCombined, log tp.Log) {
	// fallback logic: in case we get relative path in log.Resource for file and process event
	// then we join cwd + resource to get pull path
	if log.Operation == "Process" || log.Operation == "File" {
		if !strings.HasPrefix(strings.Split(log.Resource, " ")[0], "/") && log.Cwd != "/" {
			log.Resource = filepath.Join(log.Cwd, log.Resource)
		}
	}

	// get error message
	if msg.ContextSys.Retval < 0 {
		message := getErrorMessage(msg.ContextSys.Retval)
		if message != "" {
			log.Result = message
		} else {
			log.Result = fmt.Sprintf("Unknown (%d)", msg.ContextSys.Retval)
		}
	} else {
		log.Result = "Passed"
	}

	// exec event
	log.ExecEvent.ExecID = strconv.FormatUint(msg.ContextSys.ExecID, 10)
	if comm := strings.TrimRight(string(msg.ContextSys.Comm[:]), "\x00"); len(comm) > 0 {
		log.ExecEvent.ExecutableName = comm
	}

	// push the generated log
	if mon.Logger != nil {
		go mon.Logger.PushLog(log)
		if isAuditedSyscall(msg.ContextSys.EventID) && log.Operation != "Syscall" {
			log.Action = "Audit"
			log.Operation = "Syscall"
			go mon.Logger.PushLog(log)
		}
	}
}

func (mon *SystemMonitor) isProcessInformationMissing(log *tp.Log) bool {
	if log.ProcessName == "" {
		switch log.Operation {
		case "Process":
			if log.Resource != "" {
				if res := strings.Split(log.Resource, " "); len(res) > 0 {
					log.ProcessName = res[0]
				}
			} else {
				mon.Logger.Debug("Process Event with empty processName and Resource")
				return true
			}
		case "Network", "File":
			if log.Source != "" {
				if src := strings.Split(log.Source, " "); len(src) > 0 {
					log.ProcessName = src[0]
				}
			} else {
				mon.Logger.Debugf("%s Event with empty processName and Source", log.Operation)
				return true
			}
		}
	}
	return false
}

// Layout of a process exit code in wait-status format (task->exit_code), as
// decoded by WEXITSTATUS, WTERMSIG and WCOREDUMP
const (
	exitStatusShift = 8    // the exit status is in bits 8-15
	exitStatusMask  = 0xff // after shifting
	exitSignalMask  = 0x7f // the terminating signal is in bits 0-6
	exitCoreDumpBit = 0x80 // bit 7 is set if a core dump was written
)

// processExitData builds the Data field of a process exit event from the exit
// code in wait-status format.
func processExitData(code int64) string {
	data := fmt.Sprintf("%s exitCode=%d signal=%d", tp.ProcessExitDataPrefix, (code>>exitStatusShift)&exitStatusMask, code&exitSignalMask)
	if code&exitCoreDumpBit != 0 {
		data += " coreDumped=true"
	}
	return data
}

func updateHashData(log *tp.Log, hash HashContext) {
	log.ParentHash = hash.ParentHash
	log.ProcessHash = hash.ProcessHash
	log.ResourceHash = hash.ResourceHash

	if log.ParentHash != "" || log.ProcessHash != "" || log.ResourceHash != "" {
		if hash.HashAlgo == 1 {
			log.HashAlgo = "sha256"
		}
	}
}
