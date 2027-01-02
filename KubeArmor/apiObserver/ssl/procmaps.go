// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor
//
// ssl/procmaps.go — /proc/<pid>/maps parser for container-aware SSL library discovery.
//
// Scans a process's memory map to find loaded SSL/TLS libraries, handling
// container mount namespaces via /proc/<pid>/root/<path> translation.
package ssl

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProcRoot is the path to the host's procfs. Defaults to /proc but should be
// set to /host/procfs (or whatever -procfsMount is) when running in a container
// without hostPID.
var ProcRoot = "/proc"

// SelfHostPID is KubeArmor's PID as seen from the host PID namespace.
// This is used to skip self-instrumentation when scanning host procfs.
// Set by InitSelfPID() at startup.
var SelfHostPID int

// SelfExePath is KubeArmor's executable path (from /proc/self/exe).
// Used to skip self-instrumentation by matching executable paths.
var SelfExePath string

// InitSelfPID discovers our identity for self-skip checks.
// It reads our executable path from /proc/self/exe and sets SelfHostPID to
// os.Getpid() when running in the host PID namespace (e.g. hostPID: true).
func InitSelfPID() {
	// Get our executable path — works regardless of hostPID setting.
	if exe, err := os.Readlink("/proc/self/exe"); err == nil {
		SelfExePath = exe
	}

	// Only trust os.Getpid() as a host PID when our PID namespace matches
	// ProcRoot's PID 1 namespace (true under hostPID: true or bare-metal).
	selfNS, err1 := os.Readlink("/proc/self/ns/pid")
	hostNS, err2 := os.Readlink(filepath.Join(ProcRoot, "1", "ns", "pid"))
	if err1 == nil && err2 == nil && selfNS == hostNS {
		SelfHostPID = os.Getpid()
	}
}

// IsSelfProcess checks if a host PID is our own process by comparing
// its executable path against SelfExePath.
func IsSelfProcess(pid int) bool {
	if SelfHostPID > 0 && pid == SelfHostPID {
		return true
	}
	if SelfExePath == "" {
		return false
	}
	// Use native /proc (not ProcRoot) — /proc/<pid>/exe is a magic symlink
	// that only resolves correctly through the kernel's real procfs mount.
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	return exe == SelfExePath
}

// infraBinaries lists executable basenames whose SSL traffic should not
// be captured. These are KubeArmor infrastructure processes whose gRPC
// calls (e.g. SPIRE attestation) create noise in the API event stream.
var infraBinaries = []string{
	"spire-agent",
	"spire-server",
	"spire_agent",
	"spire_server",
	"kubearmor-relay-server",
	"karmor",
	"containerd",
	"containerd-shim-runc-v2",
	"dockerd",
	"cri-dockerd",
	"crio",
}

// IsInfraProcess returns true if the PID's executable matches a known
// infrastructure binary that should not be SSL-probed.
func IsInfraProcess(pid int) bool {
	// Use native /proc (not ProcRoot) — magic symlink, see IsSelfProcess.
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	// A process inside a pod/container can name its binary anything, so the
	// name only counts for host processes (not in a container cgroup).
	if IsContainerPID(pid) {
		return false
	}
	basename := filepath.Base(exe)
	for _, name := range infraBinaries {
		if basename == name {
			return true
		}
	}
	return false
}

// MatchType controls how library names are matched in /proc/maps.
type MatchType int

const (
	// MatchEndsWith matches paths ending with the pattern (e.g. "libssl.so.3").
	MatchEndsWith MatchType = iota
	// MatchContains matches paths containing the pattern (e.g. "libpython").
	MatchContains
	// MatchExecutable matches the process binary name (via /proc/PID/exe)
	// and verifies it exports SSL symbols. Used for Node.js which statically
	// links OpenSSL.
	MatchExecutable
)

// ParseProcMaps reads /proc/<pid>/maps and returns all unique mapped
// library paths (ELF shared objects). Returns an error only on I/O failure.
func ParseProcMaps(pid int) ([]string, error) {
	f, err := os.Open(fmt.Sprintf("%s/%d/maps", ProcRoot, pid))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	seen := make(map[string]struct{})
	var result []string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		// Format: addr perms offset dev inode path
		// e.g. "7f1234-7f5678 r-xp ... /usr/lib/x86_64-linux-gnu/libssl.so.3"
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := fields[5]
		if !strings.HasPrefix(path, "/") {
			continue
		}
		if _, dup := seen[path]; dup {
			continue
		}
		seen[path] = struct{}{}
		result = append(result, path)
	}
	return result, scanner.Err()
}

// FindLibInMaps searches for a library name in the parsed maps using the
// specified match strategy. Returns the first matching path or empty string.
func FindLibInMaps(maps []string, libName string, searchType MatchType) string {
	for _, path := range maps {
		basename := filepath.Base(path)
		switch searchType {
		case MatchEndsWith:
			if strings.HasSuffix(basename, libName) || basename == libName {
				return path
			}
		case MatchContains:
			if strings.Contains(basename, libName) {
				return path
			}
		}
	}
	return ""
}

// HostPath converts a container-local path to the host-accessible path
// via /proc/<pid>/root/. This handles mount namespace differences.
//
// IMPORTANT: We always use native /proc (not ProcRoot) here.
// The magic symlinks in /proc/<pid>/map_files/ are kernel special files that
// must be opened through the kernel's own procfs to be followed correctly by
// link.OpenExecutable(). Accessing them via a bind-mounted path (e.g.
// /host/procfs) may return the wrong inode or fail open() entirely on
// overlayfs containers because the kernel resolves magic symlinks relative
// to the process's mount namespace only when opened through /proc.
func HostPath(pid int, containerPath string) string {
	// Try map_files first — points to the underlying inode (bypasses overlayfs).
	// This is required for correct uprobe attachment on containerised binaries.
	mapFilesDir := fmt.Sprintf("/proc/%d/map_files", pid)
	entries, err := os.ReadDir(mapFilesDir)
	if err == nil {
		for _, entry := range entries {
			linkPath := filepath.Join(mapFilesDir, entry.Name())
			linkTarget, err := os.Readlink(linkPath)
			if err == nil {
				// The kernel appends " (deleted)" to the readlink output if the file was unlinked.
				cleanTarget := strings.TrimSuffix(linkTarget, " (deleted)")
				if cleanTarget == containerPath {
					return linkPath
				}
			}
		}
	}

	// Fallback: /proc/<pid>/root/<path> — works for non-overlayfs mounts and
	// when the process is still alive. Always use native /proc for uprobe compat.
	return fmt.Sprintf("/proc/%d/root%s", pid, containerPath)
}

// PidExists checks if a process is still alive by testing /proc/<pid>.
func PidExists(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("%s/%d", ProcRoot, pid))
	return err == nil
}

// GetProcStartTime reads the start time (field 22) from /proc/<pid>/stat.
// Used as part of the composite PID key for PID reuse protection.
func GetProcStartTime(pid int) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", ProcRoot, pid))
	if err != nil {
		return 0, err
	}
	// Field 22 (1-indexed) is starttime; find it after the (comm) field.
	s := string(data)
	closeIdx := strings.LastIndex(s, ")")
	if closeIdx < 0 || closeIdx+2 >= len(s) {
		return 0, fmt.Errorf("invalid /proc/%d/stat format", pid)
	}
	fields := strings.Fields(s[closeIdx+2:])
	// After "), fields are: state(0), ppid(1), ..., starttime(19)
	if len(fields) < 20 {
		return 0, fmt.Errorf("%s/%d/stat: too few fields after comm (%d)", ProcRoot, pid, len(fields))
	}
	var startTime uint64
	_, err = fmt.Sscanf(fields[19], "%d", &startTime)
	return startTime, err
}

// ListContainerPIDs returns all PIDs from /proc that have a cgroup
// indicating they are in a container (k8s, docker, containerd).
// This is a lightweight scan — no cgroupfs parsing needed.
func ListContainerPIDs() ([]int, error) {
	entries, err := os.ReadDir(ProcRoot)
	if err != nil {
		return nil, err
	}

	var pids []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var pid int
		if _, err := fmt.Sscanf(entry.Name(), "%d", &pid); err != nil {
			continue
		}
		if pid <= 1 {
			continue
		}
		// Skip our own process to prevent self-instrumentation crashes.
		if IsSelfProcess(pid) {
			continue
		}
		// Skip known infrastructure processes (SPIRE, etc.) to avoid
		// capturing their SSL traffic (reduces overhead).
		if IsInfraProcess(pid) {
			continue
		}
		// Check if in a container: /proc/<pid>/cgroup contains
		// "kubepods", "docker", "containerd", or "cri-containerd"
		cgroupPath := fmt.Sprintf("%s/%d/cgroup", ProcRoot, pid)
		data, err := os.ReadFile(cgroupPath) // #nosec G304 -- path is ProcRoot + validated integer PID
		if err != nil {
			continue
		}
		cgroup := string(data)
		if strings.Contains(cgroup, "kubepods") ||
			strings.Contains(cgroup, "docker") ||
			strings.Contains(cgroup, "containerd") {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// containerCgroupMarkers identify per-container cgroup paths. Host service
// units such as "system.slice/containerd.service" deliberately do not match.
var containerCgroupMarkers = []string{
	"kubepods",
	"/docker/",
	"docker-",
	"cri-containerd",
	"crio-",
	"/libpod-",
}

// IsContainerPID reports whether the PID runs inside a container cgroup.
func IsContainerPID(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/cgroup", ProcRoot, pid)) // #nosec G304 -- ProcRoot + integer PID
	if err != nil {
		return false
	}
	return cgroupIsContainer(string(data))
}

func cgroupIsContainer(cgroup string) bool {
	for _, m := range containerCgroupMarkers {
		if strings.Contains(cgroup, m) {
			return true
		}
	}
	return false
}
