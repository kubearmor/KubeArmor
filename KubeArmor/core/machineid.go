// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	etcMachineIDPath  = "/etc/machine-id"
	dbusMachineIDPath = "/var/lib/dbus/machine-id"
)

// machineIDFromHostnamectl reads the "Machine ID" line from hostnamectl.
// An empty value or "n/a" means the command could not see a machine-id
// (common inside a container) and the caller should keep looking.
func machineIDFromHostnamectl(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		if !strings.Contains(line, "Machine ID") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return ""
		}
		id := strings.TrimSpace(parts[1])
		if id == "" || strings.EqualFold(id, "n/a") {
			return ""
		}
		return id
	}
	return ""
}

// pathUnderRoot joins an absolute path onto root. filepath.Join drops
// earlier elements when a later one is absolute, which would turn
// /proc/1/root + /etc/machine-id into the container's /etc/machine-id.
func pathUnderRoot(root, path string) string {
	if root == "" || path == "" {
		return ""
	}
	rel := filepath.Clean(path)
	if filepath.IsAbs(rel) {
		rel = strings.TrimPrefix(rel, string(filepath.Separator))
	}
	return filepath.Clean(filepath.Join(root, rel))
}

func appendUnique(paths []string, path string) []string {
	if path == "" {
		return paths
	}
	for _, existing := range paths {
		if existing == path {
			return paths
		}
	}
	return append(paths, path)
}

// hostMachineIDPaths are the host copies of the machine-id files, visible
// through the host PID namespace (podman compose and knoxctl set pid: host).
// /etc/machine-id is tried before /var/lib/dbus/machine-id, matching kubelet.
func hostMachineIDPaths(configured, hostRoot string) []string {
	var paths []string
	if configured != "" {
		paths = appendUnique(paths, pathUnderRoot(hostRoot, configured))
	}
	paths = appendUnique(paths, pathUnderRoot(hostRoot, etcMachineIDPath))
	paths = appendUnique(paths, pathUnderRoot(hostRoot, dbusMachineIDPath))
	return paths
}

func localMachineIDPaths(configured, localRoot string) []string {
	var paths []string
	if configured != "" {
		paths = appendUnique(paths, pathUnderRoot(localRoot, configured))
	}
	paths = appendUnique(paths, pathUnderRoot(localRoot, etcMachineIDPath))
	paths = appendUnique(paths, pathUnderRoot(localRoot, dbusMachineIDPath))
	return paths
}

func readMachineIDFile(path string) string {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func firstMachineID(paths []string) string {
	for _, path := range paths {
		if id := readMachineIDFile(path); id != "" {
			return id
		}
	}
	return ""
}

// hostRootForMachineID returns proc1Root when it is a different directory
// from selfRoot. That is the host filesystem inside a container that shares
// the host PID namespace. On the host itself the two are the same directory.
func hostRootForMachineID(selfRoot, proc1Root string) string {
	if selfRoot == "" || proc1Root == "" {
		return ""
	}
	selfInfo, err := os.Stat(selfRoot)
	if err != nil {
		return ""
	}
	hostInfo, err := os.Stat(proc1Root)
	if err != nil {
		return ""
	}
	selfStat, ok := selfInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	hostStat, ok := hostInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	if selfStat.Dev == hostStat.Dev && selfStat.Ino == hostStat.Ino {
		return ""
	}
	return proc1Root
}

// resolveNodeID picks the node ID. A host machine-id seen through the host
// PID namespace wins, including when hostnamectl already returned a value
// from the container. Otherwise the current ID is kept, then local
// machine-id files (configured path, then /var/lib/dbus/machine-id), then
// the node name.
func resolveNodeID(current, nodeName, configured, localRoot, proc1Root string) string {
	if hostRoot := hostRootForMachineID(localRoot, proc1Root); hostRoot != "" {
		if id := firstMachineID(hostMachineIDPaths(configured, hostRoot)); id != "" {
			return id
		}
	}
	if id := strings.TrimSpace(current); id != "" {
		return id
	}
	if id := firstMachineID(localMachineIDPaths(configured, localRoot)); id != "" {
		return id
	}
	return nodeName
}
