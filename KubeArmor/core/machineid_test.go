// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeMachineID(t *testing.T, root, rel, contents string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMachineIDFromHostnamectl(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   string
	}{
		{"host value", "Machine ID: 0123456789abcdef\nOperating System: Ubuntu\n", "0123456789abcdef"},
		{"trims padding", "Machine ID:   fedcba9876543210  \n", "fedcba9876543210"},
		{"n/a is missing", "Machine ID: n/a\n", ""},
		{"blank is missing", "Machine ID:\n", ""},
		{"no machine id line", "Operating System: Ubuntu\n", ""},
		{"line without a separator", "Machine ID\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := machineIDFromHostnamectl(tt.output); got != tt.want {
				t.Fatalf("machineIDFromHostnamectl() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPathUnderRootKeepsHostPrefix(t *testing.T) {
	got := pathUnderRoot("/proc/1/root", "/etc/machine-id")
	want := "/proc/1/root/etc/machine-id"
	if got != want {
		t.Fatalf("pathUnderRoot() = %q, want %q", got, want)
	}
}

func TestHostMachineIDPathsOrder(t *testing.T) {
	got := hostMachineIDPaths("/etc/machine-id", "/proc/1/root")
	want := []string{
		"/proc/1/root/etc/machine-id",
		"/proc/1/root/var/lib/dbus/machine-id",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("host paths = %#v, want %#v", got, want)
	}

	custom := hostMachineIDPaths("/mnt/machine-id", "/proc/1/root")
	wantCustom := []string{
		"/proc/1/root/mnt/machine-id",
		"/proc/1/root/etc/machine-id",
		"/proc/1/root/var/lib/dbus/machine-id",
	}
	if strings.Join(custom, "\n") != strings.Join(wantCustom, "\n") {
		t.Fatalf("custom host paths = %#v, want %#v", custom, wantCustom)
	}
}

func TestHostRootForMachineID(t *testing.T) {
	parent := t.TempDir()
	self := filepath.Join(parent, "self")
	host := filepath.Join(parent, "host")
	if err := os.Mkdir(self, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(host, 0o755); err != nil {
		t.Fatal(err)
	}

	if got := hostRootForMachineID(self, host); got != host {
		t.Fatalf("distinct roots: got %q, want %q", got, host)
	}
	if got := hostRootForMachineID(self, self); got != "" {
		t.Fatalf("same root: got %q, want empty", got)
	}
	if got := hostRootForMachineID(self, filepath.Join(parent, "missing")); got != "" {
		t.Fatalf("missing root: got %q, want empty", got)
	}
}

func TestResolveNodeIDUsesHostDBusWhenEtcMissing(t *testing.T) {
	container := t.TempDir()
	host := t.TempDir()
	// A machine-id inside the container must not hide the host's.
	writeMachineID(t, container, "etc/machine-id", "container-id\n")
	writeMachineID(t, host, "var/lib/dbus/machine-id", "dbus-host-id\n")

	got := resolveNodeID("container-id", "node-a", etcMachineIDPath, container, host)
	if got != "dbus-host-id" {
		t.Fatalf("NodeID = %q, want the host dbus machine-id", got)
	}
}

func TestResolveNodeIDPrefersHostEtcOverDBus(t *testing.T) {
	container := t.TempDir()
	host := t.TempDir()
	writeMachineID(t, container, "etc/machine-id", "container-id\n")
	writeMachineID(t, host, "etc/machine-id", "  etc-host-id\n")
	writeMachineID(t, host, "var/lib/dbus/machine-id", "dbus-host-id\n")

	got := resolveNodeID("", "node-a", etcMachineIDPath, container, host)
	if got != "etc-host-id" {
		t.Fatalf("NodeID = %q, want the host /etc/machine-id", got)
	}
}

func TestResolveNodeIDSkipsEmptyHostFile(t *testing.T) {
	container := t.TempDir()
	host := t.TempDir()
	writeMachineID(t, host, "etc/machine-id", "\n")
	writeMachineID(t, host, "var/lib/dbus/machine-id", "dbus-host-id\n")

	got := resolveNodeID("", "node-a", etcMachineIDPath, container, host)
	if got != "dbus-host-id" {
		t.Fatalf("NodeID = %q, want the dbus id after an empty /etc/machine-id", got)
	}
}

func TestResolveNodeIDBareMetalKeepsHostnamectl(t *testing.T) {
	root := t.TempDir()
	writeMachineID(t, root, "etc/machine-id", "file-id\n")

	got := resolveNodeID("from-hostnamectl", "node-a", etcMachineIDPath, root, root)
	if got != "from-hostnamectl" {
		t.Fatalf("NodeID = %q, want the hostnamectl value on the host", got)
	}
}

func TestResolveNodeIDBareMetalReadsConfiguredThenDBus(t *testing.T) {
	root := t.TempDir()
	writeMachineID(t, root, "custom-id", "\n")
	writeMachineID(t, root, "etc/machine-id", "etc-id\n")
	writeMachineID(t, root, "var/lib/dbus/machine-id", "dbus-id\n")

	got := resolveNodeID("", "node-a", "custom-id", root, root)
	if got != "etc-id" {
		t.Fatalf("NodeID = %q, want /etc/machine-id after an empty configured file", got)
	}

	if err := os.Remove(filepath.Join(root, "etc/machine-id")); err != nil {
		t.Fatal(err)
	}
	got = resolveNodeID("", "node-a", "custom-id", root, root)
	if got != "dbus-id" {
		t.Fatalf("NodeID = %q, want the dbus machine-id", got)
	}
}

func TestResolveNodeIDFallsBackToNodeName(t *testing.T) {
	root := t.TempDir()
	got := resolveNodeID("", "node-a", etcMachineIDPath, root, root)
	if got != "node-a" {
		t.Fatalf("NodeID = %q, want the node name", got)
	}
	got = resolveNodeID("  \n", "node-a", etcMachineIDPath, root, root)
	if got != "node-a" {
		t.Fatalf("NodeID = %q, want the node name when the current id is blank", got)
	}
}

func TestResolveNodeIDUsesConfiguredHostPath(t *testing.T) {
	container := t.TempDir()
	host := t.TempDir()
	writeMachineID(t, host, "mnt/machine-id", "custom-host-id\n")
	writeMachineID(t, host, "etc/machine-id", "etc-host-id\n")

	got := resolveNodeID("", "node-a", "/mnt/machine-id", container, host)
	if got != "custom-host-id" {
		t.Fatalf("NodeID = %q, want the configured host path", got)
	}
}

func serviceBlock(yaml, name string) (string, bool) {
	lines := strings.Split(yaml, "\n")
	start := -1
	header := "  " + name + ":"
	for i, line := range lines {
		if line == header {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), true
}

func TestPodmanComposeSharesHostPID(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deployments", "podman", "docker-compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// resolveNodeID reads the host machine-id through /proc/1/root only when
	// the kubearmor service shares the host PID namespace. A bind mount of
	// /etc/machine-id is not used: a missing file would keep the container
	// from starting, and some hosts only have /var/lib/dbus/machine-id.
	block, ok := serviceBlock(string(data), "kubearmor")
	if !ok {
		t.Fatal("kubearmor service not found in podman compose file")
	}
	if !strings.Contains(block, "pid: \"host\"") {
		t.Fatal("kubearmor service must set pid: host so the host machine-id can be read")
	}
}
