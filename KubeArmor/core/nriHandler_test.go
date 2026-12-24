// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/containerd/nri/pkg/api"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

// nriHarness drives an NRIHandler with a fake procfs and records which
// containers it reports as added and deleted.
type nriHarness struct {
	*NRIHandler
	t       *testing.T
	procfs  string
	added   []string
	deleted []string
}

func newNRIHarness(t *testing.T) *nriHarness {
	t.Helper()

	oldProcFs := cfg.GlobalCfg.ProcFsMount
	t.Cleanup(func() { cfg.GlobalCfg.ProcFsMount = oldProcFs })
	cfg.GlobalCfg.ProcFsMount = t.TempDir()

	h := &nriHarness{t: t, procfs: cfg.GlobalCfg.ProcFsMount}
	h.NRIHandler = &NRIHandler{
		dm:                     &KubeArmorDaemon{},
		containers:             map[string]tp.Container{},
		containersByNamespaces: map[namespaceKey]string{},
		handleNewContainer:     func(c tp.Container) { h.added = append(h.added, c.ContainerID) },
		handleDeletedContainer: func(c tp.Container) { h.deleted = append(h.deleted, c.ContainerID) },
	}
	return h
}

// process creates the namespace links of a running process. A zero namespace
// means that the process can't be inspected.
func (h *nriHarness) process(pid uint32, ns uint32) {
	h.t.Helper()
	if ns == 0 {
		return
	}
	dir := filepath.Join(h.procfs, strconv.Itoa(int(pid)), "ns")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		h.t.Fatal(err)
	}
	for _, kind := range []string{"pid", "mnt"} {
		if err := os.Symlink(fmt.Sprintf("%s:[%d]", kind, ns), filepath.Join(dir, kind)); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *nriHarness) start(id string, pid, ns uint32) {
	h.t.Helper()
	h.process(pid, ns)
	if err := h.StartContainer(context.Background(), nil, &api.Container{Id: id, Name: id, Pid: pid}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *nriHarness) stop(id string, pid uint32) {
	h.t.Helper()
	if _, err := h.StopContainer(context.Background(), nil, &api.Container{Id: id, Name: id, Pid: pid}); err != nil {
		h.t.Fatal(err)
	}
}

// remove reports a container whose process is already gone.
func (h *nriHarness) remove(id string) {
	h.t.Helper()
	if _, err := h.RemoveContainer(context.Background(), nil, &api.Container{Id: id, Name: id}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *nriHarness) expectDeleted(ids ...string) {
	h.t.Helper()
	if len(h.deleted) != len(ids) || (len(ids) > 0 && !reflect.DeepEqual(h.deleted, ids)) {
		h.t.Errorf("deleted containers = %q, want %q", h.deleted, ids)
	}
}

func (h *nriHarness) expectNothingTracked() {
	h.t.Helper()
	if len(h.containers) != 0 || len(h.containersByNamespaces) != 0 {
		h.t.Errorf("handler still tracks containers=%v containersByNamespaces=%v", h.containers, h.containersByNamespaces)
	}
}

func TestNRIStopThenRemoveDeletesOnce(t *testing.T) {
	h := newNRIHarness(t)
	h.start("a", 1, 100)
	h.stop("a", 1)
	h.remove("a")

	h.expectDeleted("a")
	h.expectNothingTracked()
}

// Linux hands out the namespace IDs of exited containers again.
func TestNRINamespaceReuseAfterStop(t *testing.T) {
	h := newNRIHarness(t)
	h.start("a", 1, 100)
	h.stop("a", 1)
	h.start("b", 2, 100)
	h.expectDeleted("a")

	h.remove("b")
	h.expectDeleted("a", "b")
	h.expectNothingTracked()
}

// The old container exited, but its namespace IDs are reused before NRI
// reports that it is gone.
func TestNRINamespaceReuseBeforeRemove(t *testing.T) {
	h := newNRIHarness(t)
	h.start("a", 1, 100)
	h.start("b", 2, 100)
	h.expectDeleted("a")

	// the late event of the old container must not affect the new one
	h.remove("a")
	h.expectDeleted("a")

	h.remove("b")
	h.expectDeleted("a", "b")
	h.expectNothingTracked()
}

// Containers whose namespaces can't be read all have the IDs 0/0, which
// doesn't mean that they share their namespaces.
func TestNRIUnknownNamespacesAreNotACollision(t *testing.T) {
	h := newNRIHarness(t)
	h.start("a", 1, 0)
	h.start("b", 2, 0)
	h.expectDeleted()

	h.remove("a")
	h.remove("b")
	h.expectDeleted("a", "b")
	h.expectNothingTracked()
}

// Synchronize also reports containers that are not running anymore.
func TestNRISynchronizedContainersAreRemoved(t *testing.T) {
	h := newNRIHarness(t)
	h.process(1, 100)
	if _, err := h.Synchronize(context.Background(), nil, []*api.Container{
		{Id: "running", Name: "running", Pid: 1},
		{Id: "exited-1", Name: "exited-1"},
		{Id: "exited-2", Name: "exited-2"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"exited-1", "exited-2", "running"} {
		h.remove(id)
	}
	h.expectDeleted("exited-1", "exited-2", "running")
	h.expectNothingTracked()
}
