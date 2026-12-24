// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package base provides interface for presets
package base

import (
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	mon "github.com/kubearmor/KubeArmor/KubeArmor/monitor"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

const (
	// PRESET_ENFORCER prefix for a preset
	PRESET_ENFORCER string = "PRESET-"
)

// NSkey struct
type NsKey struct {
	PidNS uint32
	MntNS uint32
}

// ContainerVal struct
type ContainerVal struct {
	NsKey  NsKey
	Policy tp.MatchPolicy
}

// PresetType represents type of a preset
type PresetType uint8

// PresetAction preset action
type PresetAction uint32

const (
	// Audit action
	Audit PresetAction = 1
	// Block action
	Block PresetAction = 2
)

// Preset type
type Preset struct {
	Logger  *fd.Feeder
	Monitor *mon.SystemMonitor
}

// InnerKey type
type InnerKey struct {
	Path   [200]byte
	Source [200]byte
}

// EventPreset type
type EventPreset struct {
	Ts uint64

	// process start times (task->start_time, CLOCK_MONOTONIC ns), see get_task_start_time() in the BPF code
	StartTime       uint64
	ParentStartTime uint64

	PidID uint32
	MntID uint32

	HostPPID uint32
	HostPID  uint32

	PPID uint32
	PID  uint32
	UID  uint32

	EventID int32

	Retval int64

	Comm [80]byte

	TTY [64]byte

	Data InnerKey

	// exec events
	ExecID uint64
}

// PresetInterface interface
type PresetInterface interface {
	Name() string
	// Init() error
	RegisterPreset(logger *fd.Feeder, monitor *mon.SystemMonitor) (PresetInterface, error)
	RegisterContainer(containerID string, pidns, mntns uint32)
	UnregisterContainer(containerID string)
	UpdateSecurityPolicies(endPoint tp.EndPoint)
	Destroy() error
}
