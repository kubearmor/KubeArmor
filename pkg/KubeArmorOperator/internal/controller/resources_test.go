// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"strings"
	"testing"

	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSetCriSocket(t *testing.T) {
	tests := []struct {
		name    string
		runtime string
		label   string
		args    []string
		want    []string
	}{
		{
			name:    "k3s socket is passed with its host path",
			runtime: "containerd",
			label:   "run_k3s_containerd_containerd.sock",
			args:    []string{"-gRPC=32767"},
			want:    []string{"-gRPC=32767", "-criSocket=unix:///run/k3s/containerd/containerd.sock"},
		},
		{
			name:    "replaces an existing flag",
			runtime: "cri-o",
			label:   "var_run_crio_crio.sock",
			args:    []string{"-criSocket=unix:///run/other.sock", "-gRPC=32767"},
			want:    []string{"-criSocket=unix:///var/run/crio/crio.sock", "-gRPC=32767"},
		},
		{
			name:    "unknown socket leaves args untouched",
			runtime: "containerd",
			label:   "no_such_socket",
			args:    []string{"-gRPC=32767"},
			want:    []string{"-gRPC=32767"},
		},
		{
			name:    "unknown runtime leaves args untouched",
			runtime: "none",
			label:   "run_k3s_containerd_containerd.sock",
			args:    []string{"-gRPC=32767"},
			want:    []string{"-gRPC=32767"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			setCriSocket(tt.runtime, tt.label, &args)
			assert.Equal(t, tt.want, args)
		})
	}

	assert.NotPanics(t, func() { setCriSocket("containerd", "run_k3s_containerd_containerd.sock", nil) })
}

// The path passed via -criSocket must exist inside the container, i.e. it has to
// live under the directory that genRuntimeVolumes mounts.
func TestCriSocketIsUnderMountedDir(t *testing.T) {
	for runtime, sockets := range common.ContainerRuntimeSocketMap {
		if runtime == "nri" {
			continue
		}
		for _, socket := range sockets {
			label := strings.ReplaceAll(socket[1:], "/", "_")

			vols, mounts := genRuntimeVolumes(runtime, label, "")
			if assert.Len(t, vols, 1, socket) && assert.Len(t, mounts, 1, socket) {
				assert.Equal(t, vols[0].HostPath.Path, mounts[0].MountPath, "%s: mounted at a different path than the host path", socket)
				assert.True(t, strings.HasPrefix(socket, mounts[0].MountPath+"/"), "%s is not under %s", socket, mounts[0].MountPath)
			}

			var args []string
			setCriSocket(runtime, label, &args)
			assert.Equal(t, []string{"-criSocket=unix://" + socket}, args)
		}
	}
}

func TestSnitchTolerationsAndAffinity(t *testing.T) {
	origScan, origGlobal, origKA := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations = origScan, origGlobal, origKA
	})

	common.GlobalTolerations = []corev1.Toleration{{Key: "global", Operator: corev1.TolerationOpEqual, Value: "yes", Effect: corev1.TaintEffectNoSchedule}}
	common.KubeArmorTolerations = []corev1.Toleration{{Key: "ka", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute}}

	common.ScanTaintedNodes = false
	job := deploySnitch("worker-1", "containerd")
	assert.Empty(t, job.Spec.Template.Spec.NodeName)
	assert.Equal(t, "worker-1", job.Annotations["kubearmor.io/node"])
	assert.Len(t, job.Spec.Template.Spec.Tolerations, 2)
	terms := job.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if assert.Len(t, terms, 1) && assert.Len(t, terms[0].MatchFields, 1) {
		assert.Equal(t, "metadata.name", terms[0].MatchFields[0].Key)
		assert.Equal(t, corev1.NodeSelectorOpIn, terms[0].MatchFields[0].Operator)
		assert.Equal(t, []string{"worker-1"}, terms[0].MatchFields[0].Values)
	}

	common.ScanTaintedNodes = true
	assert.Equal(t, []corev1.Toleration{{Operator: corev1.TolerationOpExists}}, snitchTolerations())
}

func TestHasUntoleratedTaintAndEligibility(t *testing.T) {
	origScan, origGlobal, origKA := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations = origScan, origGlobal, origKA
	})

	linuxNode := func(taints ...corev1.Taint) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1", Labels: map[string]string{common.OsLabel: "linux"}},
			Spec:       corev1.NodeSpec{Taints: taints},
		}
	}

	common.ScanTaintedNodes = false
	common.GlobalTolerations = nil
	common.KubeArmorTolerations = nil

	assert.False(t, hasUntoleratedTaint(linuxNode()))
	assert.True(t, isNodeEligibleForSnitch(linuxNode()))
	assert.False(t, hasUntoleratedTaint(linuxNode(corev1.Taint{Key: "soft", Effect: corev1.TaintEffectPreferNoSchedule})))
	assert.True(t, hasUntoleratedTaint(linuxNode(corev1.Taint{Key: "dedicated", Value: "test", Effect: corev1.TaintEffectNoSchedule})))
	assert.True(t, hasUntoleratedTaint(linuxNode(corev1.Taint{Key: "evict", Effect: corev1.TaintEffectNoExecute})))
	assert.False(t, isNodeEligibleForSnitch(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "win", Labels: map[string]string{common.OsLabel: "windows"}}}))

	common.GlobalTolerations = []corev1.Toleration{{Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "test", Effect: corev1.TaintEffectNoSchedule}}
	assert.False(t, hasUntoleratedTaint(linuxNode(corev1.Taint{Key: "dedicated", Value: "test", Effect: corev1.TaintEffectNoSchedule})))

	common.GlobalTolerations = nil
	common.ScanTaintedNodes = true
	assert.False(t, hasUntoleratedTaint(linuxNode(corev1.Taint{Key: "dedicated", Value: "test", Effect: corev1.TaintEffectNoSchedule})))
}
