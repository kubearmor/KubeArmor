// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"testing"

	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUpdateEnvIfDefinedAndUpdated(t *testing.T) {
	commonEnv := []corev1.EnvVar{}

	// new env should be updated
	UpdateEnvIfDefinedAndUpdated(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
	})
	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1", commonEnv[0].Value)

	// duplicate entry should not be updated
	UpdateEnvIfDefinedAndUpdated(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
		{
			Name:  "env1",
			Value: "val1",
		},
	})

	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1", commonEnv[0].Value)

	// add multiple env vars
	UpdateEnvIfDefinedAndUpdated(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
		{
			Name:  "env2",
			Value: "val2",
		},
	})

	assert.Equal(t, 2, len(commonEnv))
	assert.Equal(t, "env2", commonEnv[1].Name)
	assert.Equal(t, "val2", commonEnv[1].Value)

	// element should be marked removed
	UpdateEnvIfDefinedAndUpdated(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
	})

	assert.Equal(t, 2, len(commonEnv))
	assert.Equal(t, "env2", commonEnv[1].Name)
	assert.Equal(t, "-", commonEnv[1].Value)

	// env value should be updated
	UpdateEnvIfDefinedAndUpdated(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env2",
			Value: "val2",
		},
	})

	assert.Equal(t, 2, len(commonEnv))
	assert.Equal(t, "env2", commonEnv[1].Name)
	assert.Equal(t, "val2", commonEnv[1].Value)
}

func TestAddorUpdateEnv(t *testing.T) {
	commonEnv := []corev1.EnvVar{}

	// new env should be updated
	AddOrUpdateEnv(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
	})
	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1", commonEnv[0].Value)

	// duplicate entry should not be updated
	AddOrUpdateEnv(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
		{
			Name:  "env1",
			Value: "val1",
		},
	})

	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1", commonEnv[0].Value)

	// add multiple env vars
	AddOrUpdateEnv(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
		{
			Name:  "env2",
			Value: "val2",
		},
	})

	assert.Equal(t, 2, len(commonEnv))
	assert.Equal(t, "env2", commonEnv[1].Name)
	assert.Equal(t, "val2", commonEnv[1].Value)

	// element marked as removed should not be added
	AddOrUpdateEnv(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1",
		},
		{
			Name:  "env2",
			Value: "-",
		},
	})

	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1", commonEnv[0].Value)

	// env value should be updated
	AddOrUpdateEnv(&commonEnv, []corev1.EnvVar{
		{
			Name:  "env1",
			Value: "val1-updated",
		},
	})

	assert.Equal(t, 1, len(commonEnv))
	assert.Equal(t, "env1", commonEnv[0].Name)
	assert.Equal(t, "val1-updated", commonEnv[0].Value)

	t.Run("no panic on nil", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Expected no panic but got when executed with nil")
			}
		}()

		AddOrUpdateEnv(nil, []corev1.EnvVar{
			{
				Name:  "env",
				Value: "val",
			},
		})
	})
}

func TestAddorUpdateNodeSelector(t *testing.T) {
	t.Run("no panic on nil", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Expected no panic but got when executed with nil")
			}
		}()

		AddOrUpdateNodeSelector(nil, map[string]string{
			"env": "test",
		})
	})
}

func TestReconcileKubeArmorDaemonSetSpec(t *testing.T) {
	origTLS := common.EnableTls
	origLsmOrder := LsmOrder
	origLsmFlag := LsmFlagString
	t.Cleanup(func() {
		common.EnableTls = origTLS
		LsmOrder = origLsmOrder
		LsmFlagString = origLsmFlag
	})

	t.Run("replaces old /run directory volume and is idempotent across runs", func(t *testing.T) {
		common.EnableTls = false
		LsmOrder = "bpf,apparmor,selinux"
		LsmFlagString = "-lsm=bpf,apparmor,selinux"

		ds := &appsv1.DaemonSet{
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						common.RuntimeLabel: "docker",
						common.SocketLabel:  "run_docker.sock",
					},
				},
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Volumes: []corev1.Volume{
							{
								Name: "docker-socket",
								VolumeSource: corev1.VolumeSource{
									HostPath: &corev1.HostPathVolumeSource{
										Path: "/run",
										Type: &common.HostPathDirectory,
									},
								},
							},
						},
						Containers: []corev1.Container{
							{
								Name: "kubearmor",
								VolumeMounts: []corev1.VolumeMount{
									{
										Name:      "docker-socket",
										MountPath: "/run",
										ReadOnly:  true,
									},
								},
							},
						},
					},
				},
			},
		}

		reconcileKubeArmorDaemonSetSpec(ds)
		firstArgs := append([]string(nil), ds.Spec.Template.Spec.Containers[0].Args...)

		// Run a second time to verify idempotency (no duplicate flags or volumes)
		reconcileKubeArmorDaemonSetSpec(ds)
		secondArgs := ds.Spec.Template.Spec.Containers[0].Args

		assert.Equal(t, firstArgs, secondArgs)
		assert.Equal(t, []string{
			"-gRPC=32767",
			"-procfsMount=/host/procfs",
			"-tlsEnabled=false",
			"-lsm=bpf,apparmor,selinux",
			"-criSocket=unix:///run/docker.sock",
		}, secondArgs)

		if assert.Len(t, ds.Spec.Template.Spec.Volumes, 1) {
			vol := ds.Spec.Template.Spec.Volumes[0]
			assert.Equal(t, "docker-socket", vol.Name)
			assert.Equal(t, "/run/docker.sock", vol.HostPath.Path)
			assert.Equal(t, common.HostPathSocket, *vol.HostPath.Type)
		}
		if assert.Len(t, ds.Spec.Template.Spec.Containers[0].VolumeMounts, 1) {
			mnt := ds.Spec.Template.Spec.Containers[0].VolumeMounts[0]
			assert.Equal(t, "docker-socket", mnt.Name)
			assert.Equal(t, "/run/docker.sock", mnt.MountPath)
			assert.True(t, mnt.ReadOnly)
		}
	})

	t.Run("preserves TLS, OCI hooks, and omits -lsm when LsmOrder is empty", func(t *testing.T) {
		common.EnableTls = true
		LsmOrder = ""
		LsmFlagString = ""

		ds := &appsv1.DaemonSet{
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						common.RuntimeLabel: "cri-o",
						common.SocketLabel:  "var_run_crio_crio.sock",
					},
				},
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Volumes: []corev1.Volume{
							{Name: "kubearmor-path"},
						},
						Containers: []corev1.Container{
							{
								Name: "kubearmor",
								Args: []string{"--useOCIHooks", "true"},
							},
						},
					},
				},
			},
		}

		reconcileKubeArmorDaemonSetSpec(ds)
		reconcileKubeArmorDaemonSetSpec(ds)

		assert.Equal(t, []string{
			"-gRPC=32767",
			"-procfsMount=/host/procfs",
			"-tlsEnabled=true",
			"--useOCIHooks",
			"true",
			"-criSocket=unix:///var/run/crio/crio.sock",
		}, ds.Spec.Template.Spec.Containers[0].Args)
		// OCI hooks DaemonSet should not have runtime socket volumes added
		assert.Len(t, ds.Spec.Template.Spec.Volumes, 1)
		assert.Equal(t, "kubearmor-path", ds.Spec.Template.Spec.Volumes[0].Name)
	})
}
