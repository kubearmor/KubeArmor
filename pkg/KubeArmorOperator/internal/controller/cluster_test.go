// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"testing"

	opv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/api/operator.kubearmor.com/v1"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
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

func TestUpdateImagesAppliesAllChangedFields(t *testing.T) {
	// UpdateImages writes into package level defaults, restore them afterwards
	kaImage, kaPullPolicy, kaTolerations := common.KubeArmorImage, common.KubeArmorImagePullPolicy, common.KubeArmorTolerations
	kaEnv, kaNodeSelector := common.KubeArmorEnv, common.CopyStrMap(common.KubeArmorNodeSelector)
	globalSecrets, globalTolerations := common.GlobalImagePullSecrets, common.GlobalTolerations
	t.Cleanup(func() {
		common.KubeArmorImage, common.KubeArmorImagePullPolicy, common.KubeArmorTolerations = kaImage, kaPullPolicy, kaTolerations
		common.KubeArmorEnv, common.KubeArmorNodeSelector = kaEnv, kaNodeSelector
		common.GlobalImagePullSecrets, common.GlobalTolerations = globalSecrets, globalTolerations
	})

	toleration := corev1.Toleration{Key: "dedicated", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}
	pullSecret := corev1.LocalObjectReference{Name: "regcred"}

	updated := UpdateImages(&opv1.KubeArmorConfigSpec{
		KubeArmorImage: opv1.ImageSpec{
			Image:           "example.com/kubearmor/kubearmor:test",
			ImagePullPolicy: "Never",
			Tolerations:     []corev1.Toleration{toleration},
			NodeSelector:    map[string]string{"kubernetes.io/os": "linux"},
			Env:             []corev1.EnvVar{{Name: "env1", Value: "val1"}},
		},
		GloabalImagePullSecrets: []corev1.LocalObjectReference{pullSecret},
		GlobalTolerations:       []corev1.Toleration{toleration},
	})

	assert.Contains(t, updated, "kubearmor")

	// every field of the image spec must be applied, not only the first one that changed
	assert.Equal(t, "example.com/kubearmor/kubearmor:test", common.KubeArmorImage)
	assert.Equal(t, "Never", common.KubeArmorImagePullPolicy)
	assert.Equal(t, []corev1.Toleration{toleration}, common.KubeArmorTolerations)
	assert.Equal(t, "linux", common.KubeArmorNodeSelector["kubernetes.io/os"])
	assert.Equal(t, []corev1.EnvVar{{Name: "env1", Value: "val1"}}, common.KubeArmorEnv)

	// same for the global settings
	assert.Equal(t, []corev1.LocalObjectReference{pullSecret}, common.GlobalImagePullSecrets)
	assert.Equal(t, []corev1.Toleration{toleration}, common.GlobalTolerations)
}
