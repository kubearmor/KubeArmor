// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"

	opv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/api/operator.kubearmor.com/v1"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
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

func TestUpdateResourceRequirementsIfDefinedAndUpdated(t *testing.T) {
	t.Run("both empty - no update", func(t *testing.T) {
		commonRes := corev1.ResourceRequirements{}
		inRes := corev1.ResourceRequirements{}

		updated := UpdateResourceRequirementsIfDefinedAndUpdated(&commonRes, inRes)
		assert.False(t, updated)
		assert.Equal(t, corev1.ResourceRequirements{}, commonRes)
	})

	t.Run("new resources defined - update applied", func(t *testing.T) {
		commonRes := corev1.ResourceRequirements{}
		inRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("200Mi"),
			},
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("50m"),
				corev1.ResourceMemory: resource.MustParse("50Mi"),
			},
		}

		updated := UpdateResourceRequirementsIfDefinedAndUpdated(&commonRes, inRes)
		assert.True(t, updated)
		assert.Equal(t, inRes, commonRes)
	})

	t.Run("identical resources - no update", func(t *testing.T) {
		commonRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("200Mi"),
			},
		}
		inRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("200Mi"),
			},
		}

		updated := UpdateResourceRequirementsIfDefinedAndUpdated(&commonRes, inRes)
		assert.False(t, updated)
	})

	t.Run("modified resources - update applied", func(t *testing.T) {
		commonRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("200Mi"),
			},
		}
		inRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("500m"),
				corev1.ResourceMemory: resource.MustParse("1Gi"),
			},
		}

		updated := UpdateResourceRequirementsIfDefinedAndUpdated(&commonRes, inRes)
		assert.True(t, updated)
		assert.Equal(t, inRes, commonRes)
	})

	t.Run("resources removed - reset to empty", func(t *testing.T) {
		commonRes := corev1.ResourceRequirements{
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("200Mi"),
			},
		}
		inRes := corev1.ResourceRequirements{}

		updated := UpdateResourceRequirementsIfDefinedAndUpdated(&commonRes, inRes)
		assert.True(t, updated)
		assert.Equal(t, corev1.ResourceRequirements{}, commonRes)
	})
}

func TestUpdateImagesWithImageAndResources(t *testing.T) {
	origImage := common.KubeArmorImage
	origRes := common.KubeArmorResources
	t.Cleanup(func() {
		common.KubeArmorImage = origImage
		common.KubeArmorResources = origRes
	})

	common.KubeArmorImage = "kubearmor/kubearmor:v1.0.0"
	common.KubeArmorResources = corev1.ResourceRequirements{}

	expectedRes := corev1.ResourceRequirements{
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
	}

	cfg := &opv1.KubeArmorConfigSpec{
		KubeArmorImage: opv1.ImageSpec{
			Image:     "kubearmor/kubearmor:v2.0.0",
			Resources: expectedRes,
		},
	}

	updated := UpdateImages(cfg)

	assert.Contains(t, updated, "kubearmor")
	assert.Equal(t, "kubearmor/kubearmor:v2.0.0", common.KubeArmorImage)
	assert.Equal(t, expectedRes, common.KubeArmorResources)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newTestClientset(t *testing.T, payload any) *kubernetes.Clientset {
	t.Helper()
	body, err := json.Marshal(payload)
	assert.NoError(t, err)
	cs, err := kubernetes.NewForConfig(&rest.Config{
		Host: "http://localhost",
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}),
	})
	assert.NoError(t, err)
	return cs
}

func TestUpdateScanTaintedNodes(t *testing.T) {
	orig := common.ScanTaintedNodes
	t.Cleanup(func() { common.ScanTaintedNodes = orig })

	common.ScanTaintedNodes = false
	assert.True(t, UpdateScanTaintedNodes(&opv1.KubeArmorConfigSpec{ScanTaintedNodes: true}))
	assert.True(t, common.ScanTaintedNodes)
	assert.False(t, UpdateScanTaintedNodes(&opv1.KubeArmorConfigSpec{ScanTaintedNodes: true}))
	assert.True(t, UpdateScanTaintedNodes(&opv1.KubeArmorConfigSpec{ScanTaintedNodes: false}))
	assert.False(t, common.ScanTaintedNodes)
}

func TestHasActiveSnitchJob(t *testing.T) {
	now := metav1.Now()
	jobs := batchv1.JobList{
		TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "JobList"},
		Items: []batchv1.Job{
			{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-run", Annotations: map[string]string{"kubearmor.io/node": "node-active"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-retry", Annotations: map[string]string{"kubearmor.io/node": "node-retry"}}, Status: batchv1.JobStatus{Failed: 2}},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-fail", Annotations: map[string]string{"kubearmor.io/node": "node-failed"}},
				Status:     batchv1.JobStatus{Failed: 6, Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}}},
			},
			{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-done", Annotations: map[string]string{"kubearmor.io/node": "node-done"}}, Status: batchv1.JobStatus{Succeeded: 1}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-del", DeletionTimestamp: &now, Annotations: map[string]string{"kubearmor.io/node": "node-del"}}},
		},
	}
	cw := &ClusterWatcher{Client: newTestClientset(t, jobs)}

	assert.True(t, cw.hasActiveSnitchJob("node-active"))
	assert.True(t, cw.hasActiveSnitchJob("node-retry"))
	assert.False(t, cw.hasActiveSnitchJob("node-failed"))
	assert.False(t, cw.hasActiveSnitchJob("node-done"))
	assert.False(t, cw.hasActiveSnitchJob("node-del"))
	assert.False(t, cw.hasActiveSnitchJob("node-other"))
}

func TestAreAllNodesProcessedWithTaintedNodes(t *testing.T) {
	origScan, origGlobal, origKA := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations = origScan, origGlobal, origKA
	})

	nodes := corev1.NodeList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
		Items: []corev1.Node{
			{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: map[string]string{common.OsLabel: "linux"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "node-2", Labels: map[string]string{common.OsLabel: "linux"}}},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "node-3", Labels: map[string]string{common.OsLabel: "linux"}},
				Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}},
			},
		},
	}
	cw := &ClusterWatcher{
		Client:         newTestClientset(t, nodes),
		Nodes:          []Node{{Name: "node-1"}, {Name: "node-2"}},
		NodesLock:      &sync.Mutex{},
		DaemonsetsLock: &sync.Mutex{},
		Log:            zap.NewNop().Sugar(),
	}

	common.GlobalTolerations = nil
	common.KubeArmorTolerations = nil
	common.ScanTaintedNodes = false
	assert.True(t, cw.AreAllNodesProcessed())

	common.ScanTaintedNodes = true
	assert.False(t, cw.AreAllNodesProcessed())
}
