// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	opv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/api/operator.kubearmor.com/v1"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	appsv1 "k8s.io/api/apps/v1"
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

func newRoutingTestClientset(t *testing.T, handler func(req *http.Request) (int, any)) *kubernetes.Clientset {
	t.Helper()
	cs, err := kubernetes.NewForConfig(&rest.Config{
		Host:          "http://localhost",
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			code, payload := handler(req)
			body, err := json.Marshal(payload)
			assert.NoError(t, err)
			return &http.Response{
				StatusCode: code,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}),
	})
	assert.NoError(t, err)
	return cs
}

func TestAreAllNodesProcessedWhenAllSkipped(t *testing.T) {
	origScan, origGlobal, origKA, origInit := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = origScan, origGlobal, origKA, origInit
	})
	common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = false, nil, nil, nil

	nodes := corev1.NodeList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
		Items: []corev1.Node{{
			ObjectMeta: metav1.ObjectMeta{Name: "tainted-only", Labels: map[string]string{common.OsLabel: "linux"}},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}},
		}},
	}
	cw := &ClusterWatcher{
		Client: newRoutingTestClientset(t, func(req *http.Request) (int, any) {
			if strings.Contains(req.URL.Path, "/pods") {
				return http.StatusOK, &corev1.PodList{}
			}
			return http.StatusOK, nodes
		}),
		Nodes:          []Node{},
		Daemonsets:     make(map[string]int),
		NodesLock:      &sync.Mutex{},
		DaemonsetsLock: &sync.Mutex{},
		Log:            zap.NewNop().Sugar(),
	}
	ready, skipped := cw.checkAllNodesProcessed()
	assert.False(t, ready)
	assert.Equal(t, []string{"tainted-only"}, skipped)
	assert.Equal(t, common.PENDING_MSG+" (skipped nodes: tainted-only)", pendingStatusMessage(skipped))

	// Restart recovery: already-registered tainted node with a running pod reports Running.
	cw.Client = newRoutingTestClientset(t, func(req *http.Request) (int, any) {
		if strings.Contains(req.URL.Path, "/pods") {
			return http.StatusOK, &corev1.PodList{Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "ka-pod"}}}}
		}
		return http.StatusOK, nodes
	})
	cw.Nodes = []Node{{Name: "tainted-only"}}
	cw.Daemonsets = map[string]int{"kubearmor-bpf-containerd-abc": 1}
	ready, skipped = cw.checkAllNodesProcessed()
	assert.True(t, ready)
	assert.Equal(t, []string{"tainted-only"}, skipped)
}

func TestRestartRecoverySkipsStaleLabels(t *testing.T) {
	origScan, origGlobal, origKA, origInit := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = origScan, origGlobal, origKA, origInit
	})
	common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = false, nil, nil, nil

	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "tainted-1",
			Labels: map[string]string{
				common.OsLabel:       "linux",
				common.EnforcerLabel: "bpf",
				common.RuntimeLabel:  "containerd",
				common.SocketLabel:   "run_containerd_containerd.sock",
			},
		},
		Spec: corev1.NodeSpec{Taints: []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}},
	}
	newCW := func(pods ...corev1.Pod) (*ClusterWatcher, *atomic.Bool) {
		var jobCreated atomic.Bool
		cs := newRoutingTestClientset(t, func(req *http.Request) (int, any) {
			if req.Method == http.MethodPost && strings.Contains(req.URL.Path, "/jobs") {
				jobCreated.Store(true)
			}
			if strings.Contains(req.URL.Path, "/pods") {
				return http.StatusOK, &corev1.PodList{Items: pods}
			}
			return http.StatusOK, &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-bpf-containerd"}}
		})
		return &ClusterWatcher{Client: cs, Daemonsets: map[string]int{}, NodesLock: &sync.Mutex{}, DaemonsetsLock: &sync.Mutex{}, Log: zap.NewNop().Sugar()}, &jobCreated
	}

	cw, created := newCW()
	cw.deploySnitchForNode(node)
	assert.False(t, created.Load())
	assert.False(t, cw.isNodeProcessed("tainted-1"))
	assert.Empty(t, cw.Daemonsets)

	cw, created = newCW(corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodFailed}})
	cw.deploySnitchForNode(node)
	assert.False(t, created.Load())
	assert.False(t, cw.isNodeProcessed("tainted-1"))

	cw, created = newCW(corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodRunning}})
	cw.deploySnitchForNode(node)
	assert.False(t, created.Load())
	assert.True(t, cw.isNodeProcessed("tainted-1"))
	for _, count := range cw.Daemonsets {
		assert.Equal(t, 1, count)
	}
	n, ok := nodeFromLabels(node)
	assert.True(t, ok)
	cw.registerNode(n)
	for _, count := range cw.Daemonsets {
		assert.Equal(t, 1, count)
	}
}

func TestUpdateDaemonsetTolerationsPreservesDynamicArgs(t *testing.T) {
	origScan, origGlobal, origKA, origInit := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = origScan, origGlobal, origKA, origInit
	})
	kaTol := corev1.Toleration{Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "sec", Effect: corev1.TaintEffectNoSchedule}
	common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = false, nil, []corev1.Toleration{kaTol}, nil

	wantArgs := []string{"-gRPC=32767", "-useOCIHooks=true", "-lsm=bpf,apparmor", "-criSocket=unix:///run/containerd/containerd.sock"}
	storedDS := appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-bpf-containerd-abc", Namespace: common.Namespace},
		Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Tolerations: []corev1.Toleration{kaTol},
			Containers:  []corev1.Container{{Name: "kubearmor", Image: "kubearmor/kubearmor:v1.0.0", Args: append([]string(nil), wantArgs...)}},
		}}},
	}
	var mu sync.Mutex
	cs := newRoutingTestClientset(t, func(req *http.Request) (int, any) {
		mu.Lock()
		defer mu.Unlock()
		if req.Method == http.MethodGet {
			return http.StatusOK, &appsv1.DaemonSetList{Items: []appsv1.DaemonSet{storedDS}}
		}
		var updated appsv1.DaemonSet
		assert.NoError(t, json.NewDecoder(req.Body).Decode(&updated))
		storedDS = updated
		return http.StatusOK, &updated
	})
	cw := &ClusterWatcher{Client: cs, Log: zap.NewNop().Sugar()}

	common.ScanTaintedNodes = true
	assert.NoError(t, cw.updateDaemonsetTolerations())
	assert.Equal(t, []corev1.Toleration{{Operator: corev1.TolerationOpExists}}, storedDS.Spec.Template.Spec.Tolerations)
	assert.Equal(t, wantArgs, storedDS.Spec.Template.Spec.Containers[0].Args)

	common.ScanTaintedNodes = false
	assert.NoError(t, cw.updateDaemonsetTolerations())
	assert.Equal(t, []corev1.Toleration{kaTol}, storedDS.Spec.Template.Spec.Tolerations)
	assert.Equal(t, wantArgs, storedDS.Spec.Template.Spec.Containers[0].Args)
}

func TestConcurrentSnitchCreation(t *testing.T) {
	origScan, origGlobal, origKA, origInit := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations
	origTimeout, origPoll := snitchJobTimeout, snitchPollInterval
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = origScan, origGlobal, origKA, origInit
		snitchJobTimeout, snitchPollInterval = origTimeout, origPoll
	})
	common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = false, nil, nil, nil
	snitchJobTimeout, snitchPollInterval = time.Second, 5*time.Millisecond

	var created atomic.Int32
	watcherDone := make(chan struct{})
	var closeOnce sync.Once
	cs := newRoutingTestClientset(t, func(req *http.Request) (int, any) {
		if req.Method == http.MethodPost {
			time.Sleep(15 * time.Millisecond)
			created.Add(1)
			return http.StatusCreated, &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-race"}}
		}
		if strings.HasSuffix(req.URL.Path, "/jobs") {
			return http.StatusOK, &batchv1.JobList{}
		}
		closeOnce.Do(func() { close(watcherDone) })
		return http.StatusNotFound, &metav1.Status{Status: metav1.StatusFailure, Code: http.StatusNotFound}
	})
	cw := &ClusterWatcher{Client: cs, Daemonsets: map[string]int{}, NodesLock: &sync.Mutex{}, DaemonsetsLock: &sync.Mutex{}, Log: zap.NewNop().Sugar()}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: map[string]string{common.OsLabel: "linux"}},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{ContainerRuntimeVersion: "containerd://1.7.0"}},
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			cw.deploySnitchForNode(node)
		}()
	}
	close(start)
	wg.Wait()
	<-watcherDone
	assert.Equal(t, int32(1), created.Load())
}

func TestPendingRescanFlowAndRetry(t *testing.T) {
	origScan, origGlobal, origKA, origInit := common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations
	origTimeout, origPoll := snitchJobTimeout, snitchPollInterval
	t.Cleanup(func() {
		common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = origScan, origGlobal, origKA, origInit
		snitchJobTimeout, snitchPollInterval = origTimeout, origPoll
	})
	common.ScanTaintedNodes, common.GlobalTolerations, common.KubeArmorTolerations, common.KubeArmorInitTolerations = false, nil, nil, nil
	snitchJobTimeout, snitchPollInterval = time.Second, 5*time.Millisecond

	var failCreate atomic.Bool
	var creates atomic.Int32
	var mu sync.Mutex
	var currentNode *corev1.Node
	watcherDone := make(chan struct{})
	var closeOnce sync.Once
	cs := newRoutingTestClientset(t, func(req *http.Request) (int, any) {
		if req.Method == http.MethodPost {
			creates.Add(1)
			if failCreate.Load() {
				return http.StatusInternalServerError, &metav1.Status{Status: metav1.StatusFailure, Code: http.StatusInternalServerError}
			}
			return http.StatusCreated, &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-rescan"}}
		}
		if strings.HasSuffix(req.URL.Path, "/jobs") {
			return http.StatusOK, &batchv1.JobList{}
		}
		if strings.Contains(req.URL.Path, "/nodes") {
			mu.Lock()
			n := *currentNode
			mu.Unlock()
			return http.StatusOK, &corev1.NodeList{Items: []corev1.Node{n}}
		}
		if strings.Contains(req.URL.Path, "/pods") {
			return http.StatusOK, &corev1.PodList{}
		}
		if strings.Contains(req.URL.Path, "/daemonsets/") {
			return http.StatusOK, &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-bpf-containerd"}}
		}
		if strings.Contains(req.URL.Path, "/jobs/") {
			closeOnce.Do(func() { close(watcherDone) })
		}
		return http.StatusNotFound, &metav1.Status{Status: metav1.StatusFailure, Code: http.StatusNotFound}
	})
	cw := &ClusterWatcher{
		Client:         cs,
		Nodes:          []Node{{Name: "worker-1", Enforcer: "bpf", Runtime: "containerd"}},
		Daemonsets:     map[string]int{"kubearmor-bpf-containerd-abc": 1},
		NodesLock:      &sync.Mutex{},
		DaemonsetsLock: &sync.Mutex{},
		Log:            zap.NewNop().Sugar(),
	}
	baseLabels := map[string]string{common.OsLabel: "linux", common.EnforcerLabel: "bpf", common.RuntimeLabel: "containerd", common.RandLabel: "old"}
	cni := corev1.Taint{Key: "node.cilium.io/agent-not-ready", Effect: corev1.TaintEffectNoSchedule}
	oldNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: baseLabels}, Spec: corev1.NodeSpec{Taints: []corev1.Taint{{Key: corev1.TaintNodeNotReady, Effect: corev1.TaintEffectNoExecute}, cni}}}
	taintedNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: baseLabels}, Spec: corev1.NodeSpec{Taints: []corev1.Taint{cni}}}
	cleanNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: baseLabels}}

	// Reboot with temporary taint sets pendingRescan.
	mu.Lock()
	currentNode = taintedNode
	mu.Unlock()
	cw.handleNodeUpdate(oldNode, taintedNode)
	assert.True(t, cw.isPendingRescan("worker-1"))
	assert.Equal(t, int32(0), creates.Load())

	// Failed retry via config change keeps pendingRescan set even though node is already processed.
	failCreate.Store(true)
	common.ScanTaintedNodes = true
	cw.reconcilePendingSnitchNodes()
	assert.Equal(t, int32(1), creates.Load())
	assert.True(t, cw.isPendingRescan("worker-1"))

	// Taint removal succeeds in creating Job; pendingRescan clears only when RandLabel updates.
	common.ScanTaintedNodes = false
	failCreate.Store(false)
	cw.handleNodeUpdate(taintedNode, cleanNode)
	assert.Equal(t, int32(2), creates.Load())
	assert.True(t, cw.isPendingRescan("worker-1"))
	<-watcherDone

	doneNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Labels: map[string]string{common.OsLabel: "linux", common.EnforcerLabel: "bpf", common.RuntimeLabel: "containerd", common.RandLabel: "new"}}}
	cw.handleNodeUpdate(cleanNode, doneNode)
	assert.False(t, cw.isPendingRescan("worker-1"))
}

func TestCheckJobStatusTimeout(t *testing.T) {
	origTimeout, origPoll := snitchJobTimeout, snitchPollInterval
	t.Cleanup(func() {
		snitchJobTimeout, snitchPollInterval = origTimeout, origPoll
	})
	snitchJobTimeout, snitchPollInterval = 80*time.Millisecond, 20*time.Millisecond

	var polls atomic.Int32
	cs := newRoutingTestClientset(t, func(req *http.Request) (int, any) {
		if strings.Contains(req.URL.Path, "/jobs/") {
			polls.Add(1)
			return http.StatusOK, &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "kubearmor-snitch-pending"}}
		}
		return http.StatusOK, &corev1.PodList{}
	})
	cw := &ClusterWatcher{Client: cs, Log: zap.NewNop().Sugar()}

	done := make(chan struct{})
	go func() {
		cw.checkJobStatus("kubearmor-snitch-pending", "containerd", "worker-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("checkJobStatus did not exit after timeout")
	}
	assert.GreaterOrEqual(t, polls.Load(), int32(1))
	assert.LessOrEqual(t, polls.Load(), int32(6))
}
