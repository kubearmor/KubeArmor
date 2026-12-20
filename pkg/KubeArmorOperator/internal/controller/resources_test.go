// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controller

import (
	"context"
	"strings"
	"testing"

	opv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/api/operator.kubearmor.com/v1"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorOperator/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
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

func resetKataGlobals() {
	common.KataConfigLock.Lock()
	defer common.KataConfigLock.Unlock()
	common.KataEnabled = false
	common.KataInitImage = ""
	common.KataKubeArmorImage = ""
	common.KataHookFilePath = common.DefaultKataHookFilePath
	common.KataServiceAccounts = nil
	common.DisableHostDaemonSet = false
}

func TestUpdateKataConfigAndSyncControllerArgs(t *testing.T) {
	t.Cleanup(resetKataGlobals)
	resetKataGlobals()

	spec := &opv1.KubeArmorConfigSpec{}
	assert.False(t, UpdateKataConfig(spec))

	var args []string
	syncControllerArgs(&args)
	assert.Contains(t, args, "-enable-kata-injection=false")
	assert.Contains(t, args, "-kata-init-image="+common.GetApplicationImage(common.KubeArmorInitName))
	assert.Contains(t, args, "-kata-kubearmor-image="+common.GetApplicationImage(common.KubeArmorName))
	assert.Contains(t, args, "-kata-hook-file-path=/opt/kubearmor_hook_output.json")

	spec.Kata = opv1.KataConfig{
		Enabled:        true,
		InitImage:      "myreg/kubearmor-init:v1",
		KubeArmorImage: "myreg/kubearmor:v1",
		HookFilePath:   "/var/run/kata_hook.json",
		ServiceAccounts: []opv1.KataServiceAccount{
			{Name: "kata-sa", Namespace: "workloads"},
		},
	}
	assert.True(t, UpdateKataConfig(spec))
	assert.False(t, UpdateKataConfig(spec))

	args = append([]string(nil), common.KubeArmorControllerArgs...)
	syncControllerArgs(&args)
	assert.Contains(t, args, "-enable-kata-injection=true")
	assert.Contains(t, args, "-kata-init-image=myreg/kubearmor-init:v1")
	assert.Contains(t, args, "-kata-kubearmor-image=myreg/kubearmor:v1")
	assert.Contains(t, args, "-kata-hook-file-path=/var/run/kata_hook.json")
}

func TestReconcileKataSidecarClusterRoleBinding(t *testing.T) {
	t.Cleanup(resetKataGlobals)
	resetKataGlobals()

	ctx := context.Background()
	client := k8sfake.NewSimpleClientset()

	// Disabled initially -> no binding created
	action, err := reconcileKataSidecarClusterRoleBindingWithClient(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, "", action)
	crbs, err := client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, crbs.Items)

	// Enable with serviceAccounts (including duplicate and empty namespace)
	UpdateKataConfig(&opv1.KubeArmorConfigSpec{
		Kata: opv1.KataConfig{
			Enabled: true,
			ServiceAccounts: []opv1.KataServiceAccount{
				{Name: "default", Namespace: "default"},
				{Name: "default", Namespace: ""},
				{Name: "app-sa", Namespace: "prod"},
			},
		},
	})
	action, err = reconcileKataSidecarClusterRoleBindingWithClient(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, "created", action)

	crb, err := client.RbacV1().ClusterRoleBindings().Get(ctx, common.KataSidecarClusterRoleBindingName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "kubearmor-clusterrole", crb.RoleRef.Name)
	require.Len(t, crb.Subjects, 2)
	assert.Equal(t, "default", crb.Subjects[0].Name)
	assert.Equal(t, "default", crb.Subjects[0].Namespace)
	assert.Equal(t, "app-sa", crb.Subjects[1].Name)
	assert.Equal(t, "prod", crb.Subjects[1].Namespace)

	// Update serviceAccounts -> existing binding subjects updated
	UpdateKataConfig(&opv1.KubeArmorConfigSpec{
		Kata: opv1.KataConfig{
			Enabled: true,
			ServiceAccounts: []opv1.KataServiceAccount{
				{Name: "new-sa", Namespace: "ns2"},
			},
		},
	})
	action, err = reconcileKataSidecarClusterRoleBindingWithClient(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, "updated", action)

	crb, err = client.RbacV1().ClusterRoleBindings().Get(ctx, common.KataSidecarClusterRoleBindingName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, crb.Subjects, 1)
	assert.Equal(t, "new-sa", crb.Subjects[0].Name)
	assert.Equal(t, "ns2", crb.Subjects[0].Namespace)

	// Disable Kata -> binding deleted
	UpdateKataConfig(&opv1.KubeArmorConfigSpec{
		Kata: opv1.KataConfig{
			Enabled: false,
			ServiceAccounts: []opv1.KataServiceAccount{
				{Name: "new-sa", Namespace: "ns2"},
			},
		},
	})
	action, err = reconcileKataSidecarClusterRoleBindingWithClient(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, "deleted", action)

	crbs, err = client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, crbs.Items)
}

func TestDisableHostDaemonSet(t *testing.T) {
	t.Cleanup(resetKataGlobals)
	resetKataGlobals()

	ctx := context.Background()
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kubearmor-bpf-containerd-abcde",
			Namespace: common.Namespace,
			Labels:    map[string]string{"kubearmor-app": "kubearmor"},
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{},
		},
	}
	client := k8sfake.NewSimpleClientset(ds)

	assert.True(t, UpdateDisableHostDaemonSet(&opv1.KubeArmorConfigSpec{DisableHostDaemonSet: true}))
	assert.True(t, common.IsHostDaemonSetDisabled())
	assert.False(t, UpdateDisableHostDaemonSet(&opv1.KubeArmorConfigSpec{DisableHostDaemonSet: true}))

	deleted, err := deleteHostDaemonSetsWithClient(ctx, client)
	require.NoError(t, err)
	assert.Equal(t, []string{ds.Name}, deleted)
	dsList, err := client.AppsV1().DaemonSets(common.Namespace).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, dsList.Items)
}
