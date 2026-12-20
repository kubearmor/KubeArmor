// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-logr/logr"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/common"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/types"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const (
	kataInjectLabel           = "kubearmor.io/kata-inject"
	kataSidecarLabel          = "kubearmor.io/kata-sidecar"
	defaultKataInitImage      = "docker.io/kubearmor/kubearmor-init:stable"
	defaultKataKubeArmorImage = "docker.io/kubearmor/kubearmor:stable"
	defaultKataHookFilePath   = "/opt/kubearmor_hook_output.json"
)

type PodAnnotator struct {
	Client             client.Client
	Decoder            admission.Decoder
	Logger             logr.Logger
	Cluster            *types.Cluster
	ClientSet          kubernetes.Interface
	KataInitImage      string
	KataKubeArmorImage string
	KataHookFilePath   string
	KataEnabled        bool
}

// +kubebuilder:webhook:path=/mutate-pods,mutating=true,failurePolicy=Ignore,groups="",resources=pods;pods/binding,verbs=create;update,versions=v1,name=annotation.kubearmor.com,admissionReviewVersions=v1,sideEffects=NoneOnDryRun

// Handle Pod Annotation
func (a *PodAnnotator) Handle(ctx context.Context, req admission.Request) admission.Response {

	// if it is pod/binding event
	if req.Kind.Kind == "Binding" {
		binding := &corev1.Binding{}
		if err := a.Decoder.Decode(req, binding); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}

		// Decode will omit sometimes the namespace value for some reason copying it manually
		if binding.Namespace == "" {
			binding.Namespace = req.Namespace
		}

		// == common annotations == //
		common.AddCommonAnnotations(&binding.ObjectMeta)

		pod, err := a.ClientSet.CoreV1().Pods(binding.Namespace).Get(ctx, binding.Name, metav1.GetOptions{})
		if err != nil {
			a.Logger.Error(err, "failed to get pod info")
		}
		if err == nil && !isKataPod(pod) {
			nodename := binding.Target.Name
			annotate := false
			a.Cluster.ClusterLock.RLock()
			if _, exist := a.Cluster.Nodes[nodename]; exist {
				if a.Cluster.Nodes[nodename].KubeArmorActive {
					annotate = true
				}
			}
			a.Cluster.ClusterLock.RUnlock()
			if annotate {
				common.AppArmorAnnotator(pod, binding, true)
			}
		}
		marshaledPod, err := json.Marshal(binding)
		if err != nil {
			return admission.Errored(http.StatusInternalServerError, err)
		}
		return admission.PatchResponseFromRaw(req.Object.Raw, marshaledPod)
	}
	// If it is pod CreateEvent
	pod := &corev1.Pod{}
	if err := a.Decoder.Decode(req, pod); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	ns := pod.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	mutated := false
	if pod.Spec.NodeName != "" {

		// Decode will omit sometimes the namespace value for some reason copying it manually
		if pod.Namespace == "" {
			pod.Namespace = req.Namespace
		}
		common.AddCommonAnnotations(&pod.ObjectMeta)
		if !isKataPod(pod) {
			nodename := pod.Spec.NodeName
			annotate := false
			a.Cluster.ClusterLock.RLock()
			if _, exist := a.Cluster.Nodes[nodename]; exist {
				if a.Cluster.Nodes[nodename].KubeArmorActive {
					annotate = true
				}
			}
			a.Cluster.ClusterLock.RUnlock()
			if annotate {
				common.AppArmorAnnotator(pod, nil, false)
			}
		}
		mutated = true
	}

	if req.Operation == admissionv1.Create && a.shouldInjectKata(ctx, pod, ns) {
		initImage := a.KataInitImage
		if initImage == "" {
			initImage = defaultKataInitImage
		}
		kubearmorImage := a.KataKubeArmorImage
		if kubearmorImage == "" {
			kubearmorImage = defaultKataKubeArmorImage
		}
		hookFilePath := a.KataHookFilePath
		if hookFilePath == "" {
			hookFilePath = defaultKataHookFilePath
		}
		injectKataSidecar(pod, initImage, kubearmorImage, hookFilePath)
		mutated = true
	}

	if !mutated {
		return admission.Allowed("")
	}

	marshaledPod, err := json.Marshal(pod)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, marshaledPod)
}

func isKataRuntime(pod *corev1.Pod) bool {
	if pod == nil || pod.Spec.RuntimeClassName == nil {
		return false
	}
	rc := strings.ToLower(*pod.Spec.RuntimeClassName)
	return strings.Contains(rc, "kata") || strings.Contains(rc, "coco")
}

func isKataPod(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	if pod.Labels[kataSidecarLabel] == "true" {
		return true
	}
	return isKataRuntime(pod)
}

func (a *PodAnnotator) shouldInjectKata(ctx context.Context, pod *corev1.Pod, ns string) bool {
	if !a.KataEnabled {
		return false
	}
	if _, isKA := pod.Labels["kubearmor-app"]; isKA {
		return false
	}
	for _, c := range pod.Spec.Containers {
		if c.Name == "kubearmor" {
			return false
		}
	}
	for _, c := range pod.Spec.InitContainers {
		if c.Name == "kubearmor-init" {
			return false
		}
	}
	if !isKataRuntime(pod) {
		return false
	}

	if v, ok := pod.Labels[kataInjectLabel]; ok {
		return v == "true"
	}
	if a.ClientSet != nil && ns != "" {
		nsObj, err := a.ClientSet.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
		if err != nil {
			a.Logger.Error(err, "failed to get namespace for kata sidecar injection check", "namespace", ns)
			return false
		}
		return nsObj.Labels[kataInjectLabel] == "true"
	}
	return false
}

func injectKataSidecar(pod *corev1.Pod, initImage, kubearmorImage, hookFilePath string) {
	if pod.Labels == nil {
		pod.Labels = map[string]string{}
	}
	pod.Labels[kataSidecarLabel] = "true"
	pod.Spec.HostPID = true

	privileged := true
	runAsUser := int64(0)
	dir := corev1.HostPathDirectory
	dirOrCreate := corev1.HostPathDirectoryOrCreate

	pod.Spec.InitContainers = append(pod.Spec.InitContainers, corev1.Container{
		Name:            "kubearmor-init",
		Image:           initImage,
		ImagePullPolicy: corev1.PullIfNotPresent,
		SecurityContext: &corev1.SecurityContext{
			Privileged: &privileged,
			RunAsUser:  &runAsUser,
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "kubearmor-bpf", MountPath: "/opt/kubearmor/BPF"},
			{Name: "kubearmor-lib-modules-path", MountPath: "/lib/modules", ReadOnly: true},
			{Name: "kubearmor-sys-fs-bpf-path", MountPath: "/sys/fs/bpf"},
			{Name: "kubearmor-usr-src-path", MountPath: "/usr/src", ReadOnly: true},
		},
	})

	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{
		Name:            "kubearmor",
		Image:           kubearmorImage,
		ImagePullPolicy: corev1.PullIfNotPresent,
		Args: []string{
			"-untrackedNs=",
			"-useOCIHooks=true",
			"-useKataHooks=true",
			"-hookFilePath=" + hookFilePath,
		},
		Env: []corev1.EnvVar{
			{
				Name: "KUBEARMOR_NODENAME",
				ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
				},
			},
		},
		Ports: []corev1.ContainerPort{
			{Name: "grpc", ContainerPort: 32767},
			{Name: "health", ContainerPort: 32766},
		},
		SecurityContext: &corev1.SecurityContext{
			Privileged: &privileged,
			RunAsUser:  &runAsUser,
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "kubearmor-bpf", MountPath: "/opt/kubearmor/BPF"},
			{Name: "kubearmor-lib-modules-path", MountPath: "/lib/modules", ReadOnly: true},
			{Name: "kubearmor-sys-fs-bpf-path", MountPath: "/sys/fs/bpf"},
			{Name: "kubearmor-sys-kernel-debug-path", MountPath: "/sys/kernel/debug"},
		},
	})

	requiredVolumes := []corev1.Volume{
		{Name: "kubearmor-bpf", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "kubearmor-lib-modules-path", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/lib/modules", Type: &dirOrCreate}}},
		{Name: "kubearmor-sys-fs-bpf-path", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dir}}},
		{Name: "kubearmor-sys-kernel-debug-path", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/kernel/debug", Type: &dir}}},
		{Name: "kubearmor-usr-src-path", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/usr/src", Type: &dirOrCreate}}},
	}

	existingVols := make(map[string]struct{}, len(pod.Spec.Volumes))
	for _, v := range pod.Spec.Volumes {
		existingVols[v.Name] = struct{}{}
	}
	for _, v := range requiredVolumes {
		if _, exists := existingVols[v.Name]; !exists {
			pod.Spec.Volumes = append(pod.Spec.Volumes, v)
		}
	}
}
