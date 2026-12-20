package handlers

import (
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/types"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func strPtr(s string) *string {
	return &s
}

func newTestPodAnnotator(objects ...runtime.Object) *PodAnnotator {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	return &PodAnnotator{
		Decoder: admission.NewDecoder(scheme),
		Logger:  logr.Discard(),
		Cluster: &types.Cluster{
			Nodes:       make(map[string]*types.NodeInfo),
			ClusterLock: &sync.RWMutex{},
		},
		ClientSet:          fake.NewSimpleClientset(objects...),
		KataInitImage:      "docker.io/kubearmor/kubearmor-init:test",
		KataKubeArmorImage: "docker.io/kubearmor/kubearmor:test",
		KataHookFilePath:   "/opt/kubearmor_hook_output.json",
		KataEnabled:        true,
	}
}

func newPodAdmissionRequest(op admissionv1.Operation, reqNamespace string, pod *corev1.Pod) admission.Request {
	raw, _ := json.Marshal(pod)
	return admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Operation: op,
			Namespace: reqNamespace,
			Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
			Object:    runtime.RawExtension{Raw: raw},
		},
	}
}

func hasKataInjectionPatch(resp admission.Response) bool {
	for _, p := range resp.Patches {
		if p.Path == "/spec/hostPID" || p.Path == "/spec/initContainers" || p.Path == "/spec/volumes" {
			return true
		}
		if p.Path == "/metadata/labels" {
			if m, ok := p.Value.(map[string]any); ok {
				if v, exists := m[kataSidecarLabel]; exists && v == "true" {
					return true
				}
			}
		}
		if p.Path == "/metadata/labels/kubearmor.io~1kata-sidecar" {
			return true
		}
	}
	return false
}

func TestKataSidecarMutation(t *testing.T) {
	ctx := context.Background()

	labeledNs := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "kata-ns",
			Labels: map[string]string{kataInjectLabel: "true"},
		},
	}
	unlabeledNs := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "default",
		},
	}

	annotator := newTestPodAnnotator(labeledNs, unlabeledNs)

	t.Run("pod-label opt-in kata-qemu", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "pod-opt-in",
				Namespace: "default",
				Labels:    map[string]string{kataInjectLabel: "true"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers:       []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "default", pod))
		if !resp.Allowed {
			t.Fatalf("expected allowed response, got denied: %v", resp.Result)
		}
		if !hasKataInjectionPatch(resp) {
			t.Fatalf("expected Kata sidecar injection patches, got %+v", resp.Patches)
		}
	})

	t.Run("namespace-label opt-in kata-qemu-coco-dev", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "ns-opt-in",
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu-coco-dev"),
				Containers:       []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "kata-ns", pod))
		if !resp.Allowed {
			t.Fatalf("expected allowed response, got denied: %v", resp.Result)
		}
		if !hasKataInjectionPatch(resp) {
			t.Fatalf("expected Kata sidecar injection patches for namespace opt-in, got %+v", resp.Patches)
		}
	})

	t.Run("pod-level opt-out inside labeled namespace", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "pod-opt-out",
				Namespace: "kata-ns",
				Labels:    map[string]string{kataInjectLabel: "false"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers:       []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "kata-ns", pod))
		if !resp.Allowed {
			t.Fatalf("expected allowed response")
		}
		if len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches on pod opt-out, got %+v", resp.Patches)
		}
	})

	t.Run("non-Kata pod skip with empty raw namespace", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "regular-pod",
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "default", pod))
		if !resp.Allowed {
			t.Fatalf("expected allowed response")
		}
		if len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches for non-Kata pod, got %+v", resp.Patches)
		}
	})

	t.Run("UPDATE operation skip", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "pod-update",
				Namespace: "default",
				Labels:    map[string]string{kataInjectLabel: "true"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers:       []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Update, "default", pod))
		if !resp.Allowed {
			t.Fatalf("expected allowed response")
		}
		if len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches on UPDATE, got %+v", resp.Patches)
		}
	})

	t.Run("already-injected idempotency", func(t *testing.T) {
		podWithSidecar := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "already-injected-sidecar",
				Namespace: "default",
				Labels:    map[string]string{kataInjectLabel: "true"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers: []corev1.Container{
					{Name: "nginx", Image: "nginx:latest"},
					{Name: "kubearmor", Image: "docker.io/kubearmor/kubearmor:stable"},
				},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "default", podWithSidecar))
		if !resp.Allowed || len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches when kubearmor container exists, got %+v", resp.Patches)
		}

		podWithInit := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "already-injected-init",
				Namespace: "default",
				Labels:    map[string]string{kataInjectLabel: "true"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				InitContainers: []corev1.Container{
					{Name: "kubearmor-init", Image: "docker.io/kubearmor/kubearmor-init:stable"},
				},
				Containers: []corev1.Container{
					{Name: "nginx", Image: "nginx:latest"},
				},
			},
		}
		resp = annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "default", podWithInit))
		if !resp.Allowed || len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches when kubearmor-init exists, got %+v", resp.Patches)
		}
	})

	t.Run("kubearmor-app skip", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "kubearmor-controller",
				Namespace: "kubearmor",
				Labels: map[string]string{
					"kubearmor-app": "kubearmor-controller",
					kataInjectLabel: "true",
				},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers:       []corev1.Container{{Name: "manager", Image: "kubearmor/kubearmor-controller:latest"}},
			},
		}
		resp := annotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "kubearmor", pod))
		if !resp.Allowed || len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches for kubearmor-app pod, got %+v", resp.Patches)
		}
	})

	t.Run("disabled kata injection skips labeled kata pod", func(t *testing.T) {
		disabledAnnotator := newTestPodAnnotator(labeledNs, unlabeledNs)
		disabledAnnotator.KataEnabled = false
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "pod-opt-in-disabled",
				Namespace: "default",
				Labels:    map[string]string{kataInjectLabel: "true"},
			},
			Spec: corev1.PodSpec{
				RuntimeClassName: strPtr("kata-qemu"),
				Containers:       []corev1.Container{{Name: "nginx", Image: "nginx:latest"}},
			},
		}
		resp := disabledAnnotator.Handle(ctx, newPodAdmissionRequest(admissionv1.Create, "default", pod))
		if !resp.Allowed || len(resp.Patches) != 0 || len(resp.Patch) != 0 {
			t.Fatalf("expected zero patches when KataEnabled is false, got %+v", resp.Patches)
		}
	})
}

func TestInjectKataSidecarFields(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nginx-kata",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			RuntimeClassName: strPtr("kata-qemu"),
			Containers: []corev1.Container{
				{Name: "nginx", Image: "nginx:latest"},
			},
		},
	}

	initImg := "docker.io/kubearmor/kubearmor-init:v1"
	kaImg := "docker.io/kubearmor/kubearmor:v1"
	hookPath := "/opt/custom_hook.json"

	injectKataSidecar(pod, initImg, kaImg, hookPath)

	if !pod.Spec.HostPID {
		t.Fatalf("expected HostPID=true")
	}
	if pod.Labels[kataSidecarLabel] != "true" {
		t.Fatalf("expected label %s=true, got %q", kataSidecarLabel, pod.Labels[kataSidecarLabel])
	}

	if len(pod.Spec.InitContainers) != 1 {
		t.Fatalf("expected 1 initContainer, got %d", len(pod.Spec.InitContainers))
	}
	initC := pod.Spec.InitContainers[0]
	if initC.Name != "kubearmor-init" || initC.Image != initImg {
		t.Fatalf("unexpected initContainer: %+v", initC)
	}
	if initC.SecurityContext == nil || initC.SecurityContext.Privileged == nil || !*initC.SecurityContext.Privileged ||
		initC.SecurityContext.RunAsUser == nil || *initC.SecurityContext.RunAsUser != 0 {
		t.Fatalf("unexpected initContainer SecurityContext: %+v", initC.SecurityContext)
	}

	if len(pod.Spec.Containers) != 2 {
		t.Fatalf("expected 2 containers, got %d", len(pod.Spec.Containers))
	}
	kaC := pod.Spec.Containers[1]
	if kaC.Name != "kubearmor" || kaC.Image != kaImg {
		t.Fatalf("unexpected kubearmor container: %+v", kaC)
	}
	wantArgs := []string{
		"-untrackedNs=",
		"-useOCIHooks=true",
		"-useKataHooks=true",
		"-hookFilePath=" + hookPath,
	}
	if !reflect.DeepEqual(kaC.Args, wantArgs) {
		t.Fatalf("unexpected kubearmor Args: got %v, want %v", kaC.Args, wantArgs)
	}
	if len(kaC.Env) != 1 || kaC.Env[0].Name != "KUBEARMOR_NODENAME" ||
		kaC.Env[0].ValueFrom == nil || kaC.Env[0].ValueFrom.FieldRef == nil ||
		kaC.Env[0].ValueFrom.FieldRef.FieldPath != "spec.nodeName" {
		t.Fatalf("unexpected kubearmor Env: %+v", kaC.Env)
	}
	if len(kaC.Ports) != 2 || kaC.Ports[0].ContainerPort != 32767 || kaC.Ports[1].ContainerPort != 32766 {
		t.Fatalf("unexpected kubearmor Ports: %+v", kaC.Ports)
	}
	if kaC.SecurityContext == nil || kaC.SecurityContext.Privileged == nil || !*kaC.SecurityContext.Privileged ||
		kaC.SecurityContext.RunAsUser == nil || *kaC.SecurityContext.RunAsUser != 0 {
		t.Fatalf("unexpected kubearmor SecurityContext: %+v", kaC.SecurityContext)
	}

	wantVolNames := map[string]bool{
		"kubearmor-bpf":                   false,
		"kubearmor-lib-modules-path":      false,
		"kubearmor-sys-fs-bpf-path":       false,
		"kubearmor-sys-kernel-debug-path": false,
		"kubearmor-usr-src-path":          false,
	}
	if len(pod.Spec.Volumes) != len(wantVolNames) {
		t.Fatalf("expected %d volumes, got %d: %+v", len(wantVolNames), len(pod.Spec.Volumes), pod.Spec.Volumes)
	}
	for _, v := range pod.Spec.Volumes {
		if _, ok := wantVolNames[v.Name]; !ok {
			t.Fatalf("unexpected volume %q", v.Name)
		}
		wantVolNames[v.Name] = true
	}
	for name, seen := range wantVolNames {
		if !seen {
			t.Fatalf("missing expected volume %q", name)
		}
	}
}
