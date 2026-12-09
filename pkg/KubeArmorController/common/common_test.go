// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"maps"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testPod(annotations map[string]string, containers ...string) *corev1.Pod {
	isController := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-7d9f8c6b5-abcde",
			Namespace: "default",
			Labels:    map[string]string{"pod-template-hash": "7d9f8c6b5"},
			OwnerReferences: []metav1.OwnerReference{
				{Kind: "ReplicaSet", Name: "web-7d9f8c6b5", Controller: &isController},
			},
			Annotations: map[string]string{},
		},
	}
	maps.Copy(pod.Annotations, annotations)
	for _, name := range containers {
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
	}
	return pod
}

func TestAppArmorAnnotator(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]string
		containers  []string
		want        map[string]string
	}{
		{
			name:       "no annotation gets a kubearmor profile",
			containers: []string{"nginx"},
			want: map[string]string{
				appArmorAnnotation + "nginx": "localhost/kubearmor-default-web-nginx",
			},
		},
		{
			name:        "runtime/default is kept",
			annotations: map[string]string{appArmorAnnotation + "nginx": "runtime/default"},
			containers:  []string{"nginx"},
			want: map[string]string{
				appArmorAnnotation + "nginx": "runtime/default",
			},
		},
		{
			name:        "unconfined is kept",
			annotations: map[string]string{appArmorAnnotation + "nginx": "unconfined"},
			containers:  []string{"nginx"},
			want: map[string]string{
				appArmorAnnotation + "nginx": "unconfined",
			},
		},
		{
			name:        "localhost profile is kept",
			annotations: map[string]string{appArmorAnnotation + "nginx": "localhost/custom"},
			containers:  []string{"nginx"},
			want: map[string]string{
				appArmorAnnotation + "nginx": "localhost/custom",
			},
		},
		{
			name:        "only the container without a profile is annotated",
			annotations: map[string]string{appArmorAnnotation + "nginx": "runtime/default"},
			containers:  []string{"nginx", "sidecar"},
			want: map[string]string{
				appArmorAnnotation + "nginx":   "runtime/default",
				appArmorAnnotation + "sidecar": "localhost/kubearmor-default-web-sidecar",
			},
		},
		{
			name:        "value without a slash does not panic",
			annotations: map[string]string{appArmorAnnotation + "nginx": "bogus"},
			containers:  []string{"nginx"},
			want: map[string]string{
				appArmorAnnotation + "nginx": "bogus",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := testPod(tt.annotations, tt.containers...)

			AppArmorAnnotator(pod, nil, false)

			if len(pod.Annotations) != len(tt.want) {
				t.Fatalf("got annotations %v, want %v", pod.Annotations, tt.want)
			}
			for k, v := range tt.want {
				if pod.Annotations[k] != v {
					t.Errorf("annotation %s = %q, want %q", k, pod.Annotations[k], v)
				}
			}
		})
	}
}

func TestAppArmorAnnotatorBinding(t *testing.T) {
	pod := testPod(map[string]string{appArmorAnnotation + "nginx": "runtime/default"}, "nginx", "sidecar")
	binding := &corev1.Binding{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}

	AppArmorAnnotator(pod, binding, true)

	if v, ok := binding.Annotations[appArmorAnnotation+"nginx"]; ok {
		t.Errorf("binding should not set a profile for nginx, got %q", v)
	}
	if got, want := binding.Annotations[appArmorAnnotation+"sidecar"], "localhost/kubearmor-default-web-sidecar"; got != want {
		t.Errorf("binding profile for sidecar = %q, want %q", got, want)
	}
}
