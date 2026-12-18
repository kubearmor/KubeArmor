// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAppArmorProfileNameNoCollisions(t *testing.T) {
	cases := []struct {
		name string
		a    [3]string
		b    [3]string
	}{
		{
			name: "cross-namespace hyphen boundary",
			a:    [3]string{"aat", "x-web", "app"},
			b:    [3]string{"aat-x", "web", "app"},
		},
		{
			name: "same-namespace owner-container boundary",
			a:    [3]string{"prod", "foo-bar", "app"},
			b:    [3]string{"prod", "foo", "bar-app"},
		},
		{
			name: "long names differing only past truncation point",
			a: [3]string{
				strings.Repeat("a", 63),
				strings.Repeat("b", 253),
				"container-1",
			},
			b: [3]string{
				strings.Repeat("a", 63),
				strings.Repeat("b", 253),
				"container-2",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pa := AppArmorProfileName(tc.a[0], tc.a[1], tc.a[2])
			pb := AppArmorProfileName(tc.b[0], tc.b[1], tc.b[2])

			if pa == pb {
				t.Fatalf("expected distinct profile names, both produced %q", pa)
			}
			for _, p := range []string{pa, pb} {
				if !strings.HasPrefix(p, "kubearmor-") {
					t.Errorf("expected kubearmor- prefix, got %q", p)
				}
				if len(p) > maxAppArmorProfileNameLen {
					t.Errorf("profile name length %d exceeds %d: %q", len(p), maxAppArmorProfileNameLen, p)
				}
				if strings.Contains(p, "/") || strings.Contains(p, "\\") || strings.Contains(p, "..") {
					t.Errorf("profile name contains disallowed path sequence: %q", p)
				}
			}
		})
	}

	// Deterministic across repeated calls
	p1 := AppArmorProfileName("aat", "x-web", "app")
	p2 := AppArmorProfileName("aat", "x-web", "app")
	if p1 != p2 {
		t.Fatalf("expected deterministic profile name, got %q and %q", p1, p2)
	}
}

func TestAppArmorAnnotatorCrossNamespaceDistinct(t *testing.T) {
	isController := true
	makePod := func(ns, rsName string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        rsName + "-abcde",
				Namespace:   ns,
				Labels:      map[string]string{"pod-template-hash": "12345"},
				Annotations: map[string]string{},
				OwnerReferences: []metav1.OwnerReference{
					{
						Kind:       "ReplicaSet",
						Name:       rsName + "-12345",
						Controller: &isController,
					},
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app"}},
			},
		}
	}

	podA := makePod("aat", "x-web")
	podB := makePod("aat-x", "web")
	AppArmorAnnotator(podA, nil, false)
	AppArmorAnnotator(podB, nil, false)

	annA := podA.Annotations[appArmorAnnotation+"app"]
	annB := podB.Annotations[appArmorAnnotation+"app"]
	if annA == "" || annB == "" {
		t.Fatalf("expected non-empty annotations, got %q and %q", annA, annB)
	}
	if annA == annB {
		t.Fatalf("cross-namespace pods received identical AppArmor annotation %q", annA)
	}

	// Verify Binding mode uses the same profile name
	bindingA := &corev1.Binding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        podA.Name,
			Namespace:   podA.Namespace,
			Annotations: map[string]string{},
		},
	}
	AppArmorAnnotator(makePod("aat", "x-web"), bindingA, true)
	if bindingA.Annotations[appArmorAnnotation+"app"] != annA {
		t.Fatalf("binding annotation %q does not match pod annotation %q", bindingA.Annotations[appArmorAnnotation+"app"], annA)
	}
}

