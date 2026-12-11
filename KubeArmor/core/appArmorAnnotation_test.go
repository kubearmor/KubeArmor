// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"maps"
	"testing"
)

func TestAppArmorProfileFromAnnotation(t *testing.T) {
	tests := []struct {
		value   string
		want    string
		managed bool
	}{
		{"localhost/kubearmor-default-web-nginx", "kubearmor-default-web-nginx", true},
		{"localhost/custom", "custom", true},
		{"runtime/default", "", false},
		{"unconfined", "", false},
		{"bogus", "", false},
	}

	for _, tt := range tests {
		got, managed := appArmorProfileFromAnnotation(tt.value)
		if managed != tt.managed || (managed && got != tt.want) {
			t.Errorf("appArmorProfileFromAnnotation(%q) = (%q, %v), want (%q, %v)", tt.value, got, managed, tt.want, tt.managed)
		}
	}
}

func TestAppArmorProfilesFromAnnotations(t *testing.T) {
	const prefix = "container.apparmor.security.beta.kubernetes.io/"

	annotations := map[string]string{
		prefix + "nginx": "localhost/custom",
		prefix + "web":   "runtime/default",
		prefix + "debug": "unconfined",
		prefix:           "localhost/no-container",
		"container.apparmor.security.beta.kubernetes.io":        "localhost/bare-key",
		"container.apparmor.security.beta.kubernetes.io.io/foo": "localhost/other",
		"kubearmor-policy": "enabled",
	}

	profiles, explicitProfiles := appArmorProfilesFromAnnotations(annotations)

	if want := map[string]string{"nginx": "custom"}; !maps.Equal(profiles, want) {
		t.Errorf("profiles = %v, want %v", profiles, want)
	}
	if want := map[string]struct{}{"web": {}, "debug": {}}; !maps.Equal(explicitProfiles, want) {
		t.Errorf("explicit profiles = %v, want %v", explicitProfiles, want)
	}
}

func TestAppArmorAnnotationsPatch(t *testing.T) {
	const prefix = "container.apparmor.security.beta.kubernetes.io/"

	tests := []struct {
		name        string
		kind        string
		annotations map[string]string
		want        map[string]string
	}{
		{
			name:        "profiles are added",
			kind:        "Deployment",
			annotations: map[string]string{"nginx": "kubearmor-default-web-nginx", "sidecar": "custom"},
			want: map[string]string{
				prefix + "nginx":   "localhost/kubearmor-default-web-nginx",
				prefix + "sidecar": "localhost/custom",
			},
		},
		{
			name:        "only unconfined",
			kind:        "Deployment",
			annotations: map[string]string{"nginx": "unconfined"},
			want:        map[string]string{},
		},
		{
			name:        "no annotations",
			kind:        "StatefulSet",
			annotations: map[string]string{},
			want:        map[string]string{},
		},
		{
			name:        "cronjob",
			kind:        "CronJob",
			annotations: map[string]string{"job": "kubearmor-default-backup-job", "nginx": "unconfined"},
			want: map[string]string{
				prefix + "job": "localhost/kubearmor-default-backup-job",
			},
		},
	}

	type template struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	var patch struct {
		Spec struct {
			Template    template `json:"template"`
			JobTemplate struct {
				Spec struct {
					Template template `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := appArmorAnnotationsPatch(tt.annotations, tt.kind)

			patch.Spec.Template.Metadata.Annotations = nil
			patch.Spec.JobTemplate.Spec.Template.Metadata.Annotations = nil
			if err := json.Unmarshal([]byte(spec), &patch); err != nil {
				t.Fatalf("patch is not valid JSON: %v\n%s", err, spec)
			}

			got := patch.Spec.Template.Metadata.Annotations
			if tt.kind == "CronJob" {
				got = patch.Spec.JobTemplate.Spec.Template.Metadata.Annotations
			}

			want := map[string]string{"kubearmor-policy": "enabled"}
			maps.Copy(want, tt.want)
			if !maps.Equal(got, want) {
				t.Errorf("annotations = %v, want %v", got, want)
			}
		})
	}
}
