// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import "testing"

func TestMatchesRegex(t *testing.T) {
	tests := []struct {
		name       string
		key        string
		element    string
		identities []string
		expected   bool
	}{
		{
			name:       "container name matches",
			key:        "kubearmor.io/container.name",
			element:    "kubearmor.io/container.name=nginx",
			identities: []string{"kubearmor.io/container.name=nginx", "namespaceName=container_namespace"},
			expected:   true,
		},
		{
			name:       "container name does not match",
			key:        "kubearmor.io/container.name",
			element:    "kubearmor.io/container.name=nginx",
			identities: []string{"kubearmor.io/container.name=redis", "namespaceName=container_namespace"},
			expected:   false,
		},
		{
			// the first label only embeds the key and sorts ahead of the real one
			name:       "label embedding the key is skipped",
			key:        "kubearmor.io/container.name",
			element:    "kubearmor.io/container.name=nginx",
			identities: []string{"kubearmor.io/container.name.suffix=1", "kubearmor.io/container.name=nginx"},
			expected:   true,
		},
		{
			name:       "hostname regex matches",
			key:        "kubearmor.io/hostname",
			element:    "kubearmor\\.io/hostname=node-.*",
			identities: []string{"beta.kubearmor.io/hostname=other", "kubearmor.io/hostname=node-1"},
			expected:   true,
		},
		{
			name:       "key absent leaves the identity unconstrained",
			key:        "kubearmor.io/hostname",
			element:    "kubearmor\\.io/hostname=node-.*",
			identities: []string{"kubernetes.io/hostname=node-1"},
			expected:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchesRegex(tt.key, tt.element, tt.identities); got != tt.expected {
				t.Errorf("MatchesRegex(%q, %q, %v) = %v, want %v",
					tt.key, tt.element, tt.identities, got, tt.expected)
			}
		})
	}
}

func TestMatchIdentitiesWithContainerNameSelector(t *testing.T) {
	// selector identities built by unorchestratedUpdates.go for a non-k8s policy
	policy := []string{
		"kubearmor.io/container.name=nginx",
		"namespaceName=container_namespace",
	}

	// container labels in the order GetLabelsFromString returns them, the first
	// one coming from the container itself and only embedding the selector key
	endpoint := []string{
		"kubearmor.io/container.name.suffix=1",
		"kubearmor.io/container.name=nginx",
		"namespaceName=container_namespace",
	}

	if !MatchIdentities(policy, endpoint) {
		t.Errorf("MatchIdentities(%v, %v) = false, want true", policy, endpoint)
	}

	other := []string{
		"kubearmor.io/container.name=redis",
		"namespaceName=container_namespace",
	}

	if MatchIdentities(policy, other) {
		t.Errorf("MatchIdentities(%v, %v) = true, want false", policy, other)
	}
}
