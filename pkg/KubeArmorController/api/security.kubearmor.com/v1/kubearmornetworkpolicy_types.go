// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// KubeArmorNetworkPolicySpec defines the desired state of KubeArmorNetworkPolicy
// +kubebuilder:validation:XValidation:rule="!(has(self.selector) && (has(self.selector.matchLabels) || has(self.selector.matchExpressions)) && has(self.nodeSelector))",message="A policy cannot target both containers and host nodes."
// +kubebuilder:validation:XValidation:rule="!(has(self.selector) && (has(self.selector.matchLabels) || has(self.selector.matchExpressions))) || !has(self.ingress) || self.ingress.all(i, has(i.limit) && has(i.duration))",message="Container policies strictly support only bandwidth quota rules; all ingress rules must declare both 'limit' and 'duration' only"
// +kubebuilder:validation:XValidation:rule="!(has(self.selector) && (has(self.selector.matchLabels) || has(self.selector.matchExpressions))) || !has(self.egress) || self.egress.all(e, has(e.limit) && has(e.duration))",message="Container policies strictly support only bandwidth quota rules; all egress rules must declare both 'limit' and 'duration' only"
type KubeArmorNetworkPolicySpec struct {
	// +kubebuilder:validation:Optional
	NodeSelector NodeSelectorType `json:"nodeSelector,omitempty"`

	// +kubebuilder:validation:Optional
	Selector SelectorType `json:"selector,omitempty"`

	Ingress []IngressType `json:"ingress,omitempty"`
	Egress  []EgressType  `json:"egress,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Enum=Pod;Policy;pod;policy
	// Level defines the quota enforcement level.
	// Accepts "pod" or "policy". Defaults to "pod" if not specified.
	Level string `json:"level,omitempty"`

	// +kubebuilder:validation:optional
	Severity SeverityType `json:"severity,omitempty"`
	// +kubebuilder:validation:optional
	Tags []string `json:"tags,omitempty"`
	// +kubebuilder:validation:optional
	Message string `json:"message,omitempty"`
	// +kubebuilder:validation:optional
	Action ActionType `json:"action,omitempty"`

	// +kubebuilder:validation:Optional
	// ApplyOnForward also applies the Block and Audit rules of a host policy (nodeSelector)
	// to the forwarded traffic of the pods on the node: egress rules to traffic from them,
	// ingress rules to traffic to them. Rules need a CIDR or a port; port-only rules also
	// match traffic inside the cluster (e.g. blocking port 53 breaks pod DNS).
	// Allow and quota rules are not applied to forwarded traffic.
	ApplyOnForward bool `json:"applyOnForward,omitempty"`
}

// KubeArmorNetworkPolicyStatus defines the observed state of KubeArmorNetworkPolicy
type KubeArmorNetworkPolicyStatus struct {
	PolicyStatus string `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// KubeArmorNetworkPolicy is the Schema for the kubearmornetworkpolicies API
// +genclient
// +genclient:nonNamespaced
// +kubebuilder:resource:scope=Cluster,shortName=nsp
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:printcolumn:name="Action",type=string,JSONPath=`.spec.action`,priority=10
// +kubebuilder:printcolumn:name="Selector",type=string,JSONPath=`.spec.nodeSelector.matchLabels`,priority=10
type KubeArmorNetworkPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   KubeArmorNetworkPolicySpec   `json:"spec,omitempty"`
	Status KubeArmorNetworkPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// KubeArmorNetworkPolicyList contains a list of KubeArmorNetworkPolicy
type KubeArmorNetworkPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []KubeArmorNetworkPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&KubeArmorNetworkPolicy{}, &KubeArmorNetworkPolicyList{})
}
