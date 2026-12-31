// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"context"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	securityv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorController/api/security.kubearmor.com/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// KubeArmorPolicyReconciler reconciles a KubeArmorPolicy object
type KubeArmorPolicyReconciler struct {
	client.Client
	Log    logr.Logger
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=security.kubearmor.com,resources=kubearmorpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=security.kubearmor.com,resources=kubearmorpolicies/status,verbs=get;update;patch

func (r *KubeArmorPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var p securityv1.KubeArmorPolicy
	if err := r.Get(ctx, req.NamespacedName, &p); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	hasOtherRules := len(p.Spec.Process.MatchPaths)+len(p.Spec.Process.MatchDirectories)+len(p.Spec.Process.MatchPatterns) > 0 ||
		len(p.Spec.File.MatchPaths)+len(p.Spec.File.MatchDirectories)+len(p.Spec.File.MatchPatterns) > 0 ||
		len(p.Spec.Network.MatchProtocols)+len(p.Spec.Network.MatchDNSQueries) > 0 ||
		len(p.Spec.Capabilities.MatchCapabilities) > 0 ||
		len(p.Spec.Presets) > 0 || p.Spec.AppArmor != ""

	changed := evaluateSyscallStatus(p.Generation, p.Spec.Syscalls, hasOtherRules,
		&p.Status.PolicyStatus, &p.Status.Conditions)
	return ctrl.Result{}, writeStatusIfChanged(ctx, r.Client, &p, changed)
}

func (r *KubeArmorPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&securityv1.KubeArmorPolicy{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}
