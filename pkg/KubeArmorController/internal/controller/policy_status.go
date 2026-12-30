// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	securityv1 "github.com/kubearmor/KubeArmor/pkg/KubeArmorController/api/security.kubearmor.com/v1"
)

const (
	// PolicyStatusInactive means none of the policy's rules can take effect.
	PolicyStatusInactive = "Inactive"
	// PolicyStatusPartiallyActive means some rules are ineffective while others remain active.
	PolicyStatusPartiallyActive = "PartiallyActive"

	// ConditionSyscallsMonitored reports whether all referenced syscalls are monitored.
	ConditionSyscallsMonitored = "SyscallsMonitored"
	// ReasonUnmonitoredSyscalls is set when a policy references unmonitored syscalls.
	ReasonUnmonitoredSyscalls = "UnmonitoredSyscalls"
)

// evaluateSyscallStatus updates status/conditions for unmonitored syscalls and
// reports whether anything changed. Valid policies get an empty status (the
// controller only sees the spec, so it never claims "Active").
func evaluateSyscallStatus(generation int64, syscalls securityv1.SyscallsType, hasOtherRules bool,
	policyStatus *string, conditions *[]metav1.Condition) bool {

	monitored, unmonitored := securityv1.FindUnmonitoredSyscalls(syscalls)

	if len(unmonitored) == 0 {
		changed := *policyStatus != ""
		*policyStatus = ""
		if apimeta.RemoveStatusCondition(conditions, ConditionSyscallsMonitored) {
			changed = true
		}
		return changed
	}

	list := strings.Join(unmonitored, ", ")
	var status, msg string
	if monitored == 0 && !hasOtherRules {
		status = PolicyStatusInactive
		msg = fmt.Sprintf("Syscalls [%s] are not monitored by KubeArmor; the policy has no other active rules and will not take effect.", list)
	} else {
		status = PolicyStatusPartiallyActive
		msg = fmt.Sprintf("Syscalls [%s] are not monitored by KubeArmor and will be ignored; other rules remain active.", list)
	}

	desired := metav1.Condition{
		Type:               ConditionSyscallsMonitored,
		Status:             metav1.ConditionFalse,
		Reason:             ReasonUnmonitoredSyscalls,
		Message:            msg,
		ObservedGeneration: generation,
	}

	changed := *policyStatus != status
	*policyStatus = status
	cur := apimeta.FindStatusCondition(*conditions, ConditionSyscallsMonitored)
	if cur == nil || cur.Status != desired.Status || cur.Reason != desired.Reason ||
		cur.Message != desired.Message || cur.ObservedGeneration != desired.ObservedGeneration {
		apimeta.SetStatusCondition(conditions, desired)
		changed = true
	}
	return changed
}

func writeStatusIfChanged(ctx context.Context, c client.Client, obj client.Object, changed bool) error {
	if !changed {
		return nil
	}
	if err := c.Status().Update(ctx, obj); err != nil {
		// object deleted; nothing to report. Conflicts are returned so the request is requeued.
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	return nil
}
