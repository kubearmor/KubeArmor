// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"context"
	"fmt"
	"time"

	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/common"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/types"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

type PodRefresherReconciler struct {
	client.Client
	Scheme           *runtime.Scheme
	Cluster          *types.Cluster
	ClientSet        kubernetes.Interface
	AnnotateExisting bool
}

// workloadRef identifies a workload that owns a pod and can be restarted by
// updating its pod template.
type workloadRef struct {
	kind      string
	namespace string
	name      string
}

// +kubebuilder:rbac:groups="",resources=pods,verbs=get;watch;list;create;update;delete

// Reconcile handles the single pod named in the request. It annotates the pod
// if needed and, when the pod runs on an AppArmor node without AppArmor
// annotations, restarts it through its owning workload (or recreates it if it
// has no controller).
func (r *PodRefresherReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)

	var pod corev1.Pod
	if err := r.Get(ctx, req.NamespacedName, &pod); err != nil {
		// The pod is gone; there is nothing left to refresh.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
		return ctrl.Result{}, nil
	}

	enforcer, kubearmorActive := r.nodeEnforcer(pod.Spec.NodeName)
	if !kubearmorActive {
		log.V(1).Info("skip annotating pod as kubearmor not present on node", "node", pod.Spec.NodeName)
		return ctrl.Result{}, nil
	}

	if _, ok := pod.Annotations["kubearmor-policy"]; !ok {
		original := pod.DeepCopy()
		common.AddCommonAnnotations(&pod.ObjectMeta)
		if err := r.Patch(ctx, &pod, client.MergeFrom(original)); err != nil && !errors.IsNotFound(err) {
			log.Info(fmt.Sprintf("Failed to patch pod annotations: %s", err.Error()))
		}
	}

	// restart not required for special pods and already annotated pods
	if !requireRestart(pod, enforcer) {
		return ctrl.Result{}, nil
	}

	if metav1.GetControllerOfNoCopy(&pod) == nil {
		return ctrl.Result{}, r.recreateStandalonePod(ctx, &pod)
	}

	workload, err := r.owningWorkload(ctx, &pod)
	if err != nil {
		return ctrl.Result{}, err
	}
	if workload == nil {
		// Owned by a controller we do not restart (e.g. a Job or a bare ReplicaSet).
		return ctrl.Result{}, nil
	}

	return ctrl.Result{}, restartWorkload(ctx, r.ClientSet, *workload, pod.CreationTimestamp.Time)
}

// nodeEnforcer reports the enforcer for a node and whether KubeArmor is active
// on it. Only AppArmor nodes are tracked in the cluster node map.
func (r *PodRefresherReconciler) nodeEnforcer(nodeName string) (enforcer string, kubearmorActive bool) {
	r.Cluster.ClusterLock.RLock()
	defer r.Cluster.ClusterLock.RUnlock()

	node, ok := r.Cluster.Nodes[nodeName]
	if !ok {
		return "bpf", true
	}
	return "apparmor", node.KubeArmorActive
}

// owningWorkload resolves the workload to restart for a pod: the Deployment
// behind its ReplicaSet, or its StatefulSet or DaemonSet. It returns nil when
// the pod's controller is not one of those.
func (r *PodRefresherReconciler) owningWorkload(ctx context.Context, pod *corev1.Pod) (*workloadRef, error) {
	ref := metav1.GetControllerOfNoCopy(pod)
	if ref == nil {
		return nil, nil
	}

	switch ref.Kind {
	case "ReplicaSet":
		rs, err := r.ClientSet.AppsV1().ReplicaSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		if err != nil {
			if errors.IsNotFound(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("get ReplicaSet %s/%s: %w", pod.Namespace, ref.Name, err)
		}
		rsOwner := metav1.GetControllerOfNoCopy(rs)
		if rsOwner == nil || rsOwner.Kind != "Deployment" {
			return nil, nil
		}
		return &workloadRef{kind: "Deployment", namespace: pod.Namespace, name: rsOwner.Name}, nil
	case "StatefulSet", "DaemonSet":
		return &workloadRef{kind: ref.Kind, namespace: pod.Namespace, name: ref.Name}, nil
	default:
		return nil, nil
	}
}

// recreateStandalonePod mimics `kubectl replace --force` for a pod that has no
// controller, so that it comes back with the AppArmor annotations.
func (r *PodRefresherReconciler) recreateStandalonePod(ctx context.Context, pod *corev1.Pod) error {
	log := log.FromContext(ctx)

	log.Info("Deleting single pod " + pod.Name + " in namespace " + pod.Namespace)
	if err := r.Delete(ctx, pod, client.GracePeriodSeconds(0)); err != nil {
		if errors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete pod %s/%s: %w", pod.Namespace, pod.Name, err)
	}

	// clean the pre-populated attributes
	pod.ResourceVersion = ""

	if err := r.Create(ctx, pod); err != nil {
		log.Error(err, "Could not create pod "+pod.Name+" in namespace "+pod.Namespace)
	}
	return nil
}

// restartWorkload triggers a rolling restart of a workload by stamping its pod
// template, as `kubectl rollout restart` does.
//
// Every pod of the workload is reconciled on its own, so the restart must be
// idempotent: if the template was already stamped at or after the pod was
// created, that restart will replace the pod and nothing is done.
func restartWorkload(ctx context.Context, cs kubernetes.Interface, w workloadRef, podCreated time.Time) error {
	log := log.FromContext(ctx)

	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		obj, template, update, err := getWorkload(ctx, cs, w)
		if err != nil {
			return err
		}
		if restartCoversPod(template.Annotations, podCreated) {
			return nil
		}
		if template.Annotations == nil {
			template.Annotations = map[string]string{}
		}
		template.Annotations[common.KubeArmorRestartedAnnotation] = time.Now().Format(time.RFC3339)
		log.Info(fmt.Sprintf("restarting %s %s in namespace %s", w.kind, w.name, w.namespace))
		return update(obj)
	})
	if errors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("restart %s %s/%s: %w", w.kind, w.namespace, w.name, err)
	}
	return nil
}

// getWorkload fetches a workload and returns its pod template and a function
// that writes the modified object back.
func getWorkload(ctx context.Context, cs kubernetes.Interface, w workloadRef) (runtime.Object, *corev1.PodTemplateSpec, func(runtime.Object) error, error) {
	apps := cs.AppsV1()
	switch w.kind {
	case "Deployment":
		obj, err := apps.Deployments(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return nil, nil, nil, err
		}
		return obj, &obj.Spec.Template, func(o runtime.Object) error {
			_, err := apps.Deployments(w.namespace).Update(ctx, o.(*appsv1.Deployment), metav1.UpdateOptions{})
			return err
		}, nil
	case "StatefulSet":
		obj, err := apps.StatefulSets(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return nil, nil, nil, err
		}
		return obj, &obj.Spec.Template, func(o runtime.Object) error {
			_, err := apps.StatefulSets(w.namespace).Update(ctx, o.(*appsv1.StatefulSet), metav1.UpdateOptions{})
			return err
		}, nil
	case "DaemonSet":
		obj, err := apps.DaemonSets(w.namespace).Get(ctx, w.name, metav1.GetOptions{})
		if err != nil {
			return nil, nil, nil, err
		}
		return obj, &obj.Spec.Template, func(o runtime.Object) error {
			_, err := apps.DaemonSets(w.namespace).Update(ctx, o.(*appsv1.DaemonSet), metav1.UpdateOptions{})
			return err
		}, nil
	default:
		return nil, nil, nil, fmt.Errorf("unsupported workload kind %q", w.kind)
	}
}

// restartCoversPod reports whether the restart recorded in the template
// annotations happened at or after the pod was created, i.e. whether the pod
// is already going to be replaced by that rollout.
func restartCoversPod(templateAnnotations map[string]string, podCreated time.Time) bool {
	stamp, ok := templateAnnotations[common.KubeArmorRestartedAnnotation]
	if !ok {
		return false
	}
	restartedAt, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return false
	}
	// RFC3339 and creationTimestamp both have second precision.
	return !restartedAt.Before(podCreated.Truncate(time.Second))
}

func (r *PodRefresherReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Pod{}).
		Complete(r)
}

func requireRestart(pod corev1.Pod, enforcer string) bool {

	if pod.Namespace == "kube-system" {
		return false
	}
	if _, ok := pod.Labels["io.cilium/app"]; ok {
		return false
	}

	if _, ok := pod.Labels["kubearmor-app"]; ok {
		return false
	}

	// !hasApparmorAnnotations && enforcer == "apparmor"
	if common.HandleAppArmor(pod.Annotations) && enforcer == "apparmor" {
		return true
	}

	return false
}
