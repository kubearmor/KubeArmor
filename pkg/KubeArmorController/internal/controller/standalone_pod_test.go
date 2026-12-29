// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/types"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestStandalonePodForCreate(t *testing.T) {
	now := metav1.NewTime(time.Now())
	grace := int64(30)
	controller := false
	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "web", GenerateName: "web-", Namespace: "default",
			Labels: map[string]string{"app": "web"}, Annotations: map[string]string{"kubearmor-policy": "enabled"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "settings", UID: "owner", Controller: &controller}},
			Finalizers:      []string{"example.com/cleanup"},
			UID:             "old-pod", ResourceVersion: "123", Generation: 7, CreationTimestamp: now,
			DeletionTimestamp: &now, DeletionGracePeriodSeconds: &grace,
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubelet", Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "v1", Time: &now}},
		},
		Spec:   corev1.PodSpec{NodeName: "node1", Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.1"},
	}
	before := pod.DeepCopy()
	got := standalonePodForCreate(pod)
	if got.UID != "" || got.ResourceVersion != "" || got.Generation != 0 || !got.CreationTimestamp.IsZero() ||
		got.DeletionTimestamp != nil || got.DeletionGracePeriodSeconds != nil || got.ManagedFields != nil {
		t.Errorf("create request retained server metadata: %+v", got.ObjectMeta)
	}
	if !reflect.DeepEqual(got.Status, corev1.PodStatus{}) {
		t.Errorf("create request retained pod status: %+v", got.Status)
	}
	if got.Name != pod.Name || got.GenerateName != pod.GenerateName || got.Namespace != pod.Namespace ||
		!reflect.DeepEqual(got.Labels, pod.Labels) || !reflect.DeepEqual(got.Annotations, pod.Annotations) ||
		!reflect.DeepEqual(got.OwnerReferences, pod.OwnerReferences) || !reflect.DeepEqual(got.Finalizers, pod.Finalizers) ||
		!reflect.DeepEqual(got.Spec, pod.Spec) {
		t.Fatalf("create request lost desired pod state: %+v", got)
	}
	got.Labels["app"] = "changed"
	got.Annotations["kubearmor-policy"] = "disabled"
	got.Finalizers[0] = "changed"
	*got.OwnerReferences[0].Controller = true
	got.Spec.Containers[0].Image = "changed"
	if !reflect.DeepEqual(pod, before) {
		t.Error("creating or mutating the replacement changed the original pod")
	}

	t.Run("nil optional metadata stays nil", func(t *testing.T) {
		got := standalonePodForCreate(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "minimal"}})
		if got.Labels != nil || got.Annotations != nil || got.OwnerReferences != nil || got.Finalizers != nil {
			t.Errorf("unexpected metadata allocated: %+v", got.ObjectMeta)
		}
	})
}

func TestPodRefresherStandaloneCreateUsesCleanMetadata(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "web", Namespace: "default", UID: "old-pod", ResourceVersion: "123",
			Generation: 1, CreationTimestamp: metav1.Now(),
			ManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: "kubelet", Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "v1",
				FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:status":{}}`)},
			}},
			Labels: map[string]string{"app": "web"}, Annotations: map[string]string{"kubearmor-policy": "enabled"},
		},
		Spec:   corev1.PodSpec{NodeName: "node1", Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	var created *corev1.Pod
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			created = obj.(*corev1.Pod).DeepCopy()
			return nil
		},
	}).Build()
	r := &PodRefresherReconciler{
		Client: c, Scheme: scheme,
		Cluster: &types.Cluster{
			ClusterLock: &sync.RWMutex{},
			Nodes:       map[string]*types.NodeInfo{"node1": {KubeArmorActive: true, Enforcer: "apparmor"}},
		},
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: k8stypes.NamespacedName{Namespace: pod.Namespace, Name: pod.Name}}); err != nil {
		t.Fatal(err)
	}
	if created == nil {
		t.Fatal("standalone pod was not recreated")
	}
	if created.UID != "" || created.ResourceVersion != "" || created.Generation != 0 ||
		!created.CreationTimestamp.IsZero() || created.ManagedFields != nil || !reflect.DeepEqual(created.Status, corev1.PodStatus{}) {
		t.Errorf("reconciler sent server state in create request: %+v", created)
	}
	if created.Name != pod.Name || created.Namespace != pod.Namespace || !reflect.DeepEqual(created.Spec, pod.Spec) ||
		!reflect.DeepEqual(created.Labels, pod.Labels) || !reflect.DeepEqual(created.Annotations, pod.Annotations) {
		t.Errorf("reconciler did not preserve desired pod state: %+v", created)
	}
}
