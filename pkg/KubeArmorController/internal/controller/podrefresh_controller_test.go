// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package controllers

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/common"
	"github.com/kubearmor/KubeArmor/pkg/KubeArmorController/types"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ktesting "k8s.io/client-go/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	apparmorNode = "apparmor-node"
	bpfNode      = "bpf-node"
	inactiveNode = "inactive-node"
)

func testCluster() *types.Cluster {
	return &types.Cluster{
		Nodes: map[string]*types.NodeInfo{
			apparmorNode: {Enforcer: "apparmor", KubeArmorActive: true},
			inactiveNode: {Enforcer: "apparmor", KubeArmorActive: false},
		},
		ClusterLock: &sync.RWMutex{},
	}
}

func newPod(namespace, name, node string, created time.Time, owner *metav1.OwnerReference) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         namespace,
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: corev1.PodSpec{
			NodeName:   node,
			Containers: []corev1.Container{{Name: "app", Image: "nginx"}},
		},
	}
	if owner != nil {
		pod.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return pod
}

func controllerRef(kind, name string) *metav1.OwnerReference {
	isController := true
	return &metav1.OwnerReference{Kind: kind, Name: name, Controller: &isController}
}

func deployment(namespace, name string) (*appsv1.Deployment, *appsv1.ReplicaSet) {
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name:            name + "-rs",
		Namespace:       namespace,
		OwnerReferences: []metav1.OwnerReference{*controllerRef("Deployment", name)},
	}}
	return dep, rs
}

type harness struct {
	reconciler *PodRefresherReconciler
	clientset  *kubefake.Clientset
	pods       client.Client
	podLists   *atomic.Int32
}

func newHarness(t *testing.T, pods []client.Object, workloads ...runtime.Object) *harness {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var lists atomic.Int32
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(pods...).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				lists.Add(1)
				return c.List(ctx, list, opts...)
			},
		}).
		Build()
	cs := kubefake.NewClientset(workloads...)
	return &harness{
		reconciler: &PodRefresherReconciler{
			Client:    c,
			Scheme:    scheme,
			Cluster:   testCluster(),
			ClientSet: cs,
		},
		clientset: cs,
		pods:      c,
		podLists:  &lists,
	}
}

func (h *harness) reconcile(t *testing.T, namespace, name string) {
	t.Helper()
	_, err := h.reconciler.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: k8stypes.NamespacedName{Namespace: namespace, Name: name},
	})
	if err != nil {
		t.Fatalf("Reconcile(%s/%s) returned error: %v", namespace, name, err)
	}
}

// updates returns the "update" actions recorded by the fake clientset for a resource.
func (h *harness) updates(resource string) []ktesting.UpdateAction {
	var out []ktesting.UpdateAction
	for _, a := range h.clientset.Actions() {
		if u, ok := a.(ktesting.UpdateAction); ok && a.GetVerb() == "update" && a.GetResource().Resource == resource {
			out = append(out, u)
		}
	}
	return out
}

func restartedAt(t *testing.T, annotations map[string]string) time.Time {
	t.Helper()
	stamp, ok := annotations[common.KubeArmorRestartedAnnotation]
	if !ok {
		t.Fatalf("template has no %s annotation", common.KubeArmorRestartedAnnotation)
	}
	ts, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t.Fatalf("restart annotation %q is not RFC3339: %v", stamp, err)
	}
	return ts
}

func TestPodRefresherRestartsOwningWorkload(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	dep, rs := deployment("default", "web")
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "default"}}
	ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "default"}}

	tests := []struct {
		name     string
		owner    *metav1.OwnerReference
		resource string
		template func(h *harness) map[string]string
	}{
		{
			name:     "Deployment via ReplicaSet",
			owner:    controllerRef("ReplicaSet", rs.Name),
			resource: "deployments",
			template: func(h *harness) map[string]string {
				d, _ := h.clientset.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
				return d.Spec.Template.Annotations
			},
		},
		{
			name:     "StatefulSet",
			owner:    controllerRef("StatefulSet", sts.Name),
			resource: "statefulsets",
			template: func(h *harness) map[string]string {
				s, _ := h.clientset.AppsV1().StatefulSets("default").Get(context.Background(), "db", metav1.GetOptions{})
				return s.Spec.Template.Annotations
			},
		},
		{
			name:     "DaemonSet",
			owner:    controllerRef("DaemonSet", ds.Name),
			resource: "daemonsets",
			template: func(h *harness) map[string]string {
				d, _ := h.clientset.AppsV1().DaemonSets("default").Get(context.Background(), "agent", metav1.GetOptions{})
				return d.Spec.Template.Annotations
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := newPod("default", "p", apparmorNode, created, tt.owner)
			h := newHarness(t, []client.Object{pod}, dep.DeepCopy(), rs.DeepCopy(), sts.DeepCopy(), ds.DeepCopy())

			h.reconcile(t, "default", "p")

			if got := len(h.updates(tt.resource)); got != 1 {
				t.Fatalf("got %d %s updates, want 1", got, tt.resource)
			}
			if ts := restartedAt(t, tt.template(h)); ts.Before(created) {
				t.Errorf("restart stamp %v is before pod creation %v", ts, created)
			}
		})
	}
}

func TestPodRefresherRestartsWorkloadOncePerRollout(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	dep, rs := deployment("default", "web")
	var pods []client.Object
	for i := range 5 {
		pods = append(pods, newPod("default", fmt.Sprintf("web-%d", i), apparmorNode, created, controllerRef("ReplicaSet", rs.Name)))
	}
	h := newHarness(t, pods, dep, rs)

	for i := range 5 {
		h.reconcile(t, "default", fmt.Sprintf("web-%d", i))
	}

	if got := len(h.updates("deployments")); got != 1 {
		t.Fatalf("got %d Deployment updates for 5 pods of one rollout, want 1", got)
	}
}

func TestPodRefresherRestartsAgainForPodsNewerThanLastRestart(t *testing.T) {
	dep, rs := deployment("default", "web")
	lastRestart := time.Now().Add(-2 * time.Hour)
	dep.Spec.Template.Annotations = map[string]string{
		common.KubeArmorRestartedAnnotation: lastRestart.Format(time.RFC3339),
	}
	pod := newPod("default", "web-0", apparmorNode, lastRestart.Add(time.Hour), controllerRef("ReplicaSet", rs.Name))
	h := newHarness(t, []client.Object{pod}, dep, rs)

	h.reconcile(t, "default", "web-0")

	if got := len(h.updates("deployments")); got != 1 {
		t.Fatalf("got %d Deployment updates, want 1: an earlier restart does not cover a newer pod", got)
	}
}

func TestPodRefresherKeepsSameNamedWorkloadsInDifferentNamespacesApart(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	depA, rsA := deployment("team-a", "web")
	depB, rsB := deployment("team-b", "web")
	pods := []client.Object{
		newPod("team-a", "web-0", apparmorNode, created, controllerRef("ReplicaSet", rsA.Name)),
		newPod("team-b", "web-0", apparmorNode, created, controllerRef("ReplicaSet", rsB.Name)),
	}
	h := newHarness(t, pods, depA, rsA, depB, rsB)

	h.reconcile(t, "team-a", "web-0")
	h.reconcile(t, "team-b", "web-0")

	restarted := map[string]bool{}
	for _, u := range h.updates("deployments") {
		restarted[u.GetNamespace()] = true
	}
	if !restarted["team-a"] || !restarted["team-b"] {
		t.Fatalf("restarted Deployments in namespaces %v, want both team-a and team-b", restarted)
	}
}

func TestPodRefresherHandlesOwnerReferenceWithoutControllerField(t *testing.T) {
	// Controller is optional on OwnerReference; a pod that only has a
	// non-controller owner must not crash the reconciler.
	pod := newPod("default", "owned", apparmorNode, time.Now(), &metav1.OwnerReference{Kind: "ConfigMap", Name: "cfg"})
	h := newHarness(t, []client.Object{pod})

	h.reconcile(t, "default", "owned")

	// With no controller it is a standalone pod, so it is recreated.
	var got corev1.Pod
	if err := h.pods.Get(context.Background(), client.ObjectKeyFromObject(pod), &got); err != nil {
		t.Fatalf("standalone pod was not recreated: %v", err)
	}
}

func TestPodRefresherSkipsPodsThatNeedNoRestart(t *testing.T) {
	dep, rs := deployment("default", "web")
	owner := controllerRef("ReplicaSet", rs.Name)
	annotated := newPod("default", "annotated", apparmorNode, time.Now(), owner)
	annotated.Annotations = map[string]string{"container.apparmor.security.beta.kubernetes.io/app": "localhost/kubearmor-default-web-app"}

	tests := []struct {
		name string
		pod  *corev1.Pod
	}{
		{"bpf node", newPod("default", "p", bpfNode, time.Now(), owner)},
		{"kubearmor inactive on node", newPod("default", "p", inactiveNode, time.Now(), owner)},
		{"not scheduled", newPod("default", "p", "", time.Now(), owner)},
		{"kube-system", newPod("kube-system", "p", apparmorNode, time.Now(), owner)},
		{"already has apparmor annotations", annotated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, []client.Object{tt.pod}, dep.DeepCopy(), rs.DeepCopy())

			h.reconcile(t, tt.pod.Namespace, tt.pod.Name)

			if got := len(h.updates("deployments")); got != 0 {
				t.Fatalf("got %d Deployment updates, want 0", got)
			}
		})
	}
}

func TestPodRefresherIgnoresMissingPod(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile(t, "default", "gone")
}

// TestPodRefresherReconcileIsPodScoped guards against the reconciler scanning
// every pod in the cluster, or sleeping, for a single pod request.
func TestPodRefresherReconcileIsPodScoped(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	var pods []client.Object
	var workloads []runtime.Object
	for i := range 1000 {
		name := fmt.Sprintf("web-%d", i)
		dep, rs := deployment("default", name)
		workloads = append(workloads, dep, rs)
		pods = append(pods, newPod("default", name+"-pod", apparmorNode, created, controllerRef("ReplicaSet", rs.Name)))
	}
	// One standalone pod too, which used to add a 10s sleep to the request.
	pods = append(pods, newPod("default", "single", apparmorNode, created, nil))
	h := newHarness(t, pods, workloads...)

	start := time.Now()
	h.reconcile(t, "default", "web-7-pod")
	h.reconcile(t, "default", "single")
	elapsed := time.Since(start)

	if n := h.podLists.Load(); n != 0 {
		t.Errorf("Reconcile listed pods %d times, want 0", n)
	}
	if got := len(h.updates("deployments")); got != 1 {
		t.Errorf("got %d Deployment updates for one pod request, want 1", got)
	}
	if elapsed > 2*time.Second {
		t.Errorf("two reconciles took %v; the worker must not sleep", elapsed)
	}
}
