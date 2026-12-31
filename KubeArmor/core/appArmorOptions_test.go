// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	efc "github.com/kubearmor/KubeArmor/KubeArmor/enforcer"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	mon "github.com/kubearmor/KubeArmor/KubeArmor/monitor"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
	"golang.org/x/exp/slices"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestAppArmorOptionsForContainer(t *testing.T) {
	privTrue := true
	privFalse := false

	cases := []struct {
		name      string
		container corev1.Container
		want      tp.AppArmorProfileOptions
	}{
		{
			name:      "nil_security_context",
			container: corev1.Container{Name: "app"},
			want:      tp.AppArmorProfileOptions{},
		},
		{
			name: "privileged_false_no_caps",
			container: corev1.Container{
				Name:            "app",
				SecurityContext: &corev1.SecurityContext{Privileged: &privFalse},
			},
			want: tp.AppArmorProfileOptions{},
		},
		{
			name: "drop_all_add_net_bind_service",
			container: corev1.Container{
				Name: "coredns",
				SecurityContext: &corev1.SecurityContext{
					Privileged: &privFalse,
					Capabilities: &corev1.Capabilities{
						Drop: []corev1.Capability{"ALL"},
						Add:  []corev1.Capability{"NET_BIND_SERVICE"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{},
		},
		{
			name: "add_routine_caps_net_raw_chown",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"NET_RAW", "CHOWN", "SETUID"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{},
		},
		{
			name: "add_sys_admin",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Privileged: &privFalse,
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"SYS_ADMIN"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{AllowMount: true},
		},
		{
			name: "add_cap_sys_ptrace_normalized",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"cap_sys_ptrace"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{AllowPtrace: true},
		},
		{
			name: "add_bpf",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"BPF"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{AllowBPF: true},
		},
		{
			name: "add_cap_bpf_normalized",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"CAP_BPF"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{AllowBPF: true},
		},
		{
			name: "add_all_capabilities",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"ALL"},
					},
				},
			},
			want: tp.AppArmorProfileOptions{AllowMount: true, AllowPtrace: true, AllowBPF: true},
		},
		{
			name: "privileged_true",
			container: corev1.Container{
				Name: "app",
				SecurityContext: &corev1.SecurityContext{
					Privileged: &privTrue,
				},
			},
			want: tp.AppArmorProfileOptions{Privileged: true, AllowMount: true, AllowPtrace: true, AllowBPF: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := appArmorOptionsForContainer(tc.container)
			if got != tc.want {
				t.Errorf("appArmorOptionsForContainer() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestHandlePodEvent_AppArmorOptions(t *testing.T) {
	origPolicy := cfg.GlobalCfg.Policy
	origDebug := cfg.GlobalCfg.Debug
	cfg.GlobalCfg.Policy = false
	cfg.GlobalCfg.Debug = false
	defer func() {
		cfg.GlobalCfg.Policy = origPolicy
		cfg.GlobalCfg.Debug = origDebug
	}()

	privTrue := true
	privFalse := false

	makePod := func(name string, sc *corev1.SecurityContext) *corev1.Pod {
		return &corev1.Pod{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{Name: "app", Image: "busybox:1.36", SecurityContext: sc},
				},
			},
		}
	}

	pods := map[string]*corev1.Pod{
		"normal-pod": makePod("normal-pod", nil),
		"netbind-pod": makePod("netbind-pod", &corev1.SecurityContext{
			Privileged: &privFalse,
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
				Add:  []corev1.Capability{"NET_BIND_SERVICE"},
			},
		}),
		"sysadmin-pod": makePod("sysadmin-pod", &corev1.SecurityContext{
			Privileged:   &privFalse,
			Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}},
		}),
		"sysptrace-pod": makePod("sysptrace-pod", &corev1.SecurityContext{
			Privileged:   &privFalse,
			Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_PTRACE"}},
		}),
		"bpf-pod": makePod("bpf-pod", &corev1.SecurityContext{
			Privileged:   &privFalse,
			Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"BPF"}},
		}),
		"capsall-pod": makePod("capsall-pod", &corev1.SecurityContext{
			Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"ALL"}},
		}),
		"privileged-pod": makePod("privileged-pod", &corev1.SecurityContext{
			Privileged: &privTrue,
		}),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if p, ok := pods[parts[len(parts)-1]]; ok {
			_ = json.NewEncoder(w).Encode(p)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig failed: %v", err)
	}
	origClient := K8s.K8sClient
	K8s.K8sClient = cs
	defer func() { K8s.K8sClient = origClient }()

	node := tp.Node{}
	nodeLock := new(sync.RWMutex)
	logger := &fd.Feeder{}

	dm := &KubeArmorDaemon{
		Node:                        node,
		NodeLock:                    nodeLock,
		K8sEnabled:                  true,
		K8sPods:                     []tp.K8sPod{},
		K8sPodsLock:                 &sync.RWMutex{},
		Containers:                  map[string]tp.Container{},
		ContainersLock:              &sync.RWMutex{},
		EndPoints:                   []tp.EndPoint{},
		EndPointsLock:               &sync.RWMutex{},
		OwnerInfo:                   map[string]tp.PodOwner{},
		OwnerInfoLock:               &sync.RWMutex{},
		SecurityPolicies:            []tp.SecurityPolicy{},
		SecurityPoliciesLock:        &sync.RWMutex{},
		HostSecurityPolicies:        []tp.HostSecurityPolicy{},
		HostSecurityPoliciesLock:    &sync.RWMutex{},
		NetworkSecurityPolicies:     []tp.NetworkSecurityPolicy{},
		NetworkSecurityPoliciesLock: &sync.RWMutex{},
		DefaultPostures:             map[string]tp.DefaultPosture{},
		DefaultPosturesLock:         &sync.Mutex{},
		Logger:                      logger,
		SystemMonitor: &mon.SystemMonitor{
			PodLabelsMap:     map[string]string{},
			PodLabelsMapLock: &sync.RWMutex{},
			NsMapLock:        &sync.RWMutex{},
		},
		RuntimeEnforcer: &efc.RuntimeEnforcer{
			EnforcerType: "AppArmor",
		},
	}

	order := []string{"normal-pod", "netbind-pod", "sysadmin-pod", "sysptrace-pod", "bpf-pod", "capsall-pod", "privileged-pod"}
	for _, name := range order {
		dm.handlePodEvent(addEvent, pods[name])
	}

	want := map[string]struct {
		privContainer bool
		opts          tp.AppArmorProfileOptions
	}{
		"normal-pod":     {false, tp.AppArmorProfileOptions{}},
		"netbind-pod":    {false, tp.AppArmorProfileOptions{}},
		"sysadmin-pod":   {false, tp.AppArmorProfileOptions{AllowMount: true}},
		"sysptrace-pod":  {false, tp.AppArmorProfileOptions{AllowPtrace: true}},
		"bpf-pod":        {false, tp.AppArmorProfileOptions{AllowBPF: true}},
		"capsall-pod":    {false, tp.AppArmorProfileOptions{AllowMount: true, AllowPtrace: true, AllowBPF: true}},
		"privileged-pod": {true, tp.AppArmorProfileOptions{Privileged: true, AllowMount: true, AllowPtrace: true, AllowBPF: true}},
	}

	if len(dm.K8sPods) != len(order) {
		t.Fatalf("got %d pods, want %d", len(dm.K8sPods), len(order))
	}

	for _, kp := range dm.K8sPods {
		name := kp.Metadata["podName"]
		exp := want[name]
		profileName := "kubearmor-default-" + name + "-app"

		_, gotPrivContainer := kp.PrivilegedContainers["app"]
		gotOpts := kp.AppArmorProfileOptions[profileName]

		if gotPrivContainer != exp.privContainer {
			t.Errorf("%s: PrivilegedContainers[app] = %v, want %v", name, gotPrivContainer, exp.privContainer)
		}
		if gotOpts != exp.opts {
			t.Errorf("%s: AppArmorProfileOptions[%s] = %+v, want %+v", name, profileName, gotOpts, exp.opts)
		}
	}
}

func TestHasCapabilityBeyondDefault(t *testing.T) {
	sortedDefaults := slices.Clone(defaultCaps)
	slices.Sort(sortedDefaults)

	withExtra := append(slices.Clone(defaultCaps), "CAP_SYS_PTRACE")

	cases := []struct {
		name      string
		permitted []string
		want      bool
	}{
		{name: "nil_permitted", permitted: nil, want: false},
		{name: "empty_permitted", permitted: []string{}, want: false},
		{name: "exact_default_caps", permitted: slices.Clone(defaultCaps), want: false},
		{name: "sorted_default_caps", permitted: sortedDefaults, want: false},
		{name: "single_net_bind_service", permitted: []string{"CAP_NET_BIND_SERVICE"}, want: false},
		{name: "single_chown", permitted: []string{"CAP_CHOWN"}, want: false},
		{name: "extra_cap_bpf_only", permitted: []string{"CAP_BPF"}, want: true},
		{name: "extra_cap_sys_admin_only", permitted: []string{"CAP_SYS_ADMIN"}, want: true},
		{name: "extra_cap_net_admin_only", permitted: []string{"CAP_NET_ADMIN"}, want: true},
		{name: "defaults_plus_sys_ptrace", permitted: withExtra, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasCapabilityBeyondDefault(tc.permitted); got != tc.want {
				t.Errorf("hasCapabilityBeyondDefault(%v) = %v, want %v", tc.permitted, got, tc.want)
			}
		})
	}
}
