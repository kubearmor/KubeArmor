// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package apiobserver

import (
	"testing"

	pb "github.com/kubearmor/api-events-proto/golang"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/filter"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
)

func TestNamespaceFromServiceFQDN(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"nginx-test.api-test.svc.cluster.local", "api-test"},
		{"kubernetes.default.svc.cluster.local", "default"},
		{"10.42.0.1", ""},
		{"example.com", ""},
	}
	for _, tc := range cases {
		if got := namespaceFromServiceFQDN(tc.host); got != tc.want {
			t.Errorf("namespaceFromServiceFQDN(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestShouldDropByNamespace(t *testing.T) {
	blockAO := &APIObserver{
		nsFilterMode:      nsFilterBlocklist,
		blockedNamespaces: []string{"api-test"},
	}
	if !blockAO.shouldDropByNamespace("api-test", "api-test") {
		t.Error("blocklist should drop in-namespace traffic")
	}
	if !blockAO.shouldDropByNamespace("api-test", "other") {
		t.Error("blocklist should drop cross-namespace traffic when source is blocked")
	}
	if !blockAO.shouldDropByNamespace("other", "api-test") {
		t.Error("blocklist should drop cross-namespace traffic when destination is blocked")
	}
	if blockAO.shouldDropByNamespace("other", "other") {
		t.Error("blocklist should allow traffic between unblocked namespaces")
	}

	allowAO := &APIObserver{
		nsFilterMode:      nsFilterAllowlist,
		allowedNamespaces: []string{"api-test"},
	}
	if allowAO.shouldDropByNamespace("api-test", "api-test") {
		t.Error("allowlist should allow in-namespace traffic")
	}
	if allowAO.shouldDropByNamespace("api-test", "") {
		t.Error("allowlist should allow egress from allowed namespace to external IP")
	}
	if !allowAO.shouldDropByNamespace("default", "other") {
		t.Error("allowlist should drop traffic where neither side is allowed")
	}
}

func TestFilterAndEmitDropsHTTP1KubeProbeAndBlockedNamespace(t *testing.T) {
	f := filter.NewFilterer()
	defer f.Stop()

	ao := &APIObserver{
		Logger:            &fd.Feeder{},
		filterer:          f,
		nsFilterMode:      nsFilterBlocklist,
		blockedNamespaces: []string{"blocked-ns"},
		resolvePodFn: func(ip string) (string, string) {
			switch ip {
			case "10.0.0.1":
				return "app-ns", "client"
			case "10.0.0.2":
				return "blocked-ns", "server"
			case "10.0.0.3":
				return "app-ns", "server"
			}
			return "", ""
		},
	}

	// 1. Canonical HTTP/1 "User-Agent: kube-probe/1.30" must be dropped.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "10.0.0.1", Port: 40000},
		Destination: &pb.Workload{Ip: "10.0.0.3", Port: 80},
		Request: &pb.Request{
			Method:  "GET",
			Path:    "/custom",
			Headers: map[string]string{"User-Agent": "kube-probe/1.30"},
		},
		Response: &pb.Response{StatusCode: 200},
		Protocol: "HTTP/1.1",
	}, 1)

	// 2. Cross-namespace request to a blocked namespace must be dropped.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "10.0.0.1", Port: 40001},
		Destination: &pb.Workload{Ip: "10.0.0.2", Port: 80},
		Request: &pb.Request{
			Method:  "GET",
			Path:    "/api/data",
			Headers: map[string]string{"User-Agent": "curl/8.0"},
		},
		Response: &pb.Response{StatusCode: 200},
		Protocol: "HTTP/1.1",
	}, 1)

	// 3. Excluded port (G5b TLS port exclusion) must be dropped in userspace.
	excluded := map[uint16]struct{}{443: {}}
	ao.excludedPorts.Store(&excluded)
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "10.0.0.1", Port: 40005},
		Destination: &pb.Workload{Ip: "10.0.0.3", Port: 443},
		Request: &pb.Request{
			Method:  "GET",
			Path:    "/tls-excluded",
			Headers: map[string]string{"User-Agent": "curl/8.0"},
		},
		Response: &pb.Response{StatusCode: 200},
		Protocol: "HTTP/2",
	}, 1)

	// 4. Normal request between allowed namespaces must pass; repeated request
	//    on the same connection with a different seqID (B9/C2/D6) must also pass,
	//    while duplicate with same seqID must be dropped.
	for _, seq := range []uint64{1, 1, 2} {
		ao.filterAndEmitFromDissector(&pb.APIEvent{
			Source:      &pb.Workload{Ip: "10.0.0.1", Port: 40002},
			Destination: &pb.Workload{Ip: "10.0.0.3", Port: 80},
			Request: &pb.Request{
				Method:  "GET",
				Path:    "/api/ok",
				Headers: map[string]string{"User-Agent": "curl/8.0"},
			},
			Response: &pb.Response{StatusCode: 200},
			Protocol: "HTTP/1.1",
		}, seq)
	}

	ao.eventBufMu.Lock()
	defer ao.eventBufMu.Unlock()
	if len(ao.eventBuf) != 2 {
		t.Fatalf("expected 2 buffered events (seq 1 + seq 2, duplicate seq 1 dropped), got %d", len(ao.eventBuf))
	}
	if ao.eventBuf[0].Request.Path != "/api/ok" || ao.eventBuf[1].Request.Path != "/api/ok" {
		t.Errorf("unexpected buffered event paths: %+v", ao.eventBuf)
	}
}
