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

func TestVMModeHostEnrichmentAndFiltering(t *testing.T) {
	f := filter.NewFilterer()
	defer f.Stop()
	f.SetObserveLoopback(true)

	ao := &APIObserver{
		Logger:     &fd.Feeder{},
		nodeName:   "ubuntu-vm-01",
		k8sEnabled: false,
		filterer:   f,
		resolvePodFn: func(ip string) (string, string) {
			switch ip {
			case "192.168.56.10", "127.0.0.1":
				return "host", "ubuntu-vm-01"
			case "172.17.0.2":
				return "ubuntu-vm-01", "nginx-container"
			}
			return "", ""
		},
	}

	// 1. VM host process calling external API gets enriched as host/ubuntu-vm-01.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "192.168.56.10", Port: 51000},
		Destination: &pb.Workload{Ip: "93.184.216.34", Port: 443},
		Request:     &pb.Request{Method: "GET", Path: "/api/v1/items"},
		Response:    &pb.Response{StatusCode: 200},
		Protocol:    "HTTP/1.1",
	}, 1)

	// 2. Loopback traffic passes when observeLoopback=true.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "127.0.0.1", Port: 52000},
		Destination: &pb.Workload{Ip: "127.0.0.1", Port: 8080},
		Request:     &pb.Request{Method: "POST", Path: "/local"},
		Response:    &pb.Response{StatusCode: 201},
		Protocol:    "HTTP/1.1",
	}, 1)

	// 3. Un-orchestrated Docker container traffic gets enriched with container name.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "192.168.56.10", Port: 53000},
		Destination: &pb.Workload{Ip: "172.17.0.2", Port: 80},
		Request:     &pb.Request{Method: "GET", Path: "/container"},
		Response:    &pb.Response{StatusCode: 200},
		Protocol:    "HTTP/1.1",
	}, 1)

	// 4. KubeArmor's own gRPC APIObserverService must be dropped in VM mode.
	ao.filterAndEmitFromDissector(&pb.APIEvent{
		Source:      &pb.Workload{Ip: "192.168.56.1", Port: 54000},
		Destination: &pb.Workload{Ip: "192.168.56.10", Port: 32767},
		Request: &pb.Request{
			Method:      "POST",
			Path:        "/protobuf.APIObserverService/GetAPIMetrics",
			GrpcService: "protobuf.APIObserverService",
			GrpcMethod:  "GetAPIMetrics",
		},
		Response: &pb.Response{StatusCode: 200},
		Protocol: "gRPC",
	}, 1)

	ao.eventBufMu.Lock()
	defer ao.eventBufMu.Unlock()
	if len(ao.eventBuf) != 3 {
		t.Fatalf("expected 3 buffered VM events, got %d", len(ao.eventBuf))
	}
	if ao.eventBuf[0].Source.Namespace != "host" || ao.eventBuf[0].Source.Name != "ubuntu-vm-01" {
		t.Errorf("expected host/ubuntu-vm-01 source enrichment, got %s/%s", ao.eventBuf[0].Source.Namespace, ao.eventBuf[0].Source.Name)
	}
	if ao.eventBuf[1].Request.Path != "/local" {
		t.Errorf("expected loopback event /local, got %q", ao.eventBuf[1].Request.Path)
	}
	if ao.eventBuf[2].Destination.Name != "nginx-container" {
		t.Errorf("expected un-orchestrated container name nginx-container, got %q", ao.eventBuf[2].Destination.Name)
	}
}
