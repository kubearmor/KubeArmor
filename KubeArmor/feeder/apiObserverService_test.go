// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package feeder

import (
	"context"
	"sync/atomic"
	"testing"

	pb "github.com/kubearmor/api-events-proto/golang"
)

func TestProtocolMatches(t *testing.T) {
	cases := []struct {
		filter string
		event  string
		want   bool
	}{
		{"HTTP/1.1", "HTTP/1.1", true},
		{"HTTP", "HTTP/1.1", true},
		{"HTTP", "HTTP/1.0", true},
		{"HTTP", "HTTP/2", true},
		{"http", "HTTP/2", true},
		{"gRPC", "gRPC", true},
		{"grpc", "gRPC", true},
		{"DNS", "DNS/UDP", true},
		{"DNS", "DNS/TCP", true},
		{"HTTP", "gRPC", false},
		{"HTTP", "DNS/UDP", false},
		{"HTTP/1", "HTTP/1.1", false},
	}
	for _, tc := range cases {
		if got := protocolMatches(tc.filter, tc.event); got != tc.want {
			t.Errorf("protocolMatches(%q, %q) = %v, want %v", tc.filter, tc.event, got, tc.want)
		}
	}
}

func TestGetAPIMetrics(t *testing.T) {
	var running atomic.Bool
	running.Store(true)
	svc := NewAPIObserverService(&running)

	svc.PublishEvent(&pb.APIEvent{
		Protocol:  "HTTP/1.1",
		LatencyMs: 10,
		Request:   &pb.Request{Method: "GET", Path: "/items"},
		Response:  &pb.Response{StatusCode: 200},
	})
	svc.PublishEvent(&pb.APIEvent{
		Protocol:  "HTTP/1.1",
		LatencyMs: 50,
		Request:   &pb.Request{Method: "GET", Path: "/items"},
		Response:  &pb.Response{StatusCode: 500},
	})
	svc.PublishEvent(&pb.APIEvent{
		Protocol:  "gRPC",
		LatencyMs: 20,
		Request:   &pb.Request{Method: "POST", Path: "/hello.HelloService/SayHello"},
		Response:  &pb.Response{StatusCode: 200, GrpcStatusCode: 0},
	})

	m, err := svc.GetAPIMetrics(context.Background(), &pb.MetricsRequest{})
	if err != nil {
		t.Fatalf("GetAPIMetrics returned error: %v", err)
	}
	if m.TotalEvents != 3 {
		t.Errorf("TotalEvents = %d, want 3", m.TotalEvents)
	}
	if m.EventsByProtocol["HTTP/1.1"] != 2 || m.EventsByProtocol["gRPC"] != 1 {
		t.Errorf("unexpected EventsByProtocol: %+v", m.EventsByProtocol)
	}
	if m.EventsByStatus["2xx"] != 2 || m.EventsByStatus["5xx"] != 1 {
		t.Errorf("unexpected EventsByStatus: %+v", m.EventsByStatus)
	}
	if len(m.TopEndpoints) != 2 || m.TopEndpoints[0].Path != "/items" || m.TopEndpoints[0].RequestCount != 2 {
		t.Errorf("unexpected TopEndpoints: %+v", m.TopEndpoints)
	}
	if m.TopEndpoints[0].AvgLatencyMs != 30 {
		t.Errorf("AvgLatencyMs = %v, want 30", m.TopEndpoints[0].AvgLatencyMs)
	}
	if m.ErrorRate < 0.33 || m.ErrorRate > 0.34 {
		t.Errorf("ErrorRate = %v, want ~0.333", m.ErrorRate)
	}
}

func TestAPIObserverServiceDisabledReturnsUnavailable(t *testing.T) {
	var running atomic.Bool
	running.Store(true)
	svc := NewAPIObserverService(&running)
	svc.SetEnabled(false)

	if _, err := svc.GetAPIMetrics(context.Background(), &pb.MetricsRequest{}); err == nil {
		t.Fatal("expected error from GetAPIMetrics when disabled, got nil")
	}
	if err := svc.GetAPIEvents(&pb.APIEventFilter{}, nil); err == nil {
		t.Fatal("expected error from GetAPIEvents when disabled, got nil")
	}
}
