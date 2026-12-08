// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package dissector

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/accuknox/SentryFlow/protobuf/golang"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/events"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
)

func newTestDissector(emitted *[]*pb.APIEvent) *Dissector {
	return &Dissector{
		cfg:       DefaultConfig(),
		log:       &fd.Feeder{},
		svcFn:     func(string) string { return "" },
		h1streams: make(map[connKey]*h1Stream),
		h2conns:   make(map[connKey]*h2Conn),
		handler: func(evt *pb.APIEvent) {
			*emitted = append(*emitted, evt)
		},
	}
}

func TestIsHTTPRequestIncludesDELETE(t *testing.T) {
	cases := []struct {
		payload string
		want    bool
	}{
		{"GET /x HTTP/1.1\r\n\r\n", true},
		{"POST /x HTTP/1.1\r\n\r\n", true},
		{"PUT /x HTTP/1.1\r\n\r\n", true},
		{"DELETE /x HTTP/1.1\r\n\r\n", true},
		{"PATCH /x HTTP/1.1\r\n\r\n", true},
		{"HEAD /x HTTP/1.1\r\n\r\n", true},
		{"OPTIONS /x HTTP/1.1\r\n\r\n", true},
		{"HTTP/1.1 200 OK\r\n\r\n", false},
		{"not-http", false},
	}
	for _, tc := range cases {
		if got := isHTTPRequest([]byte(tc.payload)); got != tc.want {
			t.Errorf("isHTTPRequest(%q) = %v, want %v", tc.payload, got, tc.want)
		}
	}
}

func TestHTTP1Proto10LatencyAndTruncatedBodies(t *testing.T) {
	var emitted []*pb.APIEvent
	d := newTestDissector(&emitted)

	t0 := time.Unix(1700000000, 0)
	t1 := t0.Add(250 * time.Millisecond)

	// 1. HTTP/1.0 request answered with HTTP/1.1 by an RFC-compliant server (e.g. nginx).
	reqInfo := streamInfo{
		srcIP: "10.0.0.1", dstIP: "10.0.0.2",
		srcPort: 50000, dstPort: 80,
		isRequest: true, timestamp: t0,
	}
	respInfo := streamInfo{
		srcIP: "10.0.0.1", dstIP: "10.0.0.2",
		srcPort: 50000, dstPort: 80,
		isRequest: false, timestamp: t1,
	}
	d.handleHTTP1(reqInfo, []byte("GET /legacy HTTP/1.0\r\nHost: svc\r\n\r\n"))
	d.handleHTTP1(respInfo, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))

	if len(emitted) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitted))
	}
	if emitted[0].Protocol != "HTTP/1.0" {
		t.Errorf("Protocol = %q, want HTTP/1.0", emitted[0].Protocol)
	}
	if emitted[0].LatencyMs != 250 {
		t.Errorf("LatencyMs = %d, want 250", emitted[0].LatencyMs)
	}

	// 2. Partial chunked response & truncated large request body retain partial bytes
	//    and preserve Transfer-Encoding header.
	emitted = nil
	partialReqBody := strings.Repeat("A", 1000)
	d.handleHTTP1(reqInfo, []byte("POST /upload HTTP/1.1\r\nHost: svc\r\nContent-Length: 50000\r\n\r\n"+partialReqBody))
	d.handleHTTP1(respInfo, []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n"))

	if len(emitted) != 1 {
		t.Fatalf("expected 1 event for truncated bodies, got %d", len(emitted))
	}
	if emitted[0].Request.Body != partialReqBody {
		t.Errorf("expected partial request body of len %d, got len %d", len(partialReqBody), len(emitted[0].Request.Body))
	}
	if emitted[0].Response.Body != "helloworld" {
		t.Errorf("Response.Body = %q, want %q", emitted[0].Response.Body, "helloworld")
	}
	if te := emitted[0].Response.Headers["Transfer-Encoding"]; te != "chunked" {
		t.Errorf("Response.Headers[Transfer-Encoding] = %q, want chunked", te)
	}
}

func TestHandleTLSChunkNormalizesServerSideDirection(t *testing.T) {
	var emitted []*pb.APIEvent
	d := newTestDissector(&emitted)

	serverIP := binary.LittleEndian.Uint32(net.ParseIP("10.0.0.2").To4())
	clientIP := binary.LittleEndian.Uint32(net.ParseIP("10.0.0.1").To4())

	// Server-side capture (Flags does NOT have TlsFlagIsClient):
	// struct sock puts local (server:443) in Src and remote (client:51000) in Dst.
	reqChunk := &events.TlsChunkEvent{
		Timestamp: uint64(1000 * time.Millisecond),
		Family:    2,
		SrcIP4:    serverIP,
		DstIP4:    clientIP,
		SrcPort:   443,
		DstPort:   51000,
		Flags:     events.TlsFlagIsRead, // server read = request
		Data:      []byte("DELETE /item/1 HTTP/1.1\r\nHost: api.svc\r\n\r\n"),
	}
	respChunk := &events.TlsChunkEvent{
		Timestamp: uint64(1042 * time.Millisecond),
		Family:    2,
		SrcIP4:    serverIP,
		DstIP4:    clientIP,
		SrcPort:   443,
		DstPort:   51000,
		Flags:     0, // server write = response
		Data:      []byte("HTTP/1.1 204 No Content\r\n\r\n"),
	}

	d.HandleTlsChunk(reqChunk)
	d.HandleTlsChunk(respChunk)

	if len(emitted) != 1 {
		t.Fatalf("expected 1 TLS HTTP/1 event, got %d", len(emitted))
	}
	evt := emitted[0]
	if evt.Source.Ip != "10.0.0.1" || evt.Source.Port != 51000 {
		t.Errorf("Source = %s:%d, want client 10.0.0.1:51000", evt.Source.Ip, evt.Source.Port)
	}
	if evt.Destination.Ip != "10.0.0.2" || evt.Destination.Port != 443 {
		t.Errorf("Destination = %s:%d, want server 10.0.0.2:443", evt.Destination.Ip, evt.Destination.Port)
	}
	if evt.Request.Method != "DELETE" {
		t.Errorf("Method = %q, want DELETE", evt.Request.Method)
	}
	if evt.LatencyMs != 42 {
		t.Errorf("LatencyMs = %d, want 42", evt.LatencyMs)
	}
}
