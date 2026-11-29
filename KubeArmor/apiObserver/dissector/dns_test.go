// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package dissector

import (
	"encoding/binary"
	"testing"

	pb "github.com/accuknox/SentryFlow/protobuf/golang"
)

func TestParseDNSName(t *testing.T) {
	t.Run("valid domain", func(t *testing.T) {
		msg := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
		name, next, err := parseDNSName(msg, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "example.com" || next != len(msg) {
			t.Fatalf("got (%q, %d), want (%q, %d)", name, next, "example.com", len(msg))
		}
	})

	t.Run("truncated label", func(t *testing.T) {
		msg := []byte{10, 'a', 'b', 'c'}
		if _, _, err := parseDNSName(msg, 0); err == nil {
			t.Fatal("expected error for truncated DNS label, got nil")
		}
	})

	t.Run("truncated compression pointer", func(t *testing.T) {
		msg := []byte{0xC0}
		if _, _, err := parseDNSName(msg, 0); err == nil {
			t.Fatal("expected error for truncated compression pointer, got nil")
		}
	})

	t.Run("compression pointer loop", func(t *testing.T) {
		// Pointer at offset 0 pointing back to offset 0.
		msg := []byte{0xC0, 0x00}
		if _, _, err := parseDNSName(msg, 0); err == nil {
			t.Fatal("expected error for DNS compression pointer loop, got nil")
		}
	})

	t.Run("out of bounds offset", func(t *testing.T) {
		if _, _, err := parseDNSName([]byte{0}, 5); err == nil {
			t.Fatal("expected error for out-of-bounds offset, got nil")
		}
	})
}

func TestProcessDNSRejectsMalformed(t *testing.T) {
	var emitted []*pb.APIEvent
	d := &Dissector{
		handler: func(evt *pb.APIEvent) {
			emitted = append(emitted, evt)
		},
	}

	info := streamInfo{
		srcIP:   "10.0.0.1",
		dstIP:   "10.96.0.10",
		srcPort: 53000,
		dstPort: 53,
		proto:   17,
	}

	// Malformed DNS query: 12-byte header with qdcount=1, followed by pointer loop.
	malformed := make([]byte, 12+2+4)
	binary.BigEndian.PutUint16(malformed[4:6], 1) // qdcount=1
	malformed[12] = 0xC0
	malformed[13] = 0x0C // points to itself
	d.processDNS(info, malformed)
	if len(emitted) != 0 {
		t.Fatalf("expected 0 events for malformed DNS packet, got %d", len(emitted))
	}

	// Valid DNS query for "a.b".
	valid := make([]byte, 12)
	binary.BigEndian.PutUint16(valid[4:6], 1)            // qdcount=1
	valid = append(valid, 1, 'a', 1, 'b', 0, 0, 1, 0, 1) // QNAME=a.b, QTYPE=A, QCLASS=IN
	d.processDNS(info, valid)
	if len(emitted) != 1 {
		t.Fatalf("expected 1 event for valid DNS query, got %d", len(emitted))
	}
	if emitted[0].DnsRequest == nil || emitted[0].DnsRequest.QueryName != "a.b" || emitted[0].DnsRequest.QueryType != "A" {
		t.Fatalf("unexpected DNS request event: %+v", emitted[0].DnsRequest)
	}
}
