// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package dissector

import (
	"encoding/binary"
	"testing"
	"time"

	pb "github.com/kubearmor/api-events-proto/golang"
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
		dnsPending: make(map[dnsKey]dnsPendingEntry),
		handler: func(evt *pb.APIEvent, _ uint64) {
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
	d.flushExpiredDNS(0)
	if len(emitted) != 0 {
		t.Fatalf("expected 0 events for malformed DNS packet, got %d", len(emitted))
	}

	// Valid DNS query for "a.b" with no response is flushed as query-only on timeout.
	valid := make([]byte, 12)
	binary.BigEndian.PutUint16(valid[0:2], 0x1234)       // txID
	binary.BigEndian.PutUint16(valid[4:6], 1)            // qdcount=1
	valid = append(valid, 1, 'a', 1, 'b', 0, 0, 1, 0, 1) // QNAME=a.b, QTYPE=A, QCLASS=IN
	d.processDNS(info, valid)
	if len(emitted) != 0 {
		t.Fatalf("expected 0 immediate events before response/timeout, got %d", len(emitted))
	}
	d.flushExpiredDNS(0)
	if len(emitted) != 1 {
		t.Fatalf("expected 1 flushed query event, got %d", len(emitted))
	}
	if emitted[0].DnsRequest == nil || emitted[0].DnsRequest.QueryName != "a.b" || emitted[0].DnsRequest.QueryType != "A" {
		t.Fatalf("unexpected DNS request event: %+v", emitted[0].DnsRequest)
	}
}

func TestProcessDNSCorrelationAndParallelQueries(t *testing.T) {
	var emitted []*pb.APIEvent
	var seqs []uint64
	d := &Dissector{
		dnsPending: make(map[dnsKey]dnsPendingEntry),
		handler: func(evt *pb.APIEvent, seqID uint64) {
			emitted = append(emitted, evt)
			seqs = append(seqs, seqID)
		},
	}

	t0 := time.Unix(1700000000, 0)
	t1 := t0.Add(15 * time.Millisecond)

	qInfo := streamInfo{srcIP: "10.0.0.1", dstIP: "10.96.0.10", srcPort: 53001, dstPort: 53, proto: 17, timestamp: t0}
	rInfo := streamInfo{srcIP: "10.96.0.10", dstIP: "10.0.0.1", srcPort: 53, dstPort: 53001, proto: 17, timestamp: t1}

	// Parallel A (txID=0x0001) and AAAA (txID=0x0002) from same UDP socket (F1 + F5).
	qA := make([]byte, 12)
	binary.BigEndian.PutUint16(qA[0:2], 0x0001)
	binary.BigEndian.PutUint16(qA[4:6], 1)
	qA = append(qA, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)

	qAAAA := make([]byte, 12)
	binary.BigEndian.PutUint16(qAAAA[0:2], 0x0002)
	binary.BigEndian.PutUint16(qAAAA[4:6], 1)
	qAAAA = append(qAAAA, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1)

	d.processDNS(qInfo, qA)
	d.processDNS(qInfo, qAAAA)

	// Response for A with 1 answer (93.184.216.34)
	rA := make([]byte, 12)
	binary.BigEndian.PutUint16(rA[0:2], 0x0001)
	binary.BigEndian.PutUint16(rA[2:4], 0x8180) // QR=1, RCODE=0 (NoError)
	binary.BigEndian.PutUint16(rA[4:6], 1)      // qdcount=1
	binary.BigEndian.PutUint16(rA[6:8], 1)      // ancount=1
	rA = append(rA, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	// Answer RR: pointer 0xC00C, type A (1), class IN (1), TTL 60, rdlen 4, IP 93.184.216.34
	rA = append(rA, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)

	// Response for AAAA with NXDOMAIN (rcode=3) (F3)
	rAAAA := make([]byte, 12)
	binary.BigEndian.PutUint16(rAAAA[0:2], 0x0002)
	binary.BigEndian.PutUint16(rAAAA[2:4], 0x8183) // QR=1, RCODE=3 (NXDomain)
	binary.BigEndian.PutUint16(rAAAA[4:6], 1)
	rAAAA = append(rAAAA, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1)

	d.processDNS(rInfo, rA)
	d.processDNS(rInfo, rAAAA)

	if len(emitted) != 2 {
		t.Fatalf("expected 2 correlated DNS events, got %d", len(emitted))
	}
	if emitted[0].DnsRequest.QueryType != "A" || emitted[0].DnsResponse.Rcode != 0 || len(emitted[0].DnsResponse.ResolvedIps) != 1 || emitted[0].DnsResponse.ResolvedIps[0] != "93.184.216.34" || emitted[0].LatencyMs != 15 || seqs[0] != 1 {
		t.Errorf("unexpected A event: %+v seq=%d", emitted[0], seqs[0])
	}
	if emitted[1].DnsRequest.QueryType != "AAAA" || emitted[1].DnsResponse.Rcode != 3 || emitted[1].DnsResponse.RcodeName != "NXDomain" || seqs[1] != 2 {
		t.Errorf("unexpected AAAA NXDomain event: %+v seq=%d", emitted[1], seqs[1])
	}
}
