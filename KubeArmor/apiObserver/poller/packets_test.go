// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package poller

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/perf"
)

func buildTestPktChunk(id uint64, cgroupID uint64, num, last, ipHdrType uint16, dir uint8, payload []byte) []byte {
	buf := make([]byte, pktChunkHdrSize+len(payload))
	binary.LittleEndian.PutUint64(buf[0:8], 123456789)
	binary.LittleEndian.PutUint64(buf[8:16], cgroupID)
	binary.LittleEndian.PutUint64(buf[16:24], id)
	binary.LittleEndian.PutUint32(buf[24:28], uint32(len(payload)))
	binary.LittleEndian.PutUint32(buf[28:32], uint32(len(payload)))
	binary.LittleEndian.PutUint32(buf[32:36], 0)
	binary.LittleEndian.PutUint16(buf[36:38], num)
	binary.LittleEndian.PutUint16(buf[38:40], last)
	binary.LittleEndian.PutUint16(buf[40:42], ipHdrType)
	buf[42] = dir
	copy(buf[pktChunkHdrSize:], payload)
	return buf
}

func TestPacketsPollerHandleChunkVariableLength(t *testing.T) {
	p := &PacketsPoller{
		maxCPUs:    2,
		pktsMaps:   []map[uint64]*pktBuffer{{}, {}},
		workerJobs: make(chan *RawPacket, 4),
	}

	// Single-chunk variable-length packet (44 + 20 = 64 bytes, much smaller than 4128).
	singlePayload := []byte("0123456789abcdefghij")
	raw1 := buildTestPktChunk(1, 99, 0, 1, 0x0800, 1, singlePayload)
	if ok, err := p.handleChunk(&perf.Record{CPU: 0, RawSample: raw1}); err != nil || !ok {
		t.Fatalf("single-chunk handleChunk = (%v, %v), want (true, nil)", ok, err)
	}

	if len(p.workerJobs) != 1 {
		t.Fatalf("expected 1 queued packet, got %d", len(p.workerJobs))
	}
	pkt1 := <-p.workerJobs
	if !bytes.Equal(pkt1.Data, singlePayload) || pkt1.CgroupID != 99 || pkt1.IPHdrType != 0x0800 || pkt1.Direction != 1 {
		t.Fatalf("unexpected single-chunk packet: %+v", pkt1)
	}
	pkt1.Release()

	// Two-chunk reassembly.
	part0 := bytes.Repeat([]byte("A"), 64)
	part1 := bytes.Repeat([]byte("B"), 32)
	if _, err := p.handleChunk(&perf.Record{CPU: 1, RawSample: buildTestPktChunk(2, 77, 0, 0, 0x86DD, 0, part0)}); err != nil {
		t.Fatalf("chunk 0 handleChunk failed: %v", err)
	}
	if len(p.workerJobs) != 0 {
		t.Fatalf("expected 0 queued packets after first chunk, got %d", len(p.workerJobs))
	}
	if ok, err := p.handleChunk(&perf.Record{CPU: 1, RawSample: buildTestPktChunk(2, 77, 1, 1, 0x86DD, 0, part1)}); err != nil || !ok {
		t.Fatalf("chunk 1 handleChunk = (%v, %v), want (true, nil)", ok, err)
	}
	if len(p.workerJobs) != 1 {
		t.Fatalf("expected 1 queued packet after final chunk, got %d", len(p.workerJobs))
	}
	pkt2 := <-p.workerJobs
	want2 := append(append([]byte{}, part0...), part1...)
	if !bytes.Equal(pkt2.Data, want2) || pkt2.CgroupID != 77 || pkt2.IPHdrType != 0x86DD {
		t.Fatalf("unexpected multi-chunk packet: len=%d cgroup=%d ipHdr=0x%x", len(pkt2.Data), pkt2.CgroupID, pkt2.IPHdrType)
	}
	pkt2.Release()

	// Truncated / malformed samples should return errors and not panic.
	if _, err := p.handleChunk(&perf.Record{CPU: 0, RawSample: make([]byte, 10)}); err == nil {
		t.Fatal("expected error for truncated packet chunk, got nil")
	}
	badLen := buildTestPktChunk(3, 1, 0, 1, 0x0800, 0, []byte("short"))
	binary.LittleEndian.PutUint32(badLen[24:28], 500) // claims 500 bytes when only 5 exist
	if _, err := p.handleChunk(&perf.Record{CPU: 0, RawSample: badLen}); err == nil {
		t.Fatal("expected error for out-of-bounds chunk len, got nil")
	}
}
