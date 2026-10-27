// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package poller

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	kg "github.com/kubearmor/KubeArmor/KubeArmor/log"
)

// pktChunkHdr is the fixed 44-byte Go-side mirror of struct ka_pkt's header
// from packet_sniffer.h (before buf[]). Variable-length perf records contain
// pktChunkHdrSize + chunk.Len bytes.
//
// Layout:
//
//	offset  0: u64 timestamp
//	offset  8: u64 cgroup_id
//	offset 16: u64 id          (monotonic per-CPU packet ID)
//	offset 24: u32 len         (bytes in buf[] for this chunk)
//	offset 28: u32 tot_len     (total uncompressed packet length)
//	offset 32: u32 counter     (remaining bytes)
//	offset 36: u16 num         (chunk sequence number, 0-based)
//	offset 38: u16 last        (1 if final chunk)
//	offset 40: u16 ip_hdr_type (ETH_P_IP or ETH_P_IPV6)
//	offset 42: u8  direction   (PKT_DIR_RECEIVED=0, PKT_DIR_SENT=1)
//	offset 43: u8  _pad
//	offset 44: u8  buf[len]    (up to PKT_PART_LEN=4080 bytes)
const (
	pktChunkBufLen  = 4080
	pktChunkHdrSize = 44 // 3×u64 + 3×u32 + 3×u16 + 2×u8 = 44 bytes
)

type pktChunkHdr struct {
	Timestamp uint64
	CgroupID  uint64
	ID        uint64
	Len       uint32
	TotLen    uint32
	Counter   uint32
	Num       uint16
	Last      uint16
	IPHdrType uint16
	Direction uint8
}

// RawPacket is a fully reassembled network packet delivered to the consumer.
type RawPacket struct {
	Timestamp time.Time
	CgroupID  uint64
	Direction uint8  // PKT_DIR_RECEIVED=0, PKT_DIR_SENT=1
	IPHdrType uint16 // ETH_P_IP=0x0800, ETH_P_IPV6=0x86DD
	Data      []byte // raw IP packet bytes (no ethernet framing)
}

// IsTCPSyn returns true if the TCP SYN flag is set in this packet.
// Used to detect new TCP connections so stream state can be reset on port reuse.
// Reads the TCP flags byte directly from the raw IP packet bytes.
func (p *RawPacket) IsTCPSyn() bool {
	const tcpSYN = 0x02
	data := p.Data
	var tcpStart int
	switch p.IPHdrType {
	case 0x0800: // IPv4
		if len(data) < 20 {
			return false
		}
		tcpStart = int(data[0]&0x0f) * 4 // IHL * 4
	case 0x86DD: // IPv6
		tcpStart = 40 // fixed IPv6 header size
	default:
		return false
	}
	// TCP flags byte is at tcpStart+13.
	if len(data) < tcpStart+14 {
		return false
	}
	return data[tcpStart+13]&tcpSYN != 0
}

// pktBuffer holds partially assembled multi-chunk packets.
type pktBuffer struct {
	id        uint64
	num       uint16
	ipHdrType uint16
	direction uint8
	cgroupID  uint64
	timestamp uint64
	buf       [16 * pktChunkBufLen]byte // 16 * 4080 = 65280 bytes max
	len       uint32
	firstSeen time.Time
}

// pktBufferPool reuses pktBuffer allocations across reassembly cycles.
var pktBufferPool = sync.Pool{
	New: func() interface{} { return &pktBuffer{} },
}

// rawPacketPool reuses RawPacket structs (and their Data backing slices)
// across packet delivery cycles. Workers must call pkt.Release() after
// onPacket returns so the buffer can be reclaimed.
var rawPacketPool = sync.Pool{
	New: func() interface{} { return &RawPacket{Data: make([]byte, 0, 4096)} },
}

// PacketsPoller drains the ka_pkts_buffer perf event array, reassembles
// chunked raw network packets, and delivers complete RawPackets to a
// registered handler.
//
// Key design points:
//   - Per-CPU packet maps avoid lock contention (each CPU has its own
//     in-flight chunk map, matching BPF's per-CPU packet ID space).
//   - Background stale-packet cleanup prevents memory leaks from lost chunks.
//   - Worker pool dispatches packet processing off the polling hot path.
type PacketsPoller struct {
	chunksReader *perf.Reader
	onPacket     func(*RawPacket)

	// Per-CPU in-flight chunk reassembly state.
	pktsMaps   []map[uint64]*pktBuffer
	pktsMapsMu sync.Mutex
	maxCPUs    int

	// Worker pool for heavy-weight packet processing, sharded by flow hash
	// so packets of the same TCP connection stay strictly ordered.
	workerShards []chan *RawPacket
	workerJobs   chan *RawPacket
	workerPool   []chan struct{}

	// Lifecycle.
	stopCleanup chan struct{}
	pollWg      sync.WaitGroup // tracks the poll() goroutine for clean shutdown
	started     atomic.Bool
	reusableRec perf.Record

	// Stats.
	stats PacketsPollerStats
}

// PacketsPollerStats tracks operational counters for diagnostics.
type PacketsPollerStats struct {
	ChunksGot     uint64
	ChunksHandled uint64
	ChunksLost    uint64
	PacketsGot    uint64
	PacketsError  uint64
	WorkerDrops   uint64
}

// NewPacketsPoller creates a PacketsPoller attached to the given perf buffer.
// onPacket is invoked for each complete reassembled packet.
// perfBufferSize controls the per-CPU ring size for the perf reader.
func NewPacketsPoller(perfBuffer *ebpf.Map, onPacket func(*RawPacket), perfBufferSize int) (*PacketsPoller, error) {
	reader, err := perf.NewReader(perfBuffer, perfBufferSize)
	if err != nil {
		return nil, fmt.Errorf("PacketsPoller: perf.NewReader: %w", err)
	}

	maxCPUs := runtime.NumCPU()
	p := &PacketsPoller{
		chunksReader: reader,
		onPacket:     onPacket,
		maxCPUs:      maxCPUs,
		pktsMaps:     make([]map[uint64]*pktBuffer, maxCPUs),
		stopCleanup:  make(chan struct{}),
	}
	for i := 0; i < maxCPUs; i++ {
		p.pktsMaps[i] = make(map[uint64]*pktBuffer)
	}

	// Pre-warm pool to reduce GC pressure during startup burst.
	for i := 0; i < 64; i++ {
		pktBufferPool.Put(&pktBuffer{})
	}

	return p, nil
}

// Start launches the polling and cleanup goroutines. Non-blocking.
func (p *PacketsPoller) Start() {
	if !p.started.CompareAndSwap(false, true) {
		return
	}
	p.startWorkerPool()
	p.pollWg.Add(1)
	go func() {
		defer p.pollWg.Done()
		p.poll()
	}()
	go p.cleanupStale()
}

// Stop shuts down all goroutines and releases resources.
// Shutdown order is critical to avoid "send on closed channel" panics:
//  1. Close chunksReader → unblocks poll(), which returns on perf.ErrClosed
//  2. pollWg.Wait()     → guarantees poll() has exited (no more sends to workerJobs)
//  3. stopWorkerPool()  → safe to close workerJobs now
func (p *PacketsPoller) Stop() error {
	close(p.stopCleanup)
	err := p.chunksReader.Close() // Step 1: unblock poll()
	p.pollWg.Wait()               // Step 2: wait for poll() to fully exit
	p.stopWorkerPool()            // Step 3: now safe to close worker channel
	return err
}

// Stats returns a snapshot of operational counters.
func (p *PacketsPoller) Stats() PacketsPollerStats {
	return PacketsPollerStats{
		ChunksGot:     atomic.LoadUint64(&p.stats.ChunksGot),
		ChunksHandled: atomic.LoadUint64(&p.stats.ChunksHandled),
		ChunksLost:    atomic.LoadUint64(&p.stats.ChunksLost),
		PacketsGot:    atomic.LoadUint64(&p.stats.PacketsGot),
		PacketsError:  atomic.LoadUint64(&p.stats.PacketsError),
		WorkerDrops:   atomic.LoadUint64(&p.stats.WorkerDrops),
	}
}

// startWorkerPool launches sharded workers that call onPacket while keeping
// all packets of a TCP/UDP connection on the same worker goroutine in order.
func (p *PacketsPoller) startWorkerPool() {
	numWorkers := runtime.NumCPU()
	p.workerShards = make([]chan *RawPacket, numWorkers)
	p.workerPool = make([]chan struct{}, numWorkers)
	for i := 0; i < numWorkers; i++ {
		ch := make(chan *RawPacket, 512)
		done := make(chan struct{})
		p.workerShards[i] = ch
		p.workerPool[i] = done
		go func(ch chan *RawPacket, done chan struct{}) {
			defer close(done)
			for pkt := range ch {
				if p.onPacket != nil {
					p.onPacket(pkt)
				}
				// Return packet to pool after the dissector is done with it.
				// The dissector copies any data it retains, so this is safe.
				pkt.Release()
			}
		}(ch, done)
	}
}

// stopWorkerPool drains and closes the worker pool.
func (p *PacketsPoller) stopWorkerPool() {
	for _, ch := range p.workerShards {
		close(ch)
	}
	if p.workerJobs != nil {
		close(p.workerJobs)
	}
	for _, done := range p.workerPool {
		<-done
	}
}

// flowHash computes a symmetric 4-tuple hash so both directions of a connection
// always map to the same worker shard.
func (pkt *RawPacket) flowHash() uint32 {
	data := pkt.Data
	switch pkt.IPHdrType {
	case 0x0800: // IPv4
		if len(data) < 20 {
			return 0
		}
		ihl := int(data[0]&0x0f) * 4
		ipSum := binary.BigEndian.Uint32(data[12:16]) + binary.BigEndian.Uint32(data[16:20])
		var portSum uint32
		if ihl >= 20 && len(data) >= ihl+4 {
			portSum = uint32(binary.BigEndian.Uint16(data[ihl:ihl+2])) +
				uint32(binary.BigEndian.Uint16(data[ihl+2:ihl+4]))
		}
		return ipSum ^ (portSum * 2654435761)
	case 0x86DD: // IPv6
		if len(data) < 44 {
			return 0
		}
		ipSum := binary.BigEndian.Uint32(data[20:24]) + binary.BigEndian.Uint32(data[36:40])
		portSum := uint32(binary.BigEndian.Uint16(data[40:42])) +
			uint32(binary.BigEndian.Uint16(data[42:44]))
		return ipSum ^ (portSum * 2654435761)
	default:
		return 0
	}
}

func (p *PacketsPoller) enqueuePacket(pkt *RawPacket) {
	var ch chan *RawPacket
	if n := len(p.workerShards); n > 0 {
		ch = p.workerShards[pkt.flowHash()%uint32(n)]
	} else {
		ch = p.workerJobs
	}
	select {
	case ch <- pkt:
	default:
		pkt.Release()
		atomic.AddUint64(&p.stats.WorkerDrops, 1)
	}
}

// cleanupStale removes incomplete packets that have been waiting more than
// 30 seconds (indicating lost BPF chunks due to buffer overflow).
func (p *PacketsPoller) cleanupStale() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	const staleThreshold = 30 * time.Second
	for {
		select {
		case <-ticker.C:
			threshold := time.Now().Add(-staleThreshold)
			p.pktsMapsMu.Lock()
			for i := 0; i < p.maxCPUs; i++ {
				for id, buf := range p.pktsMaps[i] {
					if buf.firstSeen.Before(threshold) {
						pktBufferPool.Put(buf)
						delete(p.pktsMaps[i], id)
					}
				}
			}
			p.pktsMapsMu.Unlock()
		case <-p.stopCleanup:
			return
		}
	}
}

// poll is the main polling loop.
func (p *PacketsPoller) poll() {
	// Drain stale records from before startup.
	p.chunksReader.SetDeadline(time.Unix(1, 0))
	var empty perf.Record
	for {
		if err := p.chunksReader.ReadInto(&empty); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			kg.Warnf("PacketsPoller: startup drain read error: %v", err)
			break
		}
	}
	p.chunksReader.SetDeadline(time.Time{})

	for {
		if err := p.chunksReader.ReadInto(&p.reusableRec); err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			kg.Warnf("PacketsPoller: perf read error (continuing): %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}

		if p.reusableRec.LostSamples != 0 {
			atomic.AddUint64(&p.stats.ChunksLost, p.reusableRec.LostSamples)
			// Purge all in-flight state for the affected CPU (chunks are gone).
			cpu := p.reusableRec.CPU
			if cpu >= 0 && cpu < p.maxCPUs {
				p.pktsMapsMu.Lock()
				for _, buf := range p.pktsMaps[cpu] {
					pktBufferPool.Put(buf)
				}
				p.pktsMaps[cpu] = make(map[uint64]*pktBuffer)
				p.pktsMapsMu.Unlock()
			}
			continue
		}
		atomic.AddUint64(&p.stats.ChunksGot, 1)

		if ok, err := p.handleChunk(&p.reusableRec); err != nil {
			atomic.AddUint64(&p.stats.PacketsError, 1)
		} else if ok {
			atomic.AddUint64(&p.stats.ChunksHandled, 1)
		}
	}
}

// handleChunk processes a single variable-length perf record, either
// dispatching a single-chunk packet immediately or accumulating it in the
// per-CPU reassembly map.
func (p *PacketsPoller) handleChunk(rec *perf.Record) (bool, error) {
	data := rec.RawSample
	if len(data) < pktChunkHdrSize {
		return false, fmt.Errorf("chunk too small: %d < %d", len(data), pktChunkHdrSize)
	}

	hdr := pktChunkHdr{
		Timestamp: binary.LittleEndian.Uint64(data[0:8]),
		CgroupID:  binary.LittleEndian.Uint64(data[8:16]),
		ID:        binary.LittleEndian.Uint64(data[16:24]),
		Len:       binary.LittleEndian.Uint32(data[24:28]),
		TotLen:    binary.LittleEndian.Uint32(data[28:32]),
		Counter:   binary.LittleEndian.Uint32(data[32:36]),
		Num:       binary.LittleEndian.Uint16(data[36:38]),
		Last:      binary.LittleEndian.Uint16(data[38:40]),
		IPHdrType: binary.LittleEndian.Uint16(data[40:42]),
		Direction: data[42],
	}

	if hdr.Len == 0 || hdr.Len > pktChunkBufLen || int(hdr.Len) > len(data)-pktChunkHdrSize {
		return false, fmt.Errorf("invalid chunk len %d (available %d)", hdr.Len, len(data)-pktChunkHdrSize)
	}
	payload := data[pktChunkHdrSize : pktChunkHdrSize+int(hdr.Len)]

	p.pktsMapsMu.Lock()
	defer p.pktsMapsMu.Unlock()

	cpu := rec.CPU
	if cpu < 0 || cpu >= p.maxCPUs {
		return false, fmt.Errorf("invalid CPU %d", cpu)
	}
	cpuMap := p.pktsMaps[cpu]

	// Fast path: single-chunk packet (Num=0, Last=1).
	if hdr.Num == 0 && hdr.Last != 0 {
		pkt := p.buildPacket(&hdr, payload)
		p.enqueuePacket(pkt)
		atomic.AddUint64(&p.stats.PacketsGot, 1)
		return true, nil
	}

	// Multi-chunk path: find or create the in-flight buffer.
	buf, ok := cpuMap[hdr.ID]
	if !ok {
		buf = pktBufferPool.Get().(*pktBuffer)
		buf.id = hdr.ID
		buf.num = 0
		buf.len = 0
		buf.ipHdrType = hdr.IPHdrType
		buf.direction = hdr.Direction
		buf.cgroupID = hdr.CgroupID
		buf.timestamp = hdr.Timestamp
		buf.firstSeen = time.Now()
		cpuMap[hdr.ID] = buf
	}

	// Sequence and capacity checks: drop if out-of-order or exceeds buffer.
	if hdr.Num != buf.num || int(buf.len)+len(payload) > len(buf.buf) {
		pktBufferPool.Put(buf)
		delete(cpuMap, hdr.ID)
		return false, nil
	}

	// Append chunk data.
	copy(buf.buf[buf.len:], payload)
	buf.len += hdr.Len
	buf.num++

	if hdr.Last != 0 {
		pkt := p.buildPacket(&hdr, buf.buf[:buf.len])
		p.enqueuePacket(pkt)
		delete(cpuMap, hdr.ID)
		pktBufferPool.Put(buf)
		atomic.AddUint64(&p.stats.PacketsGot, 1)
	}
	return true, nil
}

// buildPacket constructs a RawPacket from chunk metadata and raw IP bytes.
// It acquires a RawPacket from rawPacketPool, reusing the Data backing slice
// where possible. The caller must call pkt.Release() when done.
func (p *PacketsPoller) buildPacket(hdr *pktChunkHdr, data []byte) *RawPacket {
	var ts time.Time
	if hdr.Timestamp != 0 {
		ts = time.Unix(0, int64(hdr.Timestamp))
	} else {
		ts = time.Now()
	}

	pkt := rawPacketPool.Get().(*RawPacket)
	// Grow the backing slice only when the current capacity is insufficient.
	if cap(pkt.Data) < len(data) {
		pkt.Data = make([]byte, len(data))
	} else {
		pkt.Data = pkt.Data[:len(data)]
	}
	copy(pkt.Data, data)
	pkt.Timestamp = ts
	pkt.CgroupID = hdr.CgroupID
	pkt.Direction = hdr.Direction
	pkt.IPHdrType = hdr.IPHdrType
	return pkt
}

// Release returns the RawPacket to the pool for reuse.
// Must be called by the consumer after the packet Data is no longer needed.
func (p *RawPacket) Release() {
	rawPacketPool.Put(p)
}
