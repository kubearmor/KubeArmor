// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package dissector

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/kubearmor/api-events-proto/golang"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/events"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/poller"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/protocols/grpc"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
)

// bufioReaderPool reuses *bufio.Reader instances across HTTP/1 parse calls
// to reduce allocations on the hot path.
var bufioReaderPool = sync.Pool{
	New: func() any { return bufio.NewReader(nil) },
}

// Handler is called with every correlated API event produced by the dissector.
// seqID carries a per-connection sequence identifier (HTTP/1 request sequence,
// HTTP/2 stream ID, or DNS transaction ID) used to deduplicate same-node
// client/server observations without collapsing repeated calls on one connection.
type Handler func(evt *pb.APIEvent, seqID uint64)

// Logger is the logging interface used by the Dissector for debug output.
type Logger interface {
	Printf(format string, args ...interface{})
}

// Config holds configuration for the Dissector.
type Config struct {
	// MaxBodySize caps the payload captured in pb.APIEvent request/response bodies.
	MaxBodySize int
	// NodeName is embedded in pb.Metadata.
	NodeName string
	// ObserveLoopback allows loopback (127.0.0.0/8, ::1) traffic to be dissected
	// when enabled (opt-in for single-VM localhost/reverse-proxy setups).
	ObserveLoopback bool
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		MaxBodySize: 4096,
	}
}

// Dissector is the core packet dissection component.
// It accepts raw packets and TLS chunks, performs TCP stream reassembly,
// and produces correlated HTTP/gRPC API events.
type Dissector struct {
	handler Handler
	cfg     Config
	svcFn   func(string) string // ClusterIP → FQDN resolver
	log     *fd.Feeder
	stop    chan struct{} // closed by Close() to stop background goroutines

	// HTTP/1 streams: key = connKey{hi, lo}
	h1mu      sync.Mutex
	h1streams map[connKey]*h1Stream

	// HTTP/2 connections: key = connKey{hi, lo} → per-stream-ID state
	// Used by the raw-packet (non-TLS) path only.
	h2mu    sync.Mutex
	h2conns map[connKey]*h2Conn

	// Pending DNS queries awaiting matching responses by (client, server, txID, qtype).
	dnsMu      sync.Mutex
	dnsPending map[dnsKey]dnsPendingEntry

	// TLS stream assembler: handles TLS HTTP/2 traffic with
	// timestamp-sorted chunk delivery and per-direction HPACK decoders.
	tlsAsm *TlsStreamAssembler
}

// New creates a Dissector.
// handler is called with every pb.APIEvent produced. svcResolver maps a
// destination ClusterIP to its K8s FQDN (may be nil).
func New(handler Handler, svcResolver func(string) string, logger *fd.Feeder, cfg Config) *Dissector {
	if svcResolver == nil {
		svcResolver = func(ip string) string { return "" }
	}

	d := &Dissector{
		handler:    handler,
		cfg:        cfg,
		svcFn:      svcResolver,
		log:        logger,
		h1streams:  make(map[connKey]*h1Stream),
		h2conns:    make(map[connKey]*h2Conn),
		dnsPending: make(map[dnsKey]dnsPendingEntry),
		stop:       make(chan struct{}),
	}
	// TLS stream assembler for HTTP/2 over TLS with ordered chunk delivery.
	d.tlsAsm = newTlsStreamAssembler(d)
	// Background GC: evict stale H1/H2 streams and flush timed-out DNS queries.
	go func() {
		streamTicker := time.NewTicker(30 * time.Second)
		dnsTicker := time.NewTicker(2 * time.Second)
		defer streamTicker.Stop()
		defer dnsTicker.Stop()
		for {
			select {
			case <-streamTicker.C:
				d.gcStaleH2Conns(5 * time.Minute)
				d.gcStaleH1Streams(60 * time.Second)
			case <-dnsTicker.C:
				d.flushExpiredDNS(3 * time.Second)
			case <-d.stop:
				return
			}
		}
	}()
	return d
}

// Close stops background goroutines. Must be called when the Dissector is
// no longer needed to prevent goroutine leaks.
func (d *Dissector) Close() {
	select {
	case <-d.stop:
		// Already closed.
	default:
		close(d.stop)
	}
}

// HandleRawPacket processes a packet from the PacketsPoller (plain traffic).
// It extracts TCP payload bytes and routes them to the appropriate stream
// reassembler based on detected protocol.
func (d *Dissector) HandleRawPacket(pkt *poller.RawPacket) {
	// Cheap rejection BEFORE any string formatting: pure ACKs, loopback and
	// raw TLS records make up the bulk of captured traffic and are dropped
	// below anyway.
	if skipRawPacket(pkt, d.cfg.ObserveLoopback) {
		return
	}
	info, payload, err := extractTransportPayload(pkt)
	if err != nil {
		return // non-TCP/UDP or unsupported — expected and normal
	}

	// TCP SYN or SYN+ACK means a new connection is being established.
	// Reset any stale HTTP/2 or HTTP/1 state for this connKey to prevent
	// old HPACK dynamic table entries from corrupting the new connection.
	// (TCP port reuse causes old h2Conn objects to persist with stale state.)
	if pkt.IsTCPSyn() {
		key := info.connKey()
		d.h2mu.Lock()
		delete(d.h2conns, key)
		d.h2mu.Unlock()
		d.h1mu.Lock()
		delete(d.h1streams, key)
		d.h1mu.Unlock()
		return // SYN has no payload; nothing more to do
	}

	if len(payload) == 0 {
		return // TCP ACK — no payload
	}

	// Skip loopback traffic (127.0.0.0/8, ::1) on the plain-packet path unless
	// apiObserveLoopback is explicitly enabled.
	if !d.cfg.ObserveLoopback && (isLoopbackIP(info.srcIP) || isLoopbackIP(info.dstIP)) {
		return
	}

	// Drop raw TLS wire records. The cgroup_skb BPF program captures ALL TCP
	// payload, including HTTPS connections where the payload is ciphertext.
	// TLS records start with a ContentType byte:
	//   0x14 = ChangeCipherSpec
	//   0x15 = Alert
	//   0x16 = Handshake
	//   0x17 = Application Data (the most common — encrypted HTTP payload)
	// followed by version bytes 0x03 0x01–0x04 (TLS 1.0–1.3).
	// These are NOT plaintext HTTP and will never parse correctly.
	// The SSL uprobe path (HandleTlsChunk) provides the decrypted plaintext.
	if isTLSRecord(payload) {
		return
	}

	if info.srcPort == 53 || info.dstPort == 53 {
		d.processDNS(info, payload)
		return
	}

	if info.proto == 17 { // UDP
		return // non-DNS UDP is ignored
	}

	d.processPayload(info, payload, false)
}

// skipRawPacket reports whether an IPv4/TCP packet can be dropped without
// building a streamInfo: loopback traffic, payload-less segments that are not
// SYNs (SYNs must still reach the state-reset logic), and raw TLS records.
// Anything it cannot cheaply classify is passed on (returns false).
func skipRawPacket(pkt *poller.RawPacket, observeLoopback bool) bool {
	if pkt.IPHdrType != 0x0800 {
		return false
	}
	data := pkt.Data
	if len(data) < 20 {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || len(data) < ihl+20 || data[9] != 6 { // TCP only
		return false
	}
	if !observeLoopback && (data[12] == 127 || data[16] == 127) { // 127.0.0.0/8
		return true
	}
	if pkt.IsTCPSyn() {
		return false
	}
	payloadStart := ihl + int(data[ihl+12]>>4)*4
	if payloadStart >= len(data) {
		return true // pure ACK
	}
	return isTLSRecord(data[payloadStart:])
}

// ipv4String formats 4 bytes as dotted-quad with a single allocation
// (fmt.Sprintf costs several).
func ipv4String(b []byte) string {
	var buf [15]byte
	out := buf[:0]
	for i := 0; i < 4; i++ {
		if i > 0 {
			out = append(out, '.')
		}
		out = strconv.AppendUint(out, uint64(b[i]), 10)
	}
	return string(out)
}

// isLoopbackIP returns true for 127.0.0.0/8 (IPv4) and ::1 (IPv6) addresses.
func isLoopbackIP(ip string) bool {
	// IPv4: 127.x.x.x
	if len(ip) >= 4 && ip[:4] == "127." {
		return true
	}
	// IPv6 loopback: ::1
	if ip == "::1" || ip == "0:0:0:0:0:0:0:1" {
		return true
	}
	return false
}

// isTLSRecord returns true if the payload looks like a raw TLS record header.
// TLS record format: [ContentType 1B][Version 2B][Length 2B][...ciphertext...]
// ContentTypes 0x14–0x17 are standard; version 0x0301–0x0304 = TLS 1.0–1.3.
func isTLSRecord(payload []byte) bool {
	if len(payload) < 3 {
		return false
	}
	ct := payload[0]
	major := payload[1]
	minor := payload[2]
	return (ct >= 0x14 && ct <= 0x17) && major == 0x03 && (minor >= 0x01 && minor <= 0x04)
}

// truncate returns up to n printable bytes from b as a string.
func truncate(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return string(out)
}

// HandleTlsChunk processes a TLS plaintext chunk from the TlsPoller.
// The chunk is already decrypted plaintext; we apply protocol dissection
// directly.
//
// For HTTP/2 traffic: delegates to the TlsStreamAssembler which sorts
// chunks by BPF timestamp and delivers them as ordered byte streams to
// per-connection HTTP/2 parser goroutines. This prevents HPACK decoder
// corruption caused by cross-CPU perf buffer reordering.
//
// For HTTP/1 traffic: uses the existing processPayload path directly
// (HTTP/1 is stateless and doesn't suffer from HPACK issues).
func (d *Dissector) HandleTlsChunk(chunk *events.TlsChunkEvent) {
	if len(chunk.Data) == 0 {
		d.log.Debugf("[TLS] DROP pid=%d fd=%d cgroupID=%d: empty data",
			chunk.PID, chunk.FD, chunk.CgroupID)
		return
	}

	// Log every TLS chunk with full metadata for diagnosis (debug only —
	// building the preview and IP strings is not free).
	if cfg.GlobalCfg.Debug {
		dataPreview := chunk.Data
		if len(dataPreview) > 64 {
			dataPreview = dataPreview[:64]
		}
		readStr := "write(egress)"
		if chunk.IsRead() {
			readStr = "read(ingress)"
		}
		d.log.Debugf("[TLS] CHUNK pid=%d fd=%d cgroupID=%d family=%d src=%s:%d dst=%s:%d op=%s len=%d recorded=%d data=%q",
			chunk.PID, chunk.FD, chunk.CgroupID, chunk.Family,
			chunk.SrcIPString(), chunk.SrcPort,
			chunk.DstIPString(), chunk.DstPort,
			readStr, chunk.Len, chunk.Recorded, dataPreview)
	}

	srcIP := chunk.SrcIPString()
	dstIP := chunk.DstIPString()
	srcPort := chunk.SrcPort
	dstPort := chunk.DstPort
	if !chunk.IsClient() {
		// On server-side TLS captures (accept()), struct sock's local address is
		// the server and remote address is the client. Swap so Source is always
		// the client and Destination is always the server.
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}

	var dir uint8
	if chunk.IsClient() {
		dir = 1
	}

	info := streamInfo{
		srcIP:     srcIP,
		dstIP:     dstIP,
		srcPort:   srcPort,
		dstPort:   dstPort,
		isSSL:     true,
		isRequest: (chunk.IsClient() && !chunk.IsRead()) || (!chunk.IsClient() && chunk.IsRead()),
		direction: dir,
		cgroupID:  uint64(chunk.CgroupID),
		timestamp: time.Unix(0, int64(chunk.Timestamp)),
	}

	if info.srcIP == "" && info.dstIP == "" {
		d.log.Debugf("[TLS] DROP pid=%d fd=%d: no address info (family=%d — tcp_kprobe missed this connection)",
			chunk.PID, chunk.FD, chunk.Family)
		return
	}

	// If this (client/server-perspective) connection is already tracked as an
	// HTTP/1 TLS stream, keep routing continuation chunks (e.g. body-only
	// SSL_write/SSL_read calls) directly to handleHTTP1 so binary/JSON body
	// chunks are never misclassified by the HTTP/2 frame heuristic.
	if d.lookupH1Stream(info.connKey()) != nil {
		d.handleHTTP1(info, chunk.Data)
		return
	}

	// Detect protocol from the first bytes.
	proto := detectProtocol(chunk.Data)

	// Route HTTP/2 and gRPC TLS traffic through the assembler for
	// timestamp-sorted delivery that keeps HPACK decoders in sync.
	switch proto {
	case protoHTTP2, protoGRPC:
		d.log.Debugf("[TLS] PROTO detected=HTTP/2 → assembler key=%s", d.tlsAsm.connKey(chunk))
		d.tlsAsm.Deliver(chunk, info)
		return
	case protoHTTP1:
		// HTTP/1 is stateless (no HPACK) — use existing direct path.
		d.log.Debugf("[TLS] PROTO detected=HTTP/1 key=%s", info.connKey())
		d.handleHTTP1(info, chunk.Data)
		return
	}

	// protoUnknown — check if this connection is already tracked by the
	// assembler (subsequent HTTP/2 frames that don't start with PRI preface).
	asmKey := d.tlsAsm.connKey(chunk)
	d.tlsAsm.mu.Lock()
	_, isKnownAsm := d.tlsAsm.conns[asmKey]
	d.tlsAsm.mu.Unlock()

	if isKnownAsm {
		d.log.Debugf("[TLS] PROTO fragment → existing assembler conn key=%s", asmKey)
		d.tlsAsm.Deliver(chunk, info)
		return
	}

	// Fall back to HTTP/1 for unknown protocol.
	d.log.Debugf("[TLS] PROTO unknown key=%s — falling back to HTTP/1", info.connKey())
	d.handleHTTP1(info, chunk.Data)
}

// ============================================================================
// Internal stream info
// ============================================================================

// streamInfo carries connection metadata extracted from a raw packet or TLS chunk.
type streamInfo struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
	proto            uint8 // IP Protocol (e.g. 6=TCP, 17=UDP)
	isSSL            bool
	isRequest        bool  // true if payload is HTTP/1 request text (method sniff)
	direction        uint8 // pkt.Direction: 1=egress (pod→peer), 0=ingress (peer→pod)
	cgroupID         uint64
	timestamp        time.Time
}

// connKey is a zero-allocation map key that encodes a TCP/UDP connection
// endpoint pair. hi encodes the pod-side endpoint; lo encodes the peer-side
// endpoint. Each field packs an IP address (IPv4: 32-bit; IPv6: FNV-folded)
// into the upper 48 bits and a port number into the lower 16 bits.
type connKey struct {
	hi, lo uint64
}

// ipToUint64 converts an IP address string to a uint64 for use in connKey.
// IPv4: straightforward 32-bit value in the upper 32 bits.
// IPv6: FNV-1a fold of all bytes (no allocation, good distribution).
func ipToUint64(ip string) uint64 {
	// Fast path: parse IPv4 "a.b.c.d" without allocating.
	var v, cur uint64
	dots := 0
	for i := 0; i < len(ip); i++ {
		c := ip[i]
		if c == '.' {
			v = v<<8 | cur
			cur = 0
			dots++
		} else if c >= '0' && c <= '9' {
			cur = cur*10 + uint64(c-'0')
		} else {
			// Not pure digits/dots — must be IPv6. Fall through to FNV.
			goto ipv6
		}
	}
	v = v<<8 | cur
	if dots == 3 {
		return v
	}
ipv6:
	// FNV-1a hash over the IPv6 string — zero allocation, good distribution.
	h := uint64(14695981039346656037)
	for i := 0; i < len(ip); i++ {
		h ^= uint64(ip[i])
		h *= 1099511628211
	}
	return h
}

// connKey returns a stable, zero-allocation connection key (pod-side first).
// Uses packet direction to ensure egress + ingress of the same TCP connection
// produce the same key regardless of isRequest.
func (s streamInfo) connKey() connKey {
	podIP, podPort := s.srcIP, s.srcPort
	peerIP, peerPort := s.dstIP, s.dstPort
	if s.direction != 1 {
		// Ingress: peer is src, pod is dst — swap so pod-side is always hi.
		podIP, podPort = s.dstIP, s.dstPort
		peerIP, peerPort = s.srcIP, s.srcPort
	}
	return connKey{
		hi: ipToUint64(podIP)<<16 | uint64(podPort),
		lo: ipToUint64(peerIP)<<16 | uint64(peerPort),
	}
}

// String implements fmt.Stringer for debug logging.
func (k connKey) String() string {
	return fmt.Sprintf("%x>%x", k.hi, k.lo)
}

// ============================================================================
// Protocol dispatch
// ============================================================================

// processPayload detects the protocol in payload and routes to the appropriate
// HTTP/1 or HTTP/2 stream handler.
func (d *Dissector) processPayload(info streamInfo, payload []byte, fromTLS bool) {
	key := info.connKey()
	proto := detectProtocol(payload)
	switch proto {
	case protoHTTP1:
		d.handleHTTP1(info, payload)

	case protoHTTP2, protoGRPC:
		if !fromTLS && len(payload) >= 24 && string(payload[:24]) == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
			d.h2mu.Lock()
			conn := d.getH2Conn_locked(key)
			conn.mu.Lock()
			conn.plaintextClientDir = int(info.direction)
			conn.plaintextClientDirSet = true
			conn.mu.Unlock()
			d.h2mu.Unlock()
		}

		// gRPC is HTTP/2 + protobuf DATA frames; the HTTP/2 handler extracts
		// content-type: application/grpc and sets IsGrpc on the event.
		d.handleHTTP2(info, payload)
	default:
		// protoUnknown — this happens when:
		// (a) The payload is a binary HTTP/2 frame fragment too small (<9 bytes)
		//     to pass the frame-header heuristic, OR
		// (b) The payload is a mid-stream HTTP/2 DATA/WINDOW_UPDATE/PING/etc
		//     frame that starts with non-ASCII bytes on a connection whose PRI
		//     preface was seen in a previous chunk.
		// In both cases, if we already have an h2Conn for this key, route to
		// HTTP/2 directly — re-running detectProtocol is wrong here.
		d.h2mu.Lock()
		_, isKnownH2 := d.h2conns[key]
		d.h2mu.Unlock()

		if isKnownH2 {
			d.handleHTTP2(info, payload)
			return
		}

		// No known state — fall back to HTTP/1 parsing.
		// This handles TLS traffic where the protocol isn't in the plaintext
		// prefix, and also catches HTTP/1 on non-standard ports.
		d.log.Debugf("[TLS] PROTO unknown key=%s isRequest=%v fromTLS=%v payloadLen=%d prefix=%q — falling back to HTTP/1",
			key, info.isRequest, fromTLS, len(payload), payloadPrefix(payload, 12))
		d.handleHTTP1(info, payload)
	}
}

type protocol int

const (
	protoUnknown protocol = iota
	protoHTTP1
	protoHTTP2
	protoGRPC
)

// detectProtocol uses the first bytes of payload to identify the application
// protocol
//
// HTTP/2 detection covers TWO cases:
//  1. Connection preface: starts with "PRI " — sent once per connection.
//  2. Binary frames: all subsequent HTTP/2 data is binary frames. We detect
//     these by inspecting the 9-byte frame header structure:
//     [3B length][1B type][1B flags][4B stream_id]
//     Valid HTTP/2 frame types: DATA(0), HEADERS(1), PRIORITY(2), RST_STREAM(3),
//     SETTINGS(4), PUSH_PROMISE(5), PING(6), GOAWAY(7), WINDOW_UPDATE(8), CONTINUATION(9).
//     This is critical for gRPC traffic (always HTTP/2) captured mid-connection.
func detectProtocol(data []byte) protocol {
	if len(data) < 4 {
		return protoUnknown
	}

	// HTTP/2 connection preface — "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	if bytes.HasPrefix(data, []byte("PRI ")) {
		return protoHTTP2
	}

	// HTTP/1 request methods
	switch {
	case bytes.HasPrefix(data, []byte("GET ")),
		bytes.HasPrefix(data, []byte("POST")),
		bytes.HasPrefix(data, []byte("PUT ")),
		bytes.HasPrefix(data, []byte("PATC")),
		bytes.HasPrefix(data, []byte("DELE")),
		bytes.HasPrefix(data, []byte("HEAD")),
		bytes.HasPrefix(data, []byte("OPTI")):
		return protoHTTP1
	case bytes.HasPrefix(data, []byte("HTTP")):
		return protoHTTP1
	}

	// HTTP/2 binary frame heuristic.
	// A valid HTTP/2 frame starts with a 9-byte header:
	//   bytes 0-2: payload length (big-endian uint24, must be ≤ 16384 for default settings)
	//   byte  3:   frame type (0–9 are standard)
	//   byte  4:   flags
	//   bytes 5-8: stream ID (31-bit, MSB is reserved=0)
	// We require at least 9 bytes and check frame type + length sanity.
	if len(data) >= 9 {
		frameLen := uint32(data[0])<<16 | uint32(data[1])<<8 | uint32(data[2])
		frameType := data[3]
		streamIDMSB := data[5] & 0x80 // reserved bit — always 0 in valid frames

		// Standard HTTP/2 frame types are 0x00–0x09.
		// Frame length must be ≤ 16384 (default max frame size; negotiated via SETTINGS).
		// The reserved bit in stream ID must be 0.
		if frameType <= 9 && frameLen <= 16384 && streamIDMSB == 0 {
			// Extra confidence: if we have enough bytes, verify the frame payload
			// length is consistent with the data we have (partial frames are OK).
			return protoHTTP2
		}
	}

	return protoUnknown
}

// ============================================================================
// HTTP/1.x stream handling
// ============================================================================

const (
	// maxH1Pending caps the per-connection request queue so a connection that
	// only ever sends requests (responses missed) cannot grow without bound.
	maxH1Pending = 64
	// maxH1HdrBuf caps buffered TLS HTTP/1 bytes while waiting for \r\n\r\n.
	maxH1HdrBuf = 16 * 1024
	// maxH1ReasmBuf is the hard safety cap on per-direction TLS HTTP/1 buffers.
	maxH1ReasmBuf = 64 * 1024
)

type h1Stream struct {
	mu         sync.Mutex
	connKey    connKey
	nextReqSeq uint64      // monotonically increasing per-connection request sequence (1, 2, 3, ...)
	pending    []h1Pending // FIFO queue (pipelining)
	lastSeen   time.Time   // updated on every request/response; used by gcStaleH1Streams

	// TLS HTTP/1 per-direction reassembly buffers so split SSL_write/SSL_read
	// calls (e.g. headers in chunk 1, body in chunk 2) reassemble cleanly
	// instead of failing http.ReadResponse or emitting empty bodies.
	reqBuf        []byte
	reqBufTS      time.Time
	skipReqBytes  int64
	respBuf       []byte
	respBufTS     time.Time
	skipRespBytes int64
}

type h1Pending struct {
	seq              uint64
	ts               time.Time
	srcIP, dstIP     string
	srcPort, dstPort uint16
	cgroupID         uint64
	isSSL            bool

	method   string
	url      string
	reqProto string
	reqHdrs  map[string]string
	reqBody  string
}

// getH1Stream returns the h1Stream for key, creating it if needed.
func (d *Dissector) getH1Stream(key connKey) *h1Stream {
	d.h1mu.Lock()
	defer d.h1mu.Unlock()
	s, ok := d.h1streams[key]
	if !ok {
		s = &h1Stream{connKey: key, lastSeen: time.Now()}
		d.h1streams[key] = s
	}
	return s
}

// lookupH1Stream returns the existing h1Stream for key or nil. It never
// allocates a map entry, so non-HTTP/continuation payloads cannot leak state.
func (d *Dissector) lookupH1Stream(key connKey) *h1Stream {
	d.h1mu.Lock()
	s := d.h1streams[key]
	d.h1mu.Unlock()
	return s
}

// gcStaleH1Streams evicts HTTP/1 streams idle for longer than maxAge.
// TLS-path connections never see a TCP SYN, so without this the map grows
// forever.
func (d *Dissector) gcStaleH1Streams(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge)
	d.h1mu.Lock()
	defer d.h1mu.Unlock()
	for key, s := range d.h1streams {
		s.mu.Lock()
		if s.lastSeen.Before(cutoff) {
			delete(d.h1streams, key)
		}
		s.mu.Unlock()
	}
}

// payloadPrefix returns up to n bytes of payload as a string (debug only).
func payloadPrefix(payload []byte, n int) string {
	if len(payload) > n {
		return string(payload[:n])
	}
	return string(payload)
}

// h1InspectMessage checks whether buf contains a complete (or MaxBodySize-capped)
// HTTP/1 message ready to parse.
// Returns:
//   - ready:      true if a message can be parsed from buf[:consumeLen] now.
//   - consumeLen: bytes to feed to http.ReadRequest/http.ReadResponse and remove from buf.
//   - skipAfter:  remaining body bytes (> MaxBodySize) to skip on subsequent chunks.
func h1InspectMessage(buf []byte, maxBody int, noBody bool) (ready bool, consumeLen int, skipAfter int64) {
	hdrIdx := bytes.Index(buf, []byte("\r\n\r\n"))
	if hdrIdx < 0 {
		if len(buf) > maxH1HdrBuf {
			return true, len(buf), 0
		}
		return false, 0, 0
	}
	hdrEnd := hdrIdx + 4

	// Responses with status 1xx, 204, 304 never carry a body (RFC 9112 §6.3).
	if !noBody && bytes.HasPrefix(buf, []byte("HTTP/")) {
		if sp := bytes.IndexByte(buf[:hdrIdx], ' '); sp > 0 && sp+4 <= hdrIdx {
			if code, err := strconv.Atoi(string(buf[sp+1 : sp+4])); err == nil {
				if (code >= 100 && code < 200) || code == 204 || code == 304 {
					noBody = true
				}
			}
		}
	}
	if noBody {
		return true, hdrEnd, 0
	}

	var contentLength int64 = -1
	var chunked bool
	hdrLines := bytes.Split(buf[:hdrIdx], []byte("\r\n"))
	for i := 1; i < len(hdrLines); i++ {
		line := hdrLines[i]
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(string(line[:colon]))
		val := strings.TrimSpace(string(line[colon+1:]))
		switch {
		case strings.EqualFold(name, "Content-Length"):
			if cl, err := strconv.ParseInt(val, 10, 64); err == nil && cl >= 0 {
				contentLength = cl
			}
		case strings.EqualFold(name, "Transfer-Encoding"):
			if strings.Contains(strings.ToLower(val), "chunked") {
				chunked = true
			}
		}
	}

	if chunked {
		body := buf[hdrEnd:]
		if bytes.HasPrefix(body, []byte("0\r\n\r\n")) {
			return true, hdrEnd + 5, 0
		}
		if idx := bytes.Index(body, []byte("\r\n0\r\n\r\n")); idx >= 0 {
			return true, hdrEnd + idx + 7, 0
		}
		if len(body) >= maxBody || len(buf) >= maxH1ReasmBuf {
			return true, len(buf), 0
		}
		return false, 0, 0
	}

	if contentLength > 0 {
		avail := int64(len(buf) - hdrEnd)
		want := contentLength
		if want > int64(maxBody) {
			want = int64(maxBody)
		}
		if avail < want {
			if len(buf) >= maxH1ReasmBuf {
				return true, len(buf), contentLength - avail
			}
			return false, 0, 0
		}
		if avail >= contentLength {
			return true, hdrEnd + int(contentLength), 0
		}
		// Captured up to MaxBodySize of a larger body: emit immediately and
		// skip the remaining contentLength - avail bytes on subsequent chunks.
		return true, len(buf), contentLength - avail
	}

	return true, hdrEnd, 0
}

func (d *Dissector) parseH1Requests(info streamInfo, payload []byte, ts time.Time) []h1Pending {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(bytes.NewReader(payload))
	defer bufioReaderPool.Put(br)

	var parsed []h1Pending
	for {
		peek, _ := br.Peek(4)
		if len(peek) < 4 {
			break
		}
		if len(parsed) > 0 && !isHTTPRequest(peek) {
			break
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			break
		}
		reqBody := d.readBody(req.Body, req.ContentLength)
		hdrs := headersToMap(req.Header)
		// Go's http.ReadRequest strips "Host" from req.Header into req.Host
		// and "Transfer-Encoding" into req.TransferEncoding. Re-insert them.
		if req.Host != "" {
			hdrs["Host"] = req.Host
		}
		if len(req.TransferEncoding) > 0 {
			hdrs["Transfer-Encoding"] = strings.Join(req.TransferEncoding, ", ")
		}
		parsed = append(parsed, h1Pending{
			ts:       ts,
			srcIP:    info.srcIP,
			dstIP:    info.dstIP,
			srcPort:  info.srcPort,
			dstPort:  info.dstPort,
			cgroupID: info.cgroupID,
			isSSL:    info.isSSL,
			method:   req.Method,
			url:      req.URL.String(),
			reqProto: req.Proto,
			reqHdrs:  hdrs,
			reqBody:  reqBody,
		})
	}
	return parsed
}

func appendH1PendingLocked(stream *h1Stream, parsed []h1Pending) {
	if len(parsed) == 0 {
		return
	}
	stream.lastSeen = time.Now()
	for i := range parsed {
		stream.nextReqSeq++
		parsed[i].seq = stream.nextReqSeq
		if len(stream.pending) >= maxH1Pending {
			stream.pending = stream.pending[1:]
		}
		stream.pending = append(stream.pending, parsed[i])
	}
}

type h1Emitted struct {
	evt *pb.APIEvent
	seq uint64
}

func (d *Dissector) consumeH1ResponsesLocked(stream *h1Stream, key connKey, payload []byte, info streamInfo, out *[]h1Emitted) {
	if len(stream.pending) == 0 {
		return
	}

	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(bytes.NewReader(payload))
	defer bufioReaderPool.Put(br)

	for len(stream.pending) > 0 {
		peek, _ := br.Peek(5)
		if !bytes.HasPrefix(peek, []byte("HTTP/")) {
			break
		}
		// Pass pending request method so HEAD responses (no body despite Content-Length)
		// do not consume subsequent pipelined responses from br.
		reqHint := &http.Request{Method: stream.pending[0].method}
		resp, err := http.ReadResponse(br, reqHint)
		if err != nil {
			break
		}
		stream.lastSeen = time.Now()

		// Interim 1xx responses (e.g. 100 Continue for Expect: 100-continue,
		// 102 Processing, 103 Early Hints) are NOT final responses — keep
		// stream.pending[0] queued for the actual response.
		// WebSocket 101 Switching Protocols IS final for HTTP/1 and must emit.
		if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}

		// Pop the matching request (FIFO pipelining).
		req := stream.pending[0]
		stream.pending[0] = h1Pending{} // release references
		stream.pending = stream.pending[1:]
		if len(stream.pending) == 0 {
			stream.pending = nil // drop the backing array
		}

		d.log.Debugf("[TLS][HTTP1] MATCHED key=%s seq=%d method=%s url=%s status=%d ssl=%v",
			key, req.seq, req.method, req.url, resp.StatusCode, req.isSSL)

		respBody := d.readBody(resp.Body, resp.ContentLength)
		respHdrs := headersToMap(resp.Header)
		if len(resp.TransferEncoding) > 0 {
			respHdrs["Transfer-Encoding"] = strings.Join(resp.TransferEncoding, ", ")
		}

		evt := d.buildHTTP1Event(req, resp, respHdrs, respBody, info)
		*out = append(*out, h1Emitted{evt: evt, seq: req.seq})
	}
}

func (d *Dissector) handleHTTP1TLS(info streamInfo, payload []byte) {
	key := info.connKey()

	if info.isRequest {
		stream := d.lookupH1Stream(key)
		if stream == nil {
			if !isHTTPRequest(payload) {
				return
			}
			stream = d.getH1Stream(key)
		}

		stream.mu.Lock()
		stream.lastSeen = time.Now()

		if stream.skipReqBytes > 0 {
			if isHTTPRequest(payload) {
				stream.skipReqBytes = 0
			} else if int64(len(payload)) <= stream.skipReqBytes {
				stream.skipReqBytes -= int64(len(payload))
				stream.mu.Unlock()
				return
			} else {
				payload = payload[stream.skipReqBytes:]
				stream.skipReqBytes = 0
			}
		}

		// If a new request begins while a previous incomplete request is still
		// buffered, flush the previous request so it is not lost or merged.
		if len(stream.reqBuf) > 0 && isHTTPRequest(payload) {
			appendH1PendingLocked(stream, d.parseH1Requests(info, stream.reqBuf, stream.reqBufTS))
			stream.reqBuf = stream.reqBuf[:0]
		}

		if len(stream.reqBuf) == 0 {
			if !isHTTPRequest(payload) {
				stream.mu.Unlock()
				return
			}
			stream.reqBufTS = info.timestamp
		}

		if rem := maxH1ReasmBuf - len(stream.reqBuf); rem > 0 {
			toCopy := payload
			if len(toCopy) > rem {
				toCopy = toCopy[:rem]
			}
			stream.reqBuf = append(stream.reqBuf, toCopy...)
		}

		for len(stream.reqBuf) > 0 {
			if !isHTTPRequest(stream.reqBuf) {
				stream.reqBuf = stream.reqBuf[:0]
				break
			}
			ready, consumeLen, skipAfter := h1InspectMessage(stream.reqBuf, d.cfg.MaxBodySize, false)
			if !ready {
				break
			}
			appendH1PendingLocked(stream, d.parseH1Requests(info, stream.reqBuf[:consumeLen], stream.reqBufTS))
			if consumeLen >= len(stream.reqBuf) {
				stream.reqBuf = stream.reqBuf[:0]
			} else {
				stream.reqBuf = append(stream.reqBuf[:0], stream.reqBuf[consumeLen:]...)
				stream.reqBufTS = info.timestamp
			}
			if skipAfter > 0 {
				stream.skipReqBytes = skipAfter
				break
			}
		}
		stream.mu.Unlock()
		return
	}

	// TLS response path.
	stream := d.lookupH1Stream(key)
	if stream == nil {
		return
	}

	var toEmit []h1Emitted

	stream.mu.Lock()
	stream.lastSeen = time.Now()

	// If the server already responded (e.g. 417/413 rejecting Expect: 100-continue
	// or an aborted upload) while the request is still waiting for body bytes in
	// reqBuf, promote the buffered request headers into pending now.
	if len(stream.pending) == 0 && len(stream.reqBuf) > 0 && bytes.HasPrefix(payload, []byte("HTTP/")) {
		reqInfo := info
		reqInfo.isRequest = true
		appendH1PendingLocked(stream, d.parseH1Requests(reqInfo, stream.reqBuf, stream.reqBufTS))
		stream.reqBuf = stream.reqBuf[:0]
	}

	if len(stream.pending) == 0 {
		stream.respBuf = stream.respBuf[:0]
		stream.skipRespBytes = 0
		stream.mu.Unlock()
		return
	}

	if stream.skipRespBytes > 0 {
		if bytes.HasPrefix(payload, []byte("HTTP/")) {
			stream.skipRespBytes = 0
		} else if int64(len(payload)) <= stream.skipRespBytes {
			stream.skipRespBytes -= int64(len(payload))
			stream.mu.Unlock()
			return
		} else {
			payload = payload[stream.skipRespBytes:]
			stream.skipRespBytes = 0
		}
	}

	// If a new response begins while a previous incomplete response is still
	// buffered, flush the previous response before buffering the new one.
	if len(stream.respBuf) > 0 && bytes.HasPrefix(payload, []byte("HTTP/")) {
		prevInfo := info
		if !stream.respBufTS.IsZero() {
			prevInfo.timestamp = stream.respBufTS
		}
		d.consumeH1ResponsesLocked(stream, key, stream.respBuf, prevInfo, &toEmit)
		stream.respBuf = stream.respBuf[:0]
	}

	if len(stream.respBuf) == 0 {
		if !bytes.HasPrefix(payload, []byte("HTTP/")) {
			stream.mu.Unlock()
			goto emit
		}
		stream.respBufTS = info.timestamp
	}

	if rem := maxH1ReasmBuf - len(stream.respBuf); rem > 0 {
		toCopy := payload
		if len(toCopy) > rem {
			toCopy = toCopy[:rem]
		}
		stream.respBuf = append(stream.respBuf, toCopy...)
	}

	for len(stream.respBuf) > 0 && len(stream.pending) > 0 {
		if !bytes.HasPrefix(stream.respBuf, []byte("HTTP/")) {
			stream.respBuf = stream.respBuf[:0]
			break
		}
		noBody := stream.pending[0].method == "HEAD"
		ready, consumeLen, skipAfter := h1InspectMessage(stream.respBuf, d.cfg.MaxBodySize, noBody)
		if !ready {
			break
		}
		d.consumeH1ResponsesLocked(stream, key, stream.respBuf[:consumeLen], info, &toEmit)
		if consumeLen >= len(stream.respBuf) {
			stream.respBuf = stream.respBuf[:0]
		} else {
			stream.respBuf = append(stream.respBuf[:0], stream.respBuf[consumeLen:]...)
			stream.respBufTS = info.timestamp
		}
		if skipAfter > 0 {
			stream.skipRespBytes = skipAfter
			break
		}
	}
	stream.mu.Unlock()

emit:
	if d.handler != nil {
		for _, item := range toEmit {
			d.log.Debugf("[TLS][HTTP1] EMIT event key=%s seq=%d method=%s url=%s status=%d",
				key, item.seq, item.evt.GetRequest().GetMethod(), item.evt.GetRequest().GetPath(), item.evt.GetResponse().GetStatusCode())
			d.handler(item.evt, item.seq)
		}
	}
}

func (d *Dissector) handleHTTP1(info streamInfo, payload []byte) {
	if info.isSSL {
		d.handleHTTP1TLS(info, payload)
		return
	}

	key := info.connKey()

	if info.isRequest {
		parsed := d.parseH1Requests(info, payload, info.timestamp)
		if len(parsed) == 0 {
			return
		}

		stream := d.getH1Stream(key)
		stream.mu.Lock()
		appendH1PendingLocked(stream, parsed)
		stream.mu.Unlock()
		return
	}

	// Response path: only meaningful if a request is already pending.
	stream := d.lookupH1Stream(key)
	if stream == nil {
		return
	}

	var toEmit []h1Emitted

	stream.mu.Lock()
	d.consumeH1ResponsesLocked(stream, key, payload, info, &toEmit)
	stream.mu.Unlock()

	if d.handler != nil {
		for _, item := range toEmit {
			d.log.Debugf("[TLS][HTTP1] EMIT event key=%s seq=%d method=%s url=%s status=%d",
				key, item.seq, item.evt.GetRequest().GetMethod(), item.evt.GetRequest().GetPath(), item.evt.GetResponse().GetStatusCode())
			d.handler(item.evt, item.seq)
		}
	}
}

func (d *Dissector) buildHTTP1Event(req h1Pending, resp *http.Response, respHdrs map[string]string, respBody string, respInfo streamInfo) *pb.APIEvent {
	dstLabel := req.dstIP
	if fqdn := d.svcFn(dstLabel); fqdn != "" {
		dstLabel = fqdn
	}

	statusCode := int32(resp.StatusCode)
	proto := "HTTP/1.1"
	if req.reqProto == "HTTP/1.0" || resp.Proto == "HTTP/1.0" {
		proto = "HTTP/1.0"
	} else if resp.Proto != "" {
		proto = resp.Proto
	}

	var latencyMs uint32
	if !req.ts.IsZero() && !respInfo.timestamp.IsZero() {
		if dur := respInfo.timestamp.Sub(req.ts); dur >= 0 {
			latencyMs = uint32(dur.Milliseconds())
		}
	}

	if req.reqHdrs == nil {
		req.reqHdrs = make(map[string]string)
	}
	req.reqHdrs[":method"] = req.method
	req.reqHdrs[":path"] = req.url
	if host := req.reqHdrs["Host"]; host != "" {
		req.reqHdrs[":authority"] = host
	}
	req.reqHdrs[":scheme"] = "http"
	if req.isSSL {
		req.reqHdrs[":scheme"] = "https"
	}

	return &pb.APIEvent{
		Source: &pb.Workload{
			Ip:   req.srcIP,
			Port: int32(req.srcPort),
		},
		Destination: &pb.Workload{
			Ip:   dstLabel,
			Port: int32(req.dstPort),
		},
		Request: &pb.Request{
			Method:  req.method,
			Path:    req.url,
			Headers: req.reqHdrs,
			Body:    capString(req.reqBody, d.cfg.MaxBodySize),
		},
		Response: &pb.Response{
			StatusCode: statusCode,
			Headers:    respHdrs,
			Body:       capString(respBody, d.cfg.MaxBodySize),
		},
		Protocol:  proto,
		LatencyMs: latencyMs,
	}
}

// ============================================================================
// HTTP/2 / gRPC stream handling
// ============================================================================

// h2Conn tracks all active HTTP/2 streams on a single TCP connection.
//
// reqBuf and respBuf are stream-reassembly byte buffers — one per direction.
// HTTP/2 is a continuous byte stream; a TLS chunk boundary can land anywhere
// inside a frame (between the 9-byte header and its payload, or in the middle
// of a multi-frame burst). We accumulate incoming bytes here and only dispatch
// to ReadFrame when the buffer contains a complete frame, following the
// oneuptime.com blog pattern:
//
//	while offset + HEADER_SIZE <= len(data):
//	    frameLen = parse_length(data[offset:])
//	    if offset + HEADER_SIZE + frameLen > len(data): break  # incomplete
//	    dispatch(data[offset : offset + HEADER_SIZE + frameLen])
//	    offset += HEADER_SIZE + frameLen
//
// lastSeen is updated on every write and used by gcStaleH2Conns to evict
// connections whose buffers have been idle for more than 5 minutes.
type h2Conn struct {
	mu       sync.Mutex
	key      connKey // used as map key
	peerDec  *hpack.Decoder
	selfDec  *hpack.Decoder
	streams  map[uint32]*h2Stream
	lastSeen time.Time

	plaintextClientDir    int
	plaintextClientDirSet bool

	// Stream-reassembly buffers: one per direction.
	// reqBuf  accumulates client→server bytes (HEADERS/DATA sent by the client).
	// respBuf accumulates server→client bytes (HEADERS/DATA sent by the server).
	reqBuf  bytes.Buffer
	respBuf bytes.Buffer

	// Per-connection Framers, reused across frames to avoid per-frame allocation.
	// Each Framer is backed by a bytes.Reader that is Reset() to point at the
	// current frame bytes — no allocation on the hot path.
	// reqFramer decodes client→server frames; respFramer decodes server→client frames.
	// ReadMetaHeaders is set once at construction and updated only on HPACK reset.
	reqFramerBuf  bytes.Reader
	respFramerBuf bytes.Reader
	reqFramer     *http2.Framer
	respFramer    *http2.Framer
}

// h2Stream tracks a single HTTP/2 stream.
type h2Stream struct {
	streamID         uint32
	ts               time.Time
	srcIP, dstIP     string
	srcPort, dstPort uint16
	cgroupID         uint64
	isSSL            bool

	reqMethod    string
	reqPath      string
	reqAuthority string
	reqHdrs      map[string]string
	respStatus   string
	respHdrs     map[string]string
	contentType  string
	grpcService  string
	grpcMethod   string
	grpcStatus   int32
	grpcMessage  string

	reqBodyBuf    bytes.Buffer
	respBodyBuf   bytes.Buffer
	reqTruncated  bool
	respTruncated bool
}

func (d *Dissector) getH2Conn_locked(key connKey) *h2Conn {
	c, ok := d.h2conns[key]
	if !ok {
		c = &h2Conn{
			key:      key,
			peerDec:  hpack.NewDecoder(4096, nil),
			selfDec:  hpack.NewDecoder(4096, nil),
			streams:  make(map[uint32]*h2Stream),
			lastSeen: time.Now(),
		}
		// Initialize per-connection Framers backed by the embedded bytes.Reader fields.
		// These are reused for every frame on this connection (Reset() to new frame bytes)
		// instead of allocating a fresh Framer + buffer per frame.
		c.reqFramer = http2.NewFramer(io.Discard, &c.reqFramerBuf)
		c.reqFramer.ReadMetaHeaders = c.selfDec
		c.respFramer = http2.NewFramer(io.Discard, &c.respFramerBuf)
		c.respFramer.ReadMetaHeaders = c.peerDec
		d.h2conns[key] = c
	}
	return c
}

func (d *Dissector) getH2Conn(key connKey) *h2Conn {
	d.h2mu.Lock()
	defer d.h2mu.Unlock()
	return d.getH2Conn_locked(key)
}

// gcStaleH2Conns evicts h2Conn entries whose reassembly buffers have been
// idle for more than 5 minutes. Call this periodically (e.g. from a goroutine
// in the Dissector) to prevent unbounded buffer growth for connections that
// were closed without a TCP FIN (e.g. pod restarts).
func (d *Dissector) gcStaleH2Conns(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge)
	d.h2mu.Lock()
	defer d.h2mu.Unlock()
	for key, conn := range d.h2conns {
		conn.mu.Lock()
		if conn.lastSeen.Before(cutoff) {
			delete(d.h2conns, key)
		}
		conn.mu.Unlock()
	}
}

// h2FrameHeaderSize is the fixed size of the HTTP/2 frame header (RFC 9113 §4.1):
// [3B length][1B type][1B flags][4B stream_id]
const h2FrameHeaderSize = 9

// handleHTTP2 appends the chunk payload into the per-direction reassembly
// buffer and then dispatches every complete frame it can extract.
//
// KEY INSIGHT (from the oneuptime.com eBPF/TLS blog):
// A TLS chunk boundary can land anywhere inside an HTTP/2 frame — between
// the 9-byte frame header and its payload, or mid-payload. We must buffer
// bytes and only call ReadFrame when we know a full frame is available:
//
//	while buf.Len() >= 9:
//	    frameLen = parse_uint24(buf[0:3])
//	    if buf.Len() < 9 + frameLen: break   ← partial frame, wait
//	    dispatch buf[0 : 9+frameLen] to framer
//	    buf.Discard(9 + frameLen)
//
// This is what the old code was missing. Previously ANY io.EOF from
// framer.ReadFrame() (which fires at every chunk boundary) caused the
// h2Conn to be deleted, wiping HPACK state and silently dropping all
// subsequent traffic on that connection.
func (d *Dissector) handleHTTP2(info streamInfo, payload []byte) {
	// Strip the HTTP/2 connection preface if present.
	const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	isNewConn := bytes.HasPrefix(payload, []byte(h2Preface))
	data := payload
	if isNewConn {
		data = data[len(h2Preface):]
	}
	if len(data) == 0 && !isNewConn {
		return
	}

	key := info.connKey()

	// A new connection preface means a fresh HTTP/2 session.
	// The old HPACK dynamic tables are stale — discard them.
	if isNewConn {
		d.h2mu.Lock()
		delete(d.h2conns, key)
		d.h2mu.Unlock()
		d.log.Debugf("[TLS][HTTP2] new conn preface on key=%s — HPACK state reset", key)

		// If plaintext, track the direction of the client that sent the preface.
		if !info.isSSL {
			conn := d.getH2Conn(key)
			conn.mu.Lock()
			conn.plaintextClientDir = int(info.direction)
			conn.plaintextClientDirSet = true
			conn.mu.Unlock()
		}

		if len(data) == 0 {
			return
		}
	}

	conn := d.getH2Conn(key)
	conn.mu.Lock()
	defer conn.mu.Unlock()

	conn.lastSeen = time.Now()

	// Override isRequest for plaintext HTTP/2 traffic since text-based method sniff fails on binary frames
	if !info.isSSL && conn.plaintextClientDirSet {
		info.isRequest = (int(info.direction) == conn.plaintextClientDir)
	}

	// Append this chunk to the correct directional buffer.
	// info.isRequest is true for client→server data, false for server→client.
	var buf *bytes.Buffer
	if info.isRequest {
		buf = &conn.reqBuf
	} else {
		buf = &conn.respBuf
	}
	buf.Write(data)

	// The HPACK decoder for each direction is wired into the per-connection
	// reused Framer (reqFramer / respFramer) via ReadMetaHeaders at construction
	// and updated on HPACK reset. No need for a local hpackDec variable here.

	// Parse as many complete frames as the buffer contains.
	// We check the frame header (9 bytes) to learn the payload length, then
	// only call ReadFrame when the buffer holds at least header+payload bytes.
	// This is the critical fix: if the buffer is short, we break and wait for
	// the next TLS chunk — without destroying HPACK state.
	for buf.Len() >= h2FrameHeaderSize {
		// Peek at the 9-byte frame header to read the declared payload length.
		// bytes.Buffer.Bytes() returns a slice of the unread portion; we never
		// advance past the header until we confirm the full frame is present.
		header := buf.Bytes()
		framePayloadLen := int(uint32(header[0])<<16 | uint32(header[1])<<8 | uint32(header[2]))

		// Sanity check: HTTP/2 default max frame size is 16384 bytes.
		// Peers can negotiate a larger value via SETTINGS_MAX_FRAME_SIZE (up to
		// 16MB = 1<<24-1). We allow up to 1MB as a conservative upper bound;
		// larger values are almost certainly corrupt data.
		const maxAllowedFramePayload = 1 << 20 // 1 MB
		if framePayloadLen > maxAllowedFramePayload {
			// Corrupt data or mid-stream attachment with unknown HPACK state.
			// Reset to avoid wasting memory on a buffer that will never parse.
			d.log.Debugf("[TLS][HTTP2] oversized frame payload (%d bytes) on key=%s isRequest=%v — resetting",
				framePayloadLen, key, info.isRequest)
			buf.Reset()
			// Also reset the HPACK decoder since we may have partial state,
			// and re-wire the reused Framer to the new decoder.
			if info.isRequest {
				conn.selfDec = hpack.NewDecoder(4096, nil)
				conn.reqFramer.ReadMetaHeaders = conn.selfDec
			} else {
				conn.peerDec = hpack.NewDecoder(4096, nil)
				conn.respFramer.ReadMetaHeaders = conn.peerDec
			}
			return
		}

		totalFrameLen := h2FrameHeaderSize + framePayloadLen
		if buf.Len() < totalFrameLen {
			// Partial frame — wait for the next chunk to arrive.
			// This is the normal case for chunked TLS reads; do NOT reset state.
			break
		}

		// Extract exactly one complete frame from the buffer.
		frameBytes := make([]byte, totalFrameLen)
		_, _ = io.ReadFull(buf, frameBytes) // guaranteed to succeed: buf.Len() >= totalFrameLen

		// Feed the isolated frame into the per-connection reused Framer.
		// We Reset() the backing bytes.Reader to point at the current frame bytes —
		// zero allocation vs. http2.NewFramer(io.Discard, bytes.NewReader(frameBytes))
		// which was responsible for ~40% of total allocations at scale.
		// ReadMetaHeaders remains bound to the connection's HPACK decoder (selfDec /
		// peerDec) from construction; it is only updated when a HPACK reset occurs.
		var framer *http2.Framer
		if info.isRequest {
			conn.reqFramerBuf.Reset(frameBytes)
			framer = conn.reqFramer
		} else {
			conn.respFramerBuf.Reset(frameBytes)
			framer = conn.respFramer
		}

		frame, err := framer.ReadFrame()
		if err != nil {
			// A real framing or HPACK decode error on a complete frame.
			// This is NOT a chunk-boundary issue — we already confirmed the
			// frame is fully present. The most likely cause is mid-stream probe
			// attachment where HPACK tables are already in a non-initial state.
			//
			// Reset the HPACK decoder for this direction so the next properly
			// formed frame (after a reconnect or SETTINGS reset) can parse.
			// Do NOT delete the entire h2Conn: that would wipe the other
			// direction's state and all tracked streams.
			d.log.Debugf("[TLS][HTTP2] frame parse error on key=%s isRequest=%v: %v",
				key, info.isRequest, err)
			if info.isRequest {
				conn.selfDec = hpack.NewDecoder(4096, nil)
				conn.reqFramer.ReadMetaHeaders = conn.selfDec
			} else {
				conn.peerDec = hpack.NewDecoder(4096, nil)
				conn.respFramer.ReadMetaHeaders = conn.peerDec
			}

			// Skip the remaining buffer for this direction — we can't know
			// which bytes are valid after a decode error without the HPACK state.
			buf.Reset()
			return
		}

		d.processH2Frame(conn, frame, info)
	}
}

// processH2Frame dispatches individual HTTP/2 frames to the appropriate handler.
func (d *Dissector) processH2Frame(conn *h2Conn, frame http2.Frame, info streamInfo) {
	switch f := frame.(type) {
	case *http2.MetaHeadersFrame:
		d.processH2Headers(conn, f, info)
	case *http2.DataFrame:
		d.processH2Data(conn, f, info)
	case *http2.RSTStreamFrame:
		// Emit whatever we have on stream reset.
		if s, ok := conn.streams[f.StreamID]; ok {
			d.emitH2Event(s, info.timestamp)
			delete(conn.streams, f.StreamID)
		}
	}
}

func (d *Dissector) processH2Headers(conn *h2Conn, f *http2.MetaHeadersFrame, info streamInfo) {
	sid := f.StreamID
	s, ok := conn.streams[sid]
	if !ok {
		s = &h2Stream{
			streamID: sid,
			ts:       info.timestamp,
			srcIP:    info.srcIP, dstIP: info.dstIP,
			srcPort: info.srcPort, dstPort: info.dstPort,
			cgroupID: info.cgroupID,
			isSSL:    info.isSSL,
			reqHdrs:  make(map[string]string),
			respHdrs: make(map[string]string),
		}
		conn.streams[sid] = s
	}

	// Determine if this HEADERS frame is a request or response from frame CONTENT
	// (not from info.isRequest which is unreliable for HTTP/2 binary frames).
	// HTTP/2 spec: request HEADERS contain ":method", response HEADERS contain ":status".
	isReqFrame := false
	for _, hf := range f.Fields {
		if hf.Name == ":method" {
			isReqFrame = true
			break
		}
		if hf.Name == ":status" {
			isReqFrame = false
			break
		}
	}

	d.log.Debugf("[TLS][HTTP2] HEADERS key=%s streamID=%d isReqFrame=%v endStream=%v fields=%d",
		conn.key, sid, isReqFrame, f.StreamEnded(), len(f.Fields))

	if isReqFrame {
		s.ts = info.timestamp
		for _, hf := range f.Fields {
			switch hf.Name {
			case ":method":
				s.reqMethod = hf.Value
			case ":path":
				s.reqPath = hf.Value
			case ":authority":
				s.reqAuthority = hf.Value
			case "content-type":
				s.contentType = hf.Value
				if strings.HasPrefix(hf.Value, "application/grpc") {
					parts := strings.SplitN(s.reqPath, "/", 3)
					if len(parts) == 3 {
						s.grpcService = parts[1]
						s.grpcMethod = parts[2]
					}
				}
			default:
				s.reqHdrs[hf.Name] = hf.Value
			}
		}
	} else {
		for _, hf := range f.Fields {
			switch hf.Name {
			case ":status":
				s.respStatus = hf.Value
			case "grpc-status":
				if code, err := strconv.ParseInt(hf.Value, 10, 32); err == nil {
					s.grpcStatus = int32(code)
				}
			case "grpc-message":
				s.grpcMessage = hf.Value
			default:
				s.respHdrs[hf.Name] = hf.Value
			}
		}
		if f.StreamEnded() {
			d.emitH2Event(s, info.timestamp)
			delete(conn.streams, sid)
		}
	}
}

func (d *Dissector) processH2Data(conn *h2Conn, f *http2.DataFrame, info streamInfo) {
	s, ok := conn.streams[f.StreamID]
	if !ok {
		return
	}

	// Removed: We now capture the gRPC body (which is binary protobuf).
	// To avoid invalid UTF-8 errors downstream, it will be base64-encoded in emitH2Event.

	data := f.Data()
	d.log.Debugf("[TLS][HTTP2] DATA key=%s streamID=%d isReq=%v len=%d endStream=%v", conn.key, f.StreamID, info.isRequest, len(data), f.StreamEnded())

	if info.isRequest {
		rem := d.cfg.MaxBodySize - s.reqBodyBuf.Len()
		if rem > 0 {
			if len(data) > rem {
				data = data[:rem]
				s.reqTruncated = true
			}
			s.reqBodyBuf.Write(data)
		} else if len(data) > 0 {
			s.reqTruncated = true
		}
	} else {
		rem := d.cfg.MaxBodySize - s.respBodyBuf.Len()
		if rem > 0 {
			if len(data) > rem {
				data = data[:rem]
				s.respTruncated = true
			}
			s.respBodyBuf.Write(data)
		} else if len(data) > 0 {
			s.respTruncated = true
		}
		if f.StreamEnded() {
			d.emitH2Event(s, info.timestamp)
			delete(conn.streams, f.StreamID)
		}
	}
}

// emitH2Event builds and delivers a pb.APIEvent for a completed HTTP/2 stream.
func (d *Dissector) emitH2Event(s *h2Stream, respTs time.Time) {
	if s.reqMethod == "" && s.reqPath == "" {
		d.log.Debugf("[TLS][HTTP2] DROP emitH2Event: incomplete stream src=%s:%d dst=%s:%d (no method or path)",
			s.srcIP, s.srcPort, s.dstIP, s.dstPort)
		return // incomplete — drop
	}
	dstLabel := s.dstIP
	if fqdn := d.svcFn(dstLabel); fqdn != "" {
		dstLabel = fqdn
	}
	proto := "HTTP/2"
	if strings.HasPrefix(s.contentType, "application/grpc") {
		proto = "gRPC"
	}

	statusCode := int32(0)
	if s.respStatus != "" {
		if code, err := strconv.ParseInt(s.respStatus, 10, 32); err == nil {
			statusCode = int32(code)
		}
	}

	reqHdrs := s.reqHdrs
	if reqHdrs == nil {
		reqHdrs = make(map[string]string)
	}
	if s.reqMethod != "" {
		reqHdrs[":method"] = s.reqMethod
	}
	if s.reqPath != "" {
		reqHdrs[":path"] = s.reqPath
	}
	if s.reqAuthority != "" {
		reqHdrs[":authority"] = s.reqAuthority
	}
	reqHdrs[":scheme"] = "http"
	if s.isSSL {
		reqHdrs[":scheme"] = "https"
	}

	respHdrs := s.respHdrs
	if respHdrs == nil {
		respHdrs = make(map[string]string)
	}
	if s.respStatus != "" {
		respHdrs[":status"] = s.respStatus
	}

	grpcMsg := s.grpcMessage
	if grpcMsg == "" && s.grpcStatus == 0 && strings.HasPrefix(s.contentType, "application/grpc") {
		grpcMsg = "OK"
	}

	reqBodyStr := s.reqBodyBuf.String()
	respBodyStr := s.respBodyBuf.String()

	// If it's gRPC, the body is binary protobuf. We base64-encode it to prevent
	// invalid UTF-8 errors in downstream marshaling layers.
	isGrpc := strings.HasPrefix(s.contentType, "application/grpc")
	if isGrpc {
		reqBody := s.reqBodyBuf.Bytes()
		if len(reqBody) > 0 {
			parser := grpc.NewParser()
			msg, _, err := parser.ParseMessage(reqBody, reqHdrs)
			if err == nil && msg != nil && msg.Body != "" {
				reqBodyStr = msg.Body
			} else {
				reqBodyStr = base64.StdEncoding.EncodeToString(reqBody)
			}
		}

		respBody := s.respBodyBuf.Bytes()
		if len(respBody) > 0 {
			parser := grpc.NewParser()
			msg, _, err := parser.ParseMessage(respBody, respHdrs)
			if err == nil && msg != nil && msg.Body != "" {
				respBodyStr = msg.Body
			} else {
				respBodyStr = base64.StdEncoding.EncodeToString(respBody)
			}
		}
	} else {
		if s.reqBodyBuf.Len() > 0 {
			reqBodyStr = base64.StdEncoding.EncodeToString(s.reqBodyBuf.Bytes())
		}
		if s.respBodyBuf.Len() > 0 {
			respBodyStr = base64.StdEncoding.EncodeToString(s.respBodyBuf.Bytes())
		}
	}
	if s.reqTruncated && reqBodyStr != "" && !strings.HasSuffix(reqBodyStr, bodyTruncatedSuffix) {
		reqBodyStr += bodyTruncatedSuffix
	}
	if s.respTruncated && respBodyStr != "" && !strings.HasSuffix(respBodyStr, bodyTruncatedSuffix) {
		respBodyStr += bodyTruncatedSuffix
	}

	var latencyMs uint32
	if !s.ts.IsZero() && !respTs.IsZero() {
		if dur := respTs.Sub(s.ts); dur >= 0 {
			latencyMs = uint32(dur.Milliseconds())
		}
	}

	evt := &pb.APIEvent{
		Source: &pb.Workload{
			Ip:   s.srcIP,
			Port: int32(s.srcPort),
		},
		Destination: &pb.Workload{
			Ip:   dstLabel,
			Port: int32(s.dstPort),
		},
		Request: &pb.Request{
			Method:      s.reqMethod,
			Path:        s.reqPath,
			Headers:     reqHdrs,
			Body:        capString(reqBodyStr, d.cfg.MaxBodySize),
			GrpcService: s.grpcService,
			GrpcMethod:  s.grpcMethod,
			ContentType: s.contentType,
		},
		Response: &pb.Response{
			StatusCode:        statusCode,
			Headers:           respHdrs,
			Body:              capString(respBodyStr, d.cfg.MaxBodySize),
			GrpcStatusCode:    s.grpcStatus,
			GrpcStatusMessage: grpcMsg,
		},
		Protocol:  proto,
		LatencyMs: latencyMs,
	}
	if d.handler != nil {
		d.log.Debugf("[TLS][HTTP2] EMIT proto=%s streamID=%d method=%s path=%s status=%s src=%s:%d dst=%s:%d ssl=%v",
			proto, s.streamID, s.reqMethod, s.reqPath, s.respStatus,
			s.srcIP, s.srcPort, s.dstIP, s.dstPort, s.isSSL)
		d.handler(evt, uint64(s.streamID))
	}
}

// ============================================================================
// Helpers
// ============================================================================

func headersToMap(hdr http.Header) map[string]string {
	m := make(map[string]string, len(hdr))
	for k, vs := range hdr {
		m[k] = strings.Join(vs, ", ")
	}
	return m
}

const bodyTruncatedSuffix = "... [truncated]"

func (d *Dissector) readBody(body io.ReadCloser, contentLength int64) string {
	if body == nil {
		return ""
	}
	defer body.Close()
	limit := int64(d.cfg.MaxBodySize)
	if limit <= 0 {
		limit = 4096
	}
	// Read up to limit+1 bytes so we can distinguish an exact-length body from
	// a body truncated at MaxBodySize.
	lr := io.LimitReader(body, limit+1)
	b, err := io.ReadAll(lr)
	truncated := false
	if int64(len(b)) > limit {
		b = b[:limit]
		truncated = true
	}
	if err != nil {
		if len(b) > 0 && errors.Is(err, io.ErrUnexpectedEOF) {
			truncated = true
		} else if len(b) == 0 {
			return ""
		} else {
			return ""
		}
	}
	if !truncated && contentLength > 0 && int64(len(b)) < contentLength && len(b) > 0 {
		truncated = true
	}
	if len(b) == 0 {
		return ""
	}
	if truncated {
		return string(b) + bodyTruncatedSuffix
	}
	return string(b)
}

func capString(s string, max int) string {
	if max <= 0 {
		return s
	}
	if strings.HasSuffix(s, bodyTruncatedSuffix) {
		raw := s[:len(s)-len(bodyTruncatedSuffix)]
		if len(raw) > max {
			return raw[:max] + bodyTruncatedSuffix
		}
		return s
	}
	if len(s) > max {
		return s[:max] + bodyTruncatedSuffix
	}
	return s
}

// isHTTPRequest peeks at the payload bytes to decide if this is an HTTP
// request (starts with a known HTTP method) vs a response ("HTTP/") vs
// something else (binary proto, etc).
// This is far more reliable than using Direction alone, because Direction
// reflects the packet direction from the pod's perspective (egress/ingress),
// not whether it is a client or server — a pod can receive requests (ingress)
// and a client pod sends them (egress).
func isHTTPRequest(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	methods := []string{"GET ", "POST", "PUT ", "DELE", "HEAD", "OPTI", "PATC", "CONN", "TRAC", "PRI "}
	for _, m := range methods {
		if len(payload) >= len(m) && string(payload[:len(m)]) == m {
			return true
		}
	}
	return false
}

// extractTransportPayload parses a raw IP packet (from PacketsPoller.RawPacket.Data)
// to extract TCP or UDP payload bytes and connection metadata.
func extractTransportPayload(pkt *poller.RawPacket) (streamInfo, []byte, error) {
	data := pkt.Data
	if len(data) < 20 {
		return streamInfo{}, nil, fmt.Errorf("packet too short for IP header")
	}

	const (
		ethPIP   = 0x0800
		ethPIPv6 = 0x86DD
	)

	switch pkt.IPHdrType {
	case ethPIP:
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || len(data) < ihl+20 {
			return streamInfo{}, nil, fmt.Errorf("invalid IPv4 header")
		}
		proto := data[9]
		if proto != 6 && proto != 17 { // TCP=6, UDP=17
			return streamInfo{}, nil, fmt.Errorf("not TCP/UDP (proto=%d)", proto)
		}
		srcIP := ipv4String(data[12:16])
		dstIP := ipv4String(data[16:20])
		hdrStart := ihl

		if proto == 6 { // TCP
			if len(data) < hdrStart+20 {
				return streamInfo{}, nil, fmt.Errorf("too short for TCP header")
			}
			srcPort := uint16(data[hdrStart])<<8 | uint16(data[hdrStart+1])
			dstPort := uint16(data[hdrStart+2])<<8 | uint16(data[hdrStart+3])
			dataOffset := int((data[hdrStart+12] >> 4) * 4)
			payloadStart := hdrStart + dataOffset

			var payload []byte
			if payloadStart < len(data) {
				payload = data[payloadStart:]
			}

			info := streamInfo{
				srcIP: srcIP, dstIP: dstIP,
				srcPort: srcPort, dstPort: dstPort, proto: proto,
				cgroupID: pkt.CgroupID, timestamp: pkt.Timestamp, direction: pkt.Direction,
				isRequest: isHTTPRequest(payload),
			}
			return info, payload, nil
		} else { // UDP
			if len(data) < hdrStart+8 {
				return streamInfo{}, nil, fmt.Errorf("too short for UDP header")
			}
			srcPort := uint16(data[hdrStart])<<8 | uint16(data[hdrStart+1])
			dstPort := uint16(data[hdrStart+2])<<8 | uint16(data[hdrStart+3])
			payloadStart := hdrStart + 8

			var payload []byte
			if payloadStart < len(data) {
				payload = data[payloadStart:]
			}

			info := streamInfo{
				srcIP: srcIP, dstIP: dstIP,
				srcPort: srcPort, dstPort: dstPort, proto: proto,
				cgroupID: pkt.CgroupID, timestamp: pkt.Timestamp, direction: pkt.Direction,
				isRequest: false,
			}
			return info, payload, nil
		}

	case ethPIPv6:
		// IPv6 fixed header is 40 bytes.
		if len(data) < 40+20 {
			return streamInfo{}, nil, fmt.Errorf("IPv6 packet too short")
		}
		nextHeader := data[6]
		if nextHeader != 6 && nextHeader != 17 { // TCP=6, UDP=17 (skip extension headers for now)
			return streamInfo{}, nil, fmt.Errorf("IPv6 not TCP/UDP (next=%d)", nextHeader)
		}
		srcIP := fmt.Sprintf("%x:%x:%x:%x:%x:%x:%x:%x",
			uint16(data[8])<<8|uint16(data[9]),
			uint16(data[10])<<8|uint16(data[11]),
			uint16(data[12])<<8|uint16(data[13]),
			uint16(data[14])<<8|uint16(data[15]),
			uint16(data[16])<<8|uint16(data[17]),
			uint16(data[18])<<8|uint16(data[19]),
			uint16(data[20])<<8|uint16(data[21]),
			uint16(data[22])<<8|uint16(data[23]),
		)
		dstIP := fmt.Sprintf("%x:%x:%x:%x:%x:%x:%x:%x",
			uint16(data[24])<<8|uint16(data[25]),
			uint16(data[26])<<8|uint16(data[27]),
			uint16(data[28])<<8|uint16(data[29]),
			uint16(data[30])<<8|uint16(data[31]),
			uint16(data[32])<<8|uint16(data[33]),
			uint16(data[34])<<8|uint16(data[35]),
			uint16(data[36])<<8|uint16(data[37]),
			uint16(data[38])<<8|uint16(data[39]),
		)
		hdrStart := 40

		if nextHeader == 6 { // TCP
			if len(data) < hdrStart+20 {
				return streamInfo{}, nil, fmt.Errorf("IPv6 too short for TCP header")
			}
			srcPort := uint16(data[hdrStart])<<8 | uint16(data[hdrStart+1])
			dstPort := uint16(data[hdrStart+2])<<8 | uint16(data[hdrStart+3])
			dataOffset := int((data[hdrStart+12] >> 4) * 4)
			payloadStart := hdrStart + dataOffset

			var payload []byte
			if payloadStart < len(data) {
				payload = data[payloadStart:]
			}

			info := streamInfo{
				srcIP: srcIP, dstIP: dstIP,
				srcPort: srcPort, dstPort: dstPort, proto: nextHeader,
				cgroupID: pkt.CgroupID, timestamp: pkt.Timestamp, direction: pkt.Direction,
				isRequest: isHTTPRequest(payload),
			}
			return info, payload, nil
		} else { // UDP
			if len(data) < hdrStart+8 {
				return streamInfo{}, nil, fmt.Errorf("IPv6 too short for UDP header")
			}
			srcPort := uint16(data[hdrStart])<<8 | uint16(data[hdrStart+1])
			dstPort := uint16(data[hdrStart+2])<<8 | uint16(data[hdrStart+3])
			payloadStart := hdrStart + 8

			var payload []byte
			if payloadStart < len(data) {
				payload = data[payloadStart:]
			}

			info := streamInfo{
				srcIP: srcIP, dstIP: dstIP,
				srcPort: srcPort, dstPort: dstPort, proto: nextHeader,
				cgroupID: pkt.CgroupID, timestamp: pkt.Timestamp, direction: pkt.Direction,
				isRequest: false,
			}
			return info, payload, nil
		}

	default:
		return streamInfo{}, nil, fmt.Errorf("unsupported IP header type: 0x%x", pkt.IPHdrType)
	}
}

// buildH2APIEvent constructs a pb.APIEvent for an HTTP/2 stream.
// Used by both the old h2Conn path (raw packets) and the new TlsStreamAssembler.
func (d *Dissector) buildH2APIEvent(
	ts time.Time,
	srcIP, dstIP, dstLabel string,
	srcPort, dstPort uint16,
	cgroupID uint64,
	isSSL bool,
	reqMethod, reqPath, contentType string,
	reqHdrs, respHdrs map[string]string,
	reqBodyStr, respBodyStr string,
	statusCode int32,
	proto string,
	grpcService, grpcMethod string,
	grpcStatus int32,
	grpcMsg string,
	latencyMs uint32,
) *pb.APIEvent {
	return &pb.APIEvent{
		Source: &pb.Workload{
			Ip:   srcIP,
			Port: int32(srcPort),
		},
		Destination: &pb.Workload{
			Ip:   dstLabel,
			Port: int32(dstPort),
		},
		Request: &pb.Request{
			Method:      reqMethod,
			Path:        reqPath,
			Headers:     reqHdrs,
			Body:        capString(reqBodyStr, d.cfg.MaxBodySize),
			GrpcService: grpcService,
			GrpcMethod:  grpcMethod,
			ContentType: contentType,
		},
		Response: &pb.Response{
			StatusCode:        statusCode,
			Headers:           respHdrs,
			Body:              capString(respBodyStr, d.cfg.MaxBodySize),
			GrpcStatusCode:    grpcStatus,
			GrpcStatusMessage: grpcMsg,
		},
		Protocol:  proto,
		LatencyMs: latencyMs,
	}
}
