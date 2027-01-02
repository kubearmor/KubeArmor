// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package apiobserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	pb "github.com/kubearmor/api-events-proto/golang"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/cgroup"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/dissector"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/events"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/filter"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/goprobe"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/poller"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/procsocket"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/ssl"
	cfg "github.com/kubearmor/KubeArmor/KubeArmor/config"
	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -cc clang apiObserver ../BPF/api_observer.bpf.c -- -I../BPF -I/usr/include -O2 -g

// ServiceResolver maps a ClusterIP to a K8s service FQDN (e.g.
// "cartservice.online-boutique.svc.cluster.local"). Returns empty
// string when no match found. Injected by the core daemon.
type ServiceResolver func(ip string) string

// APIObserver captures and processes network events via eBPF.
type APIObserver struct {
	Logger *fd.Feeder

	nodeName         string
	k8sEnabled       bool
	resolveServiceFn ServiceResolver
	resolvePodFn     PodResolver

	// BPF compiled objects and attached probe links.
	objs    apiObserverObjects
	links   []io.Closer // lifecycle-level links (kprobes, tracepoints, host SSL)
	linksMu sync.Mutex

	// Per-inode uprobe links for O(1) cleanup on container exit.
	linksByInode   map[uint64][]io.Closer
	linksByInodeMu sync.Mutex

	// Unified /proc scanner for SSL + Go TLS uprobe attachment.
	procWalker *UnifiedProcWalker

	// execWatcher reads BPF ka_found_pid_events (kretprobe/sys_execve)
	// and attaches SSL uprobes immediately when a new process exec's.
	execWatcher *ExecWatcher

	// Probe bookkeeping guarded by attachedMu:
	//   - goAttached: Go TLS uprobes attached per binary inode
	//   - sslProbeState / sslOffsets: OpenSSL uprobes & offsets per library inode
	//   - pidLibInodes / libInodeRefCount: per-PID shared library refcounts so
	//     onPIDGone closes library uprobes only when the last PID using them exits.
	attachedMu       sync.Mutex
	goAttached       map[uint64]bool
	sslProbeState    map[uint64]*sslProbeState
	sslOffsets       map[uint64]sslOffsetsEntry
	pidLibInodes     map[uint32]map[uint64]struct{}
	libInodeRefCount map[uint64]int

	// =======================================================================
	// dual-path packet capture pipeline
	// =======================================================================

	// Path A: plain traffic via cgroup_skb packet sniffer.
	pktsPoller *poller.PacketsPoller // drains ka_pkts_buffer

	// Path B: TLS traffic via OpenSSL/Go uprobes.
	tlsPoller *poller.TlsPoller // drains ks_chunks_buffer

	// sockResolver resolves (PID, FD) → socket addresses for TLS chunks
	// that arrive with family==0 (tcp_kprobe missed this connection).
	// Uses per-process /proc/<pid>/net/tcp[6] with a 5s LRU cache.
	sockResolver *procsocket.Resolver

	// Dissector: protocol dissection for both paths.
	dissect *dissector.Dissector

	// Cgroup controller: manages pod targeting for packet sniffer.
	cgroupCtrl *cgroup.Controller

	// =======================================================================
	// Output and lifecycle
	// =======================================================================

	// Pipeline components.
	filterer *filter.Filterer

	// Event buffer: batches events and flushes periodically.
	eventBuf   []*pb.APIEvent
	eventBufMu sync.Mutex

	// K8s namespace filter configuration.
	nsFilterMode      uint8    // 0=disabled, 1=allowlist, 2=blocklist
	allowedNamespaces []string // K8s namespaces to trace (allowlist mode)
	blockedNamespaces []string // K8s namespaces to block (blocklist mode)
	nsCgroupCache     sync.Map // containerID → cgroupID (uint64) for removal cleanup

	// Runtime-updated excluded ports set (mirrors BPF port_exclusion_map for
	// userspace filtering on TLS connections whose ports came via /proc fallback).
	excludedPorts atomic.Pointer[map[uint16]struct{}]

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Debug pipeline counters (atomic, logged every 30s).
	dbgDissectorCalls int64 // events from dissector handler callback
	dbgFilterPassed   int64 // events that passed all filters
	dbgBuffered       int64 // events added to eventBuf
	dbgFlushed        int64 // events sent to PushAPIEvent
	dbgTlsChunks      int64 // raw TLS chunks received from BPF perf buffer
}

// PodResolver maps a pod IP address to its Kubernetes namespace and pod name.
// Returns empty strings when no match is found. Injected by the core daemon.
type PodResolver func(ip string) (string, string)

// perfBufferSizes is the descending list of per-CPU perf ring buffer sizes
// tried when creating PacketsPoller and TlsPoller readers. Full-RAM nodes
// allocate the 64 MiB ring on the first attempt; memory-constrained VMs fall
// back cleanly instead of failing with ENOMEM and disabling capture.
var perfBufferSizes = []int{
	64 * 1024 * 1024,
	16 * 1024 * 1024,
	4 * 1024 * 1024,
	1 * 1024 * 1024,
}

func newPacketsPollerWithFallback(perfMap *ebpf.Map, onPacket func(*poller.RawPacket)) (*poller.PacketsPoller, int, error) {
	var lastErr error
	for _, size := range perfBufferSizes {
		p, err := poller.NewPacketsPoller(perfMap, onPacket, size)
		if err == nil {
			return p, size, nil
		}
		lastErr = err
		if !errors.Is(err, syscall.ENOMEM) && !strings.Contains(err.Error(), "cannot allocate memory") {
			return nil, 0, err
		}
	}
	return nil, 0, lastErr
}

func newTlsPollerWithFallback(perfMap *ebpf.Map, onChunk func(*events.TlsChunkEvent)) (*poller.TlsPoller, int, error) {
	var lastErr error
	for _, size := range perfBufferSizes {
		p, err := poller.NewTlsPoller(perfMap, onChunk, size)
		if err == nil {
			return p, size, nil
		}
		lastErr = err
		if !errors.Is(err, syscall.ENOMEM) && !strings.Contains(err.Error(), "cannot allocate memory") {
			return nil, 0, err
		}
	}
	return nil, 0, lastErr
}

func NewAPIObserver(node tp.Node, pinpath string, logger *fd.Feeder, svcResolver ServiceResolver, podResolver PodResolver, k8sEnabled bool) (*APIObserver, error) {
	if svcResolver == nil {
		svcResolver = func(ip string) string { return "" }
	}
	if podResolver == nil {
		podResolver = func(ip string) (string, string) { return "", "" }
	}

	ctx, cancel := context.WithCancel(context.Background())
	ao := &APIObserver{
		Logger:           logger,
		nodeName:         node.NodeName,
		k8sEnabled:       k8sEnabled,
		resolveServiceFn: svcResolver,
		resolvePodFn:     podResolver,
		linksByInode:     make(map[uint64][]io.Closer),
		goAttached:       make(map[uint64]bool),
		sslProbeState:    make(map[uint64]*sslProbeState),
		sslOffsets:       make(map[uint64]sslOffsetsEntry),
		pidLibInodes:     make(map[uint32]map[uint64]struct{}),
		libInodeRefCount: make(map[uint64]int),
		sockResolver:     procsocket.New(ctx),
	}
	ao.ctx, ao.cancel = ctx, cancel
	ao.filterer = filter.NewFilterer()
	ao.filterer.SetObserveLoopback(cfg.GlobalCfg.ApiObserveLoopback)

	if err := rlimit.RemoveMemlock(); err != nil {
		ao.Logger.Errf("Error removing rlimit: %v", err)
		return nil, err
	}

	if err := loadApiObserverObjects(&ao.objs, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinpath},
	}); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			ao.Logger.Errf("BPF verifier error: %v", ve)
		}
		ao.Logger.Errf("Error loading API Observer BPF objects: %v", err)
		return nil, err
	}
	ao.Logger.Print("API Observer eBPF objects loaded successfully")

	// Populate port exclusions and namespace filter (written to BPF maps).
	ao.populatePortExclusions()
	ao.populateNsFilter()

	// =========================================================================
	// Path A: plain traffic — cgroup_skb packet sniffer
	// =========================================================================
	// Attach FD resolution tracepoints, TCP kprobes, and connect/accept/close
	// tracepoints. These are REQUIRED for SSL capture — without them,
	// ks_ssl_info.fd stays at -1 and all SSL chunks are dropped.
	if err := ao.attachKsFdTracepoints(); err != nil {
		ao.Logger.Warnf("FD tracepoints partially failed (SSL capture degraded): %v", err)
	} else {
		ao.Logger.Print("FD tracepoints + TCP kprobes attached (SSL address resolution enabled)")
	}

	// Initialize the dissector (protocol parser → pb.APIEvent emitter).
	dissectCfg := dissector.Config{
		MaxBodySize:     16384,
		NodeName:        ao.nodeName,
		ObserveLoopback: cfg.GlobalCfg.ApiObserveLoopback,
	}
	ao.dissect = dissector.New(func(evt *pb.APIEvent, seqID uint64) {
		atomic.AddInt64(&ao.dbgDissectorCalls, 1)
		ao.filterAndEmitFromDissector(evt, seqID)
	}, svcResolver, logger, dissectCfg)

	// Initialize the PacketsPoller for plain traffic.
	var firstPktLogged int32
	pktsPoller, pktsBufSize, pErr := newPacketsPollerWithFallback(
		ao.objs.KaPktsBuffer,
		func(pkt *poller.RawPacket) {
			// Log the first packet received to confirm the BPF→Go pipeline is live.
			if atomic.CompareAndSwapInt32(&firstPktLogged, 0, 1) {
				ao.Logger.Debugf("[PIPELINE] First raw packet received! cgroupID=%d direction=%d iphdr=0x%04x len=%d",
					pkt.CgroupID, pkt.Direction, pkt.IPHdrType, len(pkt.Data))
			}
			ao.dissect.HandleRawPacket(pkt)
		},
	)
	if pErr != nil {
		ao.Logger.Warnf("PacketsPoller init failed (plain traffic disabled): %v", pErr)
	} else {
		ao.pktsPoller = pktsPoller
		pktsPoller.Start()
		ao.Logger.Printf("PacketsPoller started (cgroup_skb plain traffic path, %d MiB/CPU)", pktsBufSize/(1024*1024))
		// Log poller stats every 30s and reap any ephemeral PIDs tracked via ExecWatcher.
		ao.wg.Go(func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					ao.reapDeadTrackedPIDs()
					s := pktsPoller.Stats()
					ao.Logger.Debugf("[STATS] PacketsPoller: chunks_got=%d chunks_handled=%d chunks_lost=%d packets_got=%d packets_err=%d",
						s.ChunksGot, s.ChunksHandled, s.ChunksLost, s.PacketsGot, s.PacketsError)
					ao.Logger.Debugf("[STATS] Pipeline: dissector_calls=%d filter_passed=%d buffered=%d flushed=%d",
						atomic.LoadInt64(&ao.dbgDissectorCalls),
						atomic.LoadInt64(&ao.dbgFilterPassed),
						atomic.LoadInt64(&ao.dbgBuffered),
						atomic.LoadInt64(&ao.dbgFlushed))
					if ao.tlsPoller != nil {
						ts := ao.tlsPoller.Stats()
						ao.Logger.Debugf("[STATS] TlsPoller: chunks_got=%d chunks_handled=%d chunks_lost=%d (total_tls_chunks_received=%d)",
							ts.ChunksGot, ts.ChunksHandled, ts.ChunksLost,
							atomic.LoadInt64(&ao.dbgTlsChunks))
					}
				case <-ao.ctx.Done():
					return
				}
			}
		})
	}

	// Initialize the CgroupController.
	ao.cgroupCtrl = cgroup.New(cgroup.Config{
		CgroupIDsMap:         ao.objs.KaCgroupIds,
		ExcludedCgroupIDsMap: ao.objs.KaExcludedCgroupIds,
		SettingsMap:          ao.objs.KaSettings,
		IngressProg:          ao.objs.KaFilterIngressPackets,
		EgressProg:           ao.objs.KaFilterEgressPackets,
	})

	// Attach cgroup_skb programs to the root cgroup so ALL traffic on the node
	// passes through our BPF filter. Without this attachment the programs are
	// loaded but never invoked — zero packets are intercepted.
	// We use the unified cgroup v2 root (/sys/fs/cgroup or /sys/fs/cgroup/unified).
	if rootPath, err := ao.cgroupCtrl.AttachRoot(); err != nil {
		ao.Logger.Warnf("cgroup_skb: failed to attach to root cgroup (traffic capture disabled): %v", err)
	} else {
		ao.Logger.Printf("cgroup_skb: BPF programs attached to host root cgroup via %s", rootPath)
	}

	// Enable pass-all mode so the BPF filter passes packets from ALL cgroups
	// by default. OnContainerAdded/Removed will still call TargetCgroup to
	// populate ka_cgroup_ids, but those entries are only used in selective mode.
	// In pass-all mode the filter passes everything except ka_excluded_cgroup_ids.
	if err := ao.cgroupCtrl.SetPassAllMode(true); err != nil {
		ao.Logger.Warnf("cgroup_skb: failed to set pass-all mode: %v", err)
	} else {
		ao.Logger.Print("cgroup_skb: pass-all mode enabled (capturing all cgroup traffic)")
	}
	if cfg.GlobalCfg.ApiObserveLoopback {
		if err := ao.cgroupCtrl.SetObserveLoopback(true); err != nil {
			ao.Logger.Warnf("cgroup_skb: failed to set observe-loopback mode: %v", err)
		} else {
			ao.Logger.Print("API Observer: loopback traffic observation enabled (apiObserveLoopback=true)")
		}
	}

	// =========================================================================
	// Path B: TLS traffic — ks_chunks_buffer TLS poller
	// =========================================================================
	var firstTlsChunkLogged int32
	tlsPoller, tlsBufSize, tlsErr := newTlsPollerWithFallback(
		ao.objs.KsChunksBuffer,
		func(chunk *events.TlsChunkEvent) {
			atomic.AddInt64(&ao.dbgTlsChunks, 1)
			if atomic.CompareAndSwapInt32(&firstTlsChunkLogged, 0, 1) {
				ao.Logger.Debugf("[PIPELINE] First TLS chunk received! pid=%d fd=%d len=%d",
					chunk.PID, chunk.FD, len(chunk.Data))
			}
			// If the BPF kprobe chain missed the address (family==0),
			// resolve via /proc/<pid>/net/tcp[6] using the socket inode.
			// This handles connections established before probe attachment
			// and cases where tcp_recvmsg doesn't fire (TLS buffer reuse).
			if chunk.Family == 0 && chunk.FD > 2 {
				if addr := ao.sockResolver.Resolve(chunk.PID, chunk.FD); addr != nil {
					chunk.Family = addr.Family
					if addr.Family == syscall.AF_INET {
						chunk.SrcIP4 = procsocket.IPToUint32(addr.SrcIP)
						chunk.DstIP4 = procsocket.IPToUint32(addr.DstIP)
					} else if addr.Family == syscall.AF_INET6 {
						copy(chunk.SrcIP6[:], addr.SrcIP.To16())
						copy(chunk.DstIP6[:], addr.DstIP.To16())
					}
					chunk.SrcPort = addr.SrcPort
					chunk.DstPort = addr.DstPort
					ao.Logger.Debugf("[PROC] Resolved pid=%d fd=%d → src=%s:%d dst=%s:%d family=%d",
						chunk.PID, chunk.FD,
						addr.SrcIP, addr.SrcPort,
						addr.DstIP, addr.DstPort, addr.Family)
				} else {
					ao.Logger.Debugf("[PROC] Unresolvable pid=%d fd=%d — chunk dropped", chunk.PID, chunk.FD)
					return
				}
			}
			ao.dissect.HandleTlsChunk(chunk)
		},
	)
	if tlsErr != nil {
		ao.Logger.Warnf("TlsPoller init failed (TLS traffic disabled): %v", tlsErr)
	} else {
		ao.tlsPoller = tlsPoller
		tlsPoller.Start()
		ao.Logger.Printf("TlsPoller started (ks_chunks_buffer TLS path, %d MiB/CPU)", tlsBufSize/(1024*1024))
	}

	// =========================================================================
	// Output
	// =========================================================================
	ao.Logger.Debug("API Observer processing components initialized")

	ao.wg.Go(ao.flushLoop)

	// =========================================================================
	// Unified /proc walker for uprobe attachment (OpenSSL + Go crypto/tls)
	// =========================================================================
	ao.procWalker = NewUnifiedProcWalker(
		20*time.Second,
		[]ScannerFunc{
			ao.sslScannerFunc,
			ao.goTLSScannerFunc,
		},
		ao.onPIDGone,
	)
	ao.wg.Go(ao.runProcWalker)

	// =========================================================================
	// SSL uprobe attachment — exec-triggered (complements the proc walker)
	// =========================================================================
	// Attach exec kretprobe so BPF starts emitting events immediately.
	if err := ao.attachExecTracepoints(); err != nil {
		ao.Logger.Warnf("exec tracepoints unavailable (ephemeral SSL capture degraded): %v", err)
	} else {
		ao.Logger.Print("exec tracepoint attached (kretprobe/sys_execve)")
	}

	// Build ExecWatcher — reads ka_found_pid_events perf ring.
	if ao.objs.KaFoundPidEvents != nil {
		ew, ewErr := NewExecWatcher(
			ao.objs.KaFoundPidEvents,
			ao.scanSSLForExec,
			ao.Logger,
		)
		if ewErr != nil {
			ao.Logger.Warnf("ExecWatcher init failed (ephemeral SSL capture degraded): %v", ewErr)
		} else {
			ao.execWatcher = ew
			ao.wg.Go(func() {
				ao.execWatcher.Start(ao.ctx)
			})
			ao.Logger.Print("ExecWatcher started (exec-triggered SSL uprobe attachment)")
		}
	} else {
		ao.Logger.Warnf("ka_found_pid_events map not available — exec watcher disabled (rebuild BPF objects)")
	}

	return ao, nil
}

// attachTracepointOrFallback tries to attach a BPF program via tracepoint first
// (stable kernel ABI), falling back to kprobe if tracefs is unavailable. This
// handles the common case where /sys/kernel/tracing is not mounted in the container.
func (ao *APIObserver) attachTracepointOrFallback(group, name string, prog *ebpf.Program, kprobeFallbacks []string, isRet bool) error {
	// Try tracepoint first (preferred — stable ABI).
	l, err := link.Tracepoint(group, name, prog, nil)
	if err == nil {
		ao.links = append(ao.links, l)
		ao.Logger.Debugf("tracepoint %s/%s attached", group, name)
		return nil
	}
	ao.Logger.Debugf("Tracepoint %s/%s failed: %v — trying kprobe fallback", group, name, err)

	// Fallback to kprobe/kretprobe with multiple arch-specific names.
	for _, kpName := range kprobeFallbacks {
		var kl link.Link
		var kerr error
		if isRet {
			kl, kerr = link.Kretprobe(kpName, prog, nil)
		} else {
			kl, kerr = link.Kprobe(kpName, prog, nil)
		}
		if kerr == nil {
			ao.links = append(ao.links, kl)
			ao.Logger.Debugf("kprobe fallback %s attached (for %s)", kpName, name)
			return nil
		}
	}

	return fmt.Errorf("tracepoint %s/%s and all kprobe fallbacks failed: %w", group, name, err)
}

// attachKsFdTracepoints attaches the kubeshark-ported BPF programs that are
// required for SSL/TLS capture. Three categories:
//
//  1. FD tracepoints (ks_fd_tracepoints.h) — sys_enter_read/write/sendto/recvfrom
//     and sys_exit_read/write. These populate the FD field in ks_ssl_info when
//     SSL_write/SSL_read internally calls write()/read(). Without these, all
//     SSL chunks are dropped because info.fd == ks_invalid_fd.
//
//  2. Connect/accept/close tracepoints (ks_connect_tracepoints.h) — sys_enter/exit
//     for connect, accept4, accept (x86_64), and sys_enter_close for FD cleanup.
//
//  3. TCP kprobes (ks_tcp_kprobes.h) — tcp_sendmsg/tcp_recvmsg. These populate
//     the source/destination IP+port in ks_ssl_info from struct sock.
//
// Each tracepoint is tried first; on failure, we fall back to kprobe/kretprobe
// with arch-specific symbol names. This removes the hard dependency on tracefs.
func (ao *APIObserver) attachKsFdTracepoints() error {
	var firstErr error

	// FD resolution: entry tracepoints (sys_enter_*) → kprobe fallback.
	fdEntryProbes := []struct {
		group, name    string
		prog           *ebpf.Program
		kprobeFallback []string
	}{
		{
			"syscalls", "sys_enter_read", ao.objs.KsSysEnterRead,
			[]string{"__x64_sys_read", "ksys_read", "__arm64_sys_read"},
		},
		{
			"syscalls", "sys_enter_write", ao.objs.KsSysEnterWrite,
			[]string{"__x64_sys_write", "ksys_write", "__arm64_sys_write"},
		},
		{
			"syscalls", "sys_enter_recvfrom", ao.objs.KsSysEnterRecvfrom,
			[]string{"__x64_sys_recvfrom", "__arm64_sys_recvfrom"},
		},
		{
			"syscalls", "sys_enter_sendto", ao.objs.KsSysEnterSendto,
			[]string{"__x64_sys_sendto", "__arm64_sys_sendto"},
		},
		// sendmsg/recvmsg: required for Java NIO (SocketChannelImpl)
		// and gRPC-C which use these syscalls instead of write/read.
		{
			"syscalls", "sys_enter_sendmsg", ao.objs.KsSysEnterSendmsg,
			[]string{"__x64_sys_sendmsg", "__arm64_sys_sendmsg"},
		},
		{
			"syscalls", "sys_enter_recvmsg", ao.objs.KsSysEnterRecvmsg,
			[]string{"__x64_sys_recvmsg", "__arm64_sys_recvmsg"},
		},
		{
			"syscalls", "sys_enter_writev", ao.objs.KsSysEnterWritev,
			[]string{"__x64_sys_writev", "ksys_writev", "__arm64_sys_writev"},
		},
		{
			"syscalls", "sys_enter_readv", ao.objs.KsSysEnterReadv,
			[]string{"__x64_sys_readv", "ksys_readv", "__arm64_sys_readv"},
		},
		{
			"syscalls", "sys_enter_close", ao.objs.KsSysEnterClose,
			[]string{"__x64_sys_close", "__arm64_sys_close"},
		},
	}

	for _, tp := range fdEntryProbes {
		if err := ao.attachTracepointOrFallback(tp.group, tp.name, tp.prog, tp.kprobeFallback, false); err != nil {
			ao.Logger.Warnf("FD entry %s failed: %v", tp.name, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	// FD resolution: exit tracepoints (sys_exit_*) → kretprobe fallback.
	fdExitProbes := []struct {
		group, name    string
		prog           *ebpf.Program
		kprobeFallback []string
	}{
		{
			"syscalls", "sys_exit_read", ao.objs.KsSysExitRead,
			[]string{"__x64_sys_read", "ksys_read", "__arm64_sys_read"},
		},
		{
			"syscalls", "sys_exit_write", ao.objs.KsSysExitWrite,
			[]string{"__x64_sys_write", "ksys_write", "__arm64_sys_write"},
		},
		{
			"syscalls", "sys_exit_readv", ao.objs.KsSysExitReadv,
			[]string{"__x64_sys_readv", "__arm64_sys_readv"},
		},
		{
			"syscalls", "sys_exit_writev", ao.objs.KsSysExitWritev,
			[]string{"__x64_sys_writev", "__arm64_sys_writev"},
		},
	}

	for _, tp := range fdExitProbes {
		if err := ao.attachTracepointOrFallback(tp.group, tp.name, tp.prog, tp.kprobeFallback, true); err != nil {
			ao.Logger.Warnf("FD exit %s failed: %v", tp.name, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	// Connect/accept: entry tracepoints → kprobe fallback.
	connEntryProbes := []struct {
		group, name    string
		prog           *ebpf.Program
		kprobeFallback []string
	}{
		{
			"syscalls", "sys_enter_accept4", ao.objs.KsSysEnterAccept4,
			[]string{"__x64_sys_accept4", "__sys_accept4", "__arm64_sys_accept4"},
		},
		{
			"syscalls", "sys_enter_connect", ao.objs.KsSysEnterConnect,
			[]string{"__x64_sys_connect", "__arm64_sys_connect"},
		},
	}

	for _, tp := range connEntryProbes {
		if err := ao.attachTracepointOrFallback(tp.group, tp.name, tp.prog, tp.kprobeFallback, false); err != nil {
			ao.Logger.Warnf("connect entry %s failed: %v", tp.name, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	// Connect/accept: exit tracepoints → kretprobe fallback.
	connExitProbes := []struct {
		group, name    string
		prog           *ebpf.Program
		kprobeFallback []string
	}{
		{
			"syscalls", "sys_exit_accept4", ao.objs.KsSysExitAccept4,
			[]string{"__x64_sys_accept4", "__sys_accept4", "do_accept", "__arm64_sys_accept4"},
		},
		{
			"syscalls", "sys_exit_connect", ao.objs.KsSysExitConnect,
			[]string{"__x64_sys_connect", "__arm64_sys_connect"},
		},
	}

	for _, tp := range connExitProbes {
		if err := ao.attachTracepointOrFallback(tp.group, tp.name, tp.prog, tp.kprobeFallback, true); err != nil {
			ao.Logger.Warnf("connect exit %s failed: %v", tp.name, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	// Plain accept() exists on x86_64 (arm64 only has accept4); attach best-effort.
	if err := ao.attachTracepointOrFallback("syscalls", "sys_enter_accept", ao.objs.KsSysEnterAccept, []string{"__x64_sys_accept"}, false); err != nil {
		ao.Logger.Debugf("optional sys_enter_accept unavailable (normal on arm64): %v", err)
	}
	if err := ao.attachTracepointOrFallback("syscalls", "sys_exit_accept", ao.objs.KsSysExitAccept, []string{"__x64_sys_accept"}, true); err != nil {
		ao.Logger.Debugf("optional sys_exit_accept unavailable (normal on arm64): %v", err)
	}

	// TCP kprobes for address resolution (always kprobes, no tracepoint equivalent).
	tcpKprobes := []struct {
		name string
		prog *ebpf.Program
	}{
		{"tcp_sendmsg", ao.objs.KsKprobeTcpSendmsg},
		{"tcp_recvmsg", ao.objs.KsKprobeTcpRecvmsg},
	}

	for _, kp := range tcpKprobes {
		l, err := link.Kprobe(kp.name, kp.prog, nil)
		if err != nil {
			ao.Logger.Warnf("TCP kprobe %s failed: %v", kp.name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ao.links = append(ao.links, l)
		ao.Logger.Debugf("TCP kprobe %s attached", kp.name)
	}

	return firstErr
}

// filterAndEmitFromDissector bridges pb.APIEvent objects produced by the
// dissector pipeline into the existing filter + buffer pipeline.
// It mirrors the final stages of the old enrichAndEmit without needing a
// CorrelatedTrace or DataEvent (those are specific to the old stream pipeline).
func (ao *APIObserver) filterAndEmitFromDissector(evt *pb.APIEvent, seqID uint64) {
	if evt == nil {
		return
	}

	// Loopback and non-routable IP filter (consistent across plaintext & TLS).
	srcIP := ""
	dstIP := ""
	srcPort := int32(0)
	dstPort := int32(0)
	if evt.Source != nil {
		srcIP = evt.Source.Ip
		srcPort = evt.Source.Port
	}
	if evt.Destination != nil {
		dstIP = evt.Destination.Ip
		dstPort = evt.Destination.Port
	}
	if ao.filterer.IsLoopbackTraffic(srcIP, dstIP) {
		ao.Logger.Debugf("[FILTER] DROP loopback src=%s dst=%s", srcIP, dstIP)
		return
	}

	// Userspace port exclusion (covers TLS connections whose ports were resolved
	// via /proc fallback as well as runtime ConfigMap updates).
	if ao.isPortExcluded(srcPort, dstPort) {
		ao.Logger.Debugf("[FILTER] DROP excluded port src=%s:%d dst=%s:%d", srcIP, srcPort, dstIP, dstPort)
		return
	}

	// Path + method filters. Cache GetRequest() to avoid repeated proto traversal.
	path := ""
	method := ""
	ua := ""
	grpcService := ""
	authority := ""
	if req := evt.GetRequest(); req != nil {
		path = req.Path
		method = req.Method
		ua = req.Headers["user-agent"]
		if ua == "" {
			ua = req.Headers["User-Agent"]
		}
		grpcService = req.GrpcService
		authority = req.Headers[":authority"]
	}
	if !ao.filterer.ShouldTraceRequest(path, ua) {
		ao.Logger.Debugf("[FILTER] DROP ShouldTraceRequest=false src=%s dst=%s method=%s path=%s ua=%q",
			srcIP, dstIP, method, path, ua)
		return
	}
	respBody := ""
	if res := evt.GetResponse(); res != nil {
		respBody = res.Body
	}
	if ao.filterer.IsHealthProbe(path, ua, respBody) {
		ao.Logger.Debugf("[FILTER] DROP health probe src=%s dst=%s method=%s path=%s",
			srcIP, dstIP, method, path)
		return
	}

	// Infrastructure traffic filter.
	if ao.filterer.IsInfrastructureTraffic(authority, grpcService) {
		ao.Logger.Debugf("[FILTER] DROP infra traffic src=%s dst=%s authority=%q grpcService=%q",
			srcIP, dstIP, authority, grpcService)
		return
	}

	if evt.Source != nil && ao.resolvePodFn != nil {
		ns, name := ao.resolvePodFn(evt.Source.Ip)
		if ns != "" {
			evt.Source.Namespace = ns
			evt.Source.Name = name
		}
	}
	if evt.Destination != nil && ao.resolvePodFn != nil {
		ns, name := ao.resolvePodFn(evt.Destination.Ip)
		if ns != "" {
			evt.Destination.Namespace = ns
			evt.Destination.Name = name
		}
	}

	srcNS, srcName := "", ""
	if evt.Source != nil {
		srcNS = evt.Source.Namespace
		srcName = evt.Source.Name
	}
	dstNS, dstName := "", ""
	if evt.Destination != nil {
		dstNS = evt.Destination.Namespace
		dstName = evt.Destination.Name
	}

	// Enforce KubeArmor's global untrackedNs list (default: kube-system, kubearmor)
	// unless an endpoint is explicitly requested via apiAllowNamespaces.
	explicitlyAllowed := ao.nsFilterMode == nsFilterAllowlist &&
		((srcNS != "" && slices.Contains(ao.allowedNamespaces, srcNS)) ||
			(dstNS != "" && slices.Contains(ao.allowedNamespaces, dstNS)))
	if !explicitlyAllowed && !ao.filterer.ShouldTraceConnection(srcName, dstName, srcNS, dstNS) {
		ao.Logger.Debugf("[FILTER] DROP untrackedNs srcNS=%q dstNS=%q src=%s dst=%s",
			srcNS, dstNS, srcIP, dstIP)
		return
	}

	// Userspace namespace allow/block enforcement (covers cross-namespace traffic
	// where the peer's cgroup captured the packet or TLS chunk).
	if ao.nsFilterMode != nsFilterDisabled {
		nsDst := dstNS
		if nsDst == "" && evt.Destination != nil {
			nsDst = namespaceFromServiceFQDN(evt.Destination.Ip)
		}
		if ao.shouldDropByNamespace(srcNS, nsDst) {
			ao.Logger.Debugf("[FILTER] DROP namespace srcNS=%q dstNS=%q mode=%d src=%s dst=%s",
				srcNS, nsDst, ao.nsFilterMode, srcIP, dstIP)
			return
		}
	}

	// Deduplication.
	respStatus := ""
	if res := evt.GetResponse(); res != nil {
		respStatus = strconv.FormatInt(int64(res.StatusCode), 10)
	}
	dedupMethod, dedupPath := method, path
	if dnsReq := evt.GetDnsRequest(); dnsReq != nil {
		dedupMethod = dnsReq.QueryType
		dedupPath = dnsReq.QueryName
		if dnsResp := evt.GetDnsResponse(); dnsResp != nil {
			respStatus = "R:" + strconv.FormatInt(int64(dnsResp.Rcode), 10)
		} else {
			respStatus = "Q"
		}
	}
	if ao.filterer.IsDuplicate(srcIP, dstIP, srcPort, dstPort, seqID, dedupMethod, dedupPath, respStatus) {
		ao.Logger.Debugf("[FILTER] DROP duplicate src=%s:%d dst=%s:%d seq=%d method=%s path=%s status=%s",
			srcIP, srcPort, dstIP, dstPort, seqID, dedupMethod, dedupPath, respStatus)
		return
	}

	// Ensure metadata is always set.
	if evt.Metadata == nil {
		evt.Metadata = &pb.Metadata{
			Timestamp:    uint64(time.Now().Unix()),
			NodeName:     ao.nodeName,
			ReceiverName: "KubeArmor",
		}
	}

	ao.Logger.Debugf("[FILTER] PASS src=%s:%d dst=%s:%d seq=%d method=%s path=%s status=%s protocol=%s",
		srcIP, srcPort, dstIP, dstPort, seqID, dedupMethod, dedupPath, respStatus, evt.Protocol)

	atomic.AddInt64(&ao.dbgFilterPassed, 1)
	ao.bufferEvent(evt)
}

// namespaceFromServiceFQDN extracts <ns> from "<svc>.<ns>.svc.cluster.local".
func namespaceFromServiceFQDN(host string) string {
	const suffix = ".svc.cluster.local"
	if !strings.HasSuffix(host, suffix) {
		return ""
	}
	trimmed := strings.TrimSuffix(host, suffix)
	if idx := strings.LastIndexByte(trimmed, '.'); idx >= 0 && idx+1 < len(trimmed) {
		return trimmed[idx+1:]
	}
	return ""
}

// shouldDropByNamespace evaluates userspace namespace allow/block rules against
// the resolved source and destination namespaces.
func (ao *APIObserver) shouldDropByNamespace(srcNS, dstNS string) bool {
	switch ao.nsFilterMode {
	case nsFilterBlocklist:
		if srcNS != "" && slices.Contains(ao.blockedNamespaces, srcNS) {
			return true
		}
		if dstNS != "" && slices.Contains(ao.blockedNamespaces, dstNS) {
			return true
		}
		if srcNS == "" && dstNS == "" && slices.Contains(ao.blockedNamespaces, "host") {
			return true
		}
		return false
	case nsFilterAllowlist:
		if srcNS != "" && slices.Contains(ao.allowedNamespaces, srcNS) {
			return false
		}
		if dstNS != "" && slices.Contains(ao.allowedNamespaces, dstNS) {
			return false
		}
		return true
	default:
		return false
	}
}

// Emit path

func sanitizeUTF8(s string) string {
	return strings.ToValidUTF8(s, "")
}

// sanitizeBody returns a clean body string. Non-printable bodies (raw protobuf
// that wasn't decoded) are replaced with a placeholder to avoid emitting
// binary data to downstream consumers.
// Protobuf bodies use high bytes (0x80+) for field tags and varints which
// form invalid UTF-8 sequences — we detect both cases.
func sanitizeBody(s string) string {
	if s == "" {
		return ""
	}
	const truncSuffix = "... [truncated]"
	truncated := strings.HasSuffix(s, truncSuffix)
	raw := s
	if truncated {
		raw = s[:len(s)-len(truncSuffix)]
	}
	// Check if body has non-printable or high bytes (binary indicator).
	// Control chars (< 0x20, excluding tab/LF/CR) or high bytes (>= 0x80)
	// indicate binary content (protobuf, compressed data, etc.).
	for _, b := range []byte(raw) {
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b >= 0x80 {
			if truncated {
				return fmt.Sprintf("[binary, %d bytes, truncated]", len(raw))
			}
			return fmt.Sprintf("[binary, %d bytes]", len(raw))
		}
	}
	return sanitizeUTF8(s)
}

func sanitizeHeaders(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	res := make(map[string]string, len(m))
	for k, v := range m {
		res[sanitizeUTF8(k)] = sanitizeUTF8(v)
	}
	return res
}

// enrichAndEmit — REMOVED.
// Event enrichment and emission is now handled by filterAndEmitFromDissector,
// which bridges pb.APIEvent objects from the dissector to the feeder.

// maxAPIBodyBytes caps the request/response body size in emitted APIEvents.
// Bodies exceeding this limit are truncated at the protobuf serialization
// layer to prevent oversized gRPC messages to downstream consumers.
const maxAPIBodyBytes = 16384

const eventBufCap = 500

// bufferEvent appends an event to the buffer and triggers a flush if full.
func (ao *APIObserver) bufferEvent(ev *pb.APIEvent) {
	atomic.AddInt64(&ao.dbgBuffered, 1)
	ao.eventBufMu.Lock()
	ao.eventBuf = append(ao.eventBuf, ev)
	flush := len(ao.eventBuf) >= eventBufCap
	ao.eventBufMu.Unlock()
	if flush {
		ao.flushEvents()
	}
}

// deepSanitizeEvent ensures every string field in a pb.APIEvent is valid UTF-8.
// This is a last-ditch guard before the gRPC marshal layer, which panics/errors
// on invalid UTF-8 in protobuf string fields.
//
// pb.Request.Headers and pb.Response.Headers are map[string]string.
func deepSanitizeEvent(ev *pb.APIEvent) {
	if ev == nil {
		return
	}
	ev.Protocol = sanitizeUTF8(ev.Protocol)
	if req := ev.GetRequest(); req != nil {
		r := req
		r.Method = sanitizeUTF8(r.Method)
		r.Path = sanitizeUTF8(r.Path)
		r.Body = sanitizeBody(r.Body)
		r.GrpcService = sanitizeUTF8(r.GrpcService)
		r.GrpcMethod = sanitizeUTF8(r.GrpcMethod)
		r.ContentType = sanitizeUTF8(r.ContentType)
		if len(r.Headers) > 0 {
			clean := make(map[string]string, len(r.Headers))
			for k, v := range r.Headers {
				clean[sanitizeUTF8(k)] = sanitizeUTF8(v)
			}
			r.Headers = clean
		}
	}
	if res := ev.GetResponse(); res != nil {
		r := res
		r.Body = sanitizeBody(r.Body)
		r.GrpcStatusMessage = sanitizeUTF8(r.GrpcStatusMessage)
		if len(r.Headers) > 0 {
			clean := make(map[string]string, len(r.Headers))
			for k, v := range r.Headers {
				clean[sanitizeUTF8(k)] = sanitizeUTF8(v)
			}
			r.Headers = clean
		}
	}
	if dq := ev.DnsRequest; dq != nil {
		dq.QueryName = sanitizeUTF8(dq.QueryName)
		dq.QueryType = sanitizeUTF8(dq.QueryType)
	}
	if dr := ev.DnsResponse; dr != nil {
		dr.RcodeName = sanitizeUTF8(dr.RcodeName)
		for i, ip := range dr.ResolvedIps {
			dr.ResolvedIps[i] = sanitizeUTF8(ip)
		}
	}
	if ev.Source != nil {
		ev.Source.Ip = sanitizeUTF8(ev.Source.Ip)
	}
	if ev.Destination != nil {
		ev.Destination.Ip = sanitizeUTF8(ev.Destination.Ip)
	}
}

// flushEvents drains the buffer and pushes all events to the feeder.
func (ao *APIObserver) flushEvents() {
	ao.eventBufMu.Lock()
	batch := ao.eventBuf
	ao.eventBuf = nil
	ao.eventBufMu.Unlock()

	for _, ev := range batch {
		// Final UTF-8 sanitization pass before gRPC serialization.
		// Any binary data (gRPC protobuf bodies, corrupted HPACK values, etc.)
		// that slipped through earlier sanitization is caught here.
		deepSanitizeEvent(ev)
		atomic.AddInt64(&ao.dbgFlushed, 1)
		ao.Logger.PushAPIEvent(ev)
	}
}

// flushLoop periodically flushes buffered events every 5 seconds.
// Launched via ao.wg.Go(ao.flushLoop).
func (ao *APIObserver) flushLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ao.flushEvents()
		case <-ao.ctx.Done():
			ao.flushEvents() // Final drain.
			return
		}
	}
}

// K8s metadata resolution

// appendLink is a thread-safe helper for adding probe links.
// Must be used for all link appends from goroutines (SSL scanner, Go probe scanner, etc.).
func (ao *APIObserver) appendLink(l io.Closer) {
	ao.linksMu.Lock()
	ao.links = append(ao.links, l)
	ao.linksMu.Unlock()
}

// appendLinkForInode stores a probe link indexed by binary inode.
// Used for uprobe links that need per-inode lifecycle management
// (cleanup on container exit via the unified proc walker).
func (ao *APIObserver) appendLinkForInode(inode uint64, l io.Closer) {
	ao.linksByInodeMu.Lock()
	ao.linksByInode[inode] = append(ao.linksByInode[inode], l)
	ao.linksByInodeMu.Unlock()
}

// ---------------------------------------------------------------------------
// Unified proc walker: scanner callbacks + lifecycle
// ---------------------------------------------------------------------------

// runProcWalker starts the unified /proc walker.
// Launched via ao.wg.Go(ao.runProcWalker).
func (ao *APIObserver) runProcWalker() {
	ao.procWalker.Run(ao.ctx)
}

// sslProbeState tracks uprobe attachment for one SSL library inode.
type sslProbeState struct {
	attached bool // uprobes are live
	busy     bool // an attach is in flight on another goroutine
	attempts int  // failed attempts so far (capped to avoid retry storms)
}

// maxSSLAttachAttempts bounds retries for a library whose attach keeps failing.
const maxSSLAttachAttempts = 3

type sslOffsetsEntry struct {
	offsets ssl.SymAddrs
	err     error
}

// trackPIDLibInode records that pid maps shared library inode, incrementing
// its reference count if this (pid, inode) pair was not already recorded.
func (ao *APIObserver) trackPIDLibInode(pid uint32, libInode uint64) {
	if libInode == 0 {
		return
	}
	ao.attachedMu.Lock()
	defer ao.attachedMu.Unlock()
	libs := ao.pidLibInodes[pid]
	if libs == nil {
		libs = make(map[uint64]struct{})
		ao.pidLibInodes[pid] = libs
	}
	if _, seen := libs[libInode]; !seen {
		libs[libInode] = struct{}{}
		ao.libInodeRefCount[libInode]++
	}
}

// markTGIDTracked registers tgid in the BPF ks_tracked_tgids allowlist so
// syscall FD tracepoints and TCP kprobes track its socket I/O.
func (ao *APIObserver) markTGIDTracked(tgid uint32) {
	if ao.objs.KsTrackedTgids == nil || tgid == 0 {
		return
	}
	if err := ao.objs.KsTrackedTgids.Put(tgid, uint8(1)); err != nil {
		ao.Logger.Debugf("Failed to add TGID %d to ks_tracked_tgids: %v", tgid, err)
	}
}

// sslOffsetsForInode returns (and caches) the OpenSSL struct offsets for the
// library identified by inode. The ELF .rodata scan runs once per library
// instead of once per process.
func (ao *APIObserver) sslOffsetsForInode(inode uint64, libPath string) (ssl.SymAddrs, error) {
	ao.attachedMu.Lock()
	if e, ok := ao.sslOffsets[inode]; ok {
		ao.attachedMu.Unlock()
		return e.offsets, e.err
	}
	ao.attachedMu.Unlock()

	offsets, err := ssl.OffsetsForLib(libPath)

	ao.attachedMu.Lock()
	ao.sslOffsets[inode] = sslOffsetsEntry{offsets: offsets, err: err}
	ao.attachedMu.Unlock()
	return offsets, err
}

// claimSSLAttach reserves the right to attach uprobes for inode. It returns
// false when the library is already probed, being probed by another goroutine
// (walker and ExecWatcher workers run concurrently), or has failed too often.
func (ao *APIObserver) claimSSLAttach(inode uint64) bool {
	ao.attachedMu.Lock()
	defer ao.attachedMu.Unlock()
	st := ao.sslProbeState[inode]
	if st == nil {
		st = &sslProbeState{}
		ao.sslProbeState[inode] = st
	}
	if st.attached || st.busy || st.attempts >= maxSSLAttachAttempts {
		return false
	}
	st.busy = true
	return true
}

func (ao *APIObserver) finishSSLAttach(inode uint64, ok bool) {
	ao.attachedMu.Lock()
	defer ao.attachedMu.Unlock()
	if st := ao.sslProbeState[inode]; st != nil {
		st.busy = false
		if ok {
			st.attached = true
		} else {
			st.attempts++
		}
	}
}

// sslScannerFunc is the unified walker callback for SSL uprobe attachment.
func (ao *APIObserver) sslScannerFunc(snap ProcSnapshot) error {
	_, err := ao.scanSSLForPID(snap)
	return err
}

// scanSSLForExec is the ExecWatcher callback. Returns done=true when no retry
// is needed (process exited, non-container, or SSL libs already discovered).
func (ao *APIObserver) scanSSLForExec(snap ProcSnapshot) (bool, error) {
	return ao.scanSSLForPID(snap)
}

// scanSSLForPID scans a single PID for OpenSSL/BoringSSL libraries, writes
// per-TGID symaddrs and tracked-TGID entries, and attaches uprobes once per
// library inode. Returns done=false only when the PID is a live container
// process with no SSL libraries mapped yet (so ExecWatcher can retry after
// ld.so finishes mapping shared objects).
func (ao *APIObserver) scanSSLForPID(snap ProcSnapshot) (bool, error) {
	pid := int(snap.PID)
	if pid <= 1 || ssl.IsSelfProcess(pid) || ssl.IsInfraProcess(pid) {
		return true, nil
	}

	// In Kubernetes mode, only scan containerized processes so host-level
	// node daemons (kubelet, sshd, etc.) are skipped. In VM/bare-metal mode
	// (!k8sEnabled), native host processes ARE observed alongside any
	// un-orchestrated containers.
	if ao.k8sEnabled {
		cgroupPath := fmt.Sprintf("%s/%d/cgroup", ssl.ProcRoot, pid)
		data, err := os.ReadFile(cgroupPath) // #nosec G304 -- path is ProcRoot + validated integer PID
		if err != nil {
			ao.Logger.Debugf("[sslScanner] pid=%d: cgroup read failed (%v) — skipping", pid, err)
			return true, nil // process exited
		}
		cgroup := string(data)
		if !strings.Contains(cgroup, "kubepods") &&
			!strings.Contains(cgroup, "docker") &&
			!strings.Contains(cgroup, "containerd") &&
			!strings.Contains(cgroup, "crio") {
			return true, nil // not a container PID — skip silently
		}
		ao.Logger.Debugf("[sslScanner] pid=%d: container cgroup detected — scanning for SSL libs", pid)
	} else {
		if !ssl.PidExists(pid) {
			return true, nil
		}
		ao.Logger.Debugf("[sslScanner] pid=%d: VM/host mode — scanning for SSL libs", pid)
	}

	// Discover SSL libraries in this PID's address space.
	matches := ssl.DiscoverSSLLibsForPID(pid)
	if len(matches) == 0 {
		ao.Logger.Debugf("[sslScanner] pid=%d (container) — no SSL libraries found in /proc/%d/maps", pid, pid)
		return false, nil
	}
	ao.Logger.Debugf("[SSL] pid=%d — found %d SSL lib(s): %v", pid, len(matches),
		func() []string {
			paths := make([]string, len(matches))
			for i, m := range matches {
				paths[i] = m.CanonicalPath
				if paths[i] == "" {
					paths[i] = m.LibSSLPath
				}
			}
			return paths
		}())

	// Register this TGID in ks_tracked_tgids so FD tracepoints and TCP kprobes
	// capture socket FDs and peer addresses for it.
	ao.markTGIDTracked(uint32(pid))

	for _, m := range matches {
		// Allow fast exit during shutdown.
		select {
		case <-ao.ctx.Done():
			return true, nil
		default:
		}

		inode := ao.getFileInode(m.LibSSLPath)
		if inode == 0 {
			ao.Logger.Warnf("[SSL] pid=%d — cannot get inode for %s (file gone?)", pid, m.LibSSLPath)
			continue
		}

		// Record shared-library inode usage for per-inode refcounted cleanup in onPIDGone.
		ao.trackPIDLibInode(uint32(pid), inode)

		// Always write symaddrs for this PID — this MUST happen regardless of
		// whether the uprobe was already installed. The ssl_symaddrs BPF map is
		// keyed by TGID, so every process needs its own entry.
		offsetPath := m.CanonicalPath
		if offsetPath == "" {
			offsetPath = m.LibSSLPath
		}
		symAddrs, symErr := ao.sslOffsetsForInode(inode, offsetPath)
		if symErr == nil {
			type bpfSSLSymaddrs struct {
				SSLRBIOOffset int32
				BIONumOffset  int32
			}
			bpfOffsets := bpfSSLSymaddrs{
				SSLRBIOOffset: symAddrs.SSLRBIOOffset,
				BIONumOffset:  symAddrs.BIONumOffset,
			}
			if putErr := ao.objs.SslSymaddrs.Put(uint32(pid), bpfOffsets); putErr != nil {
				ao.Logger.Warnf("SSL: failed to write symaddrs for PID %d: %v", pid, putErr)
			} else {
				ao.Logger.Debugf("SSL symaddrs populated for PID %d (rbio=0x%x bio_num=0x%x lib=%s)",
					pid, symAddrs.SSLRBIOOffset, symAddrs.BIONumOffset, offsetPath)
			}
		} else {
			if m.Matcher.SearchType == ssl.MatchExecutable {
				ao.Logger.Debugf("SSL: symaddrs not needed for %s (PID %d, memory-BIO path): %v", offsetPath, pid, symErr)
			} else {
				ao.Logger.Warnf("SSL: cannot get offsets for %s (PID %d): %v", offsetPath, pid, symErr)
			}
		}

		// Uprobes are per-binary: attach once per library inode.
		if !ao.claimSSLAttach(inode) {
			ao.Logger.Debugf("SSL: %s (PID %d) — library already probed (no new uprobes needed)",
				m.LibSSLPath, pid)
			continue
		}
		links := ao.attachSSLProbesForMatch(m)
		ao.finishSSLAttach(inode, len(links) > 0)
		if len(links) > 0 {
			for _, l := range links {
				ao.appendLinkForInode(inode, l)
			}
			ao.Logger.Debugf("SSL uprobes attached to %s (PID %d, %d probes)",
				m.LibSSLPath, pid, len(links))
		}
	}
	return true, nil
}

// goTLSScannerFunc is the unified walker callback for Go crypto/tls uprobe
// attachment (entry uprobes + RET-offset uprobes feeding ks_chunks_buffer).
// Deduplicates uprobe attachment by binary inode so multiple containers
// running the same Go binary share one set of uprobes.
func (ao *APIObserver) goTLSScannerFunc(snap ProcSnapshot) error {
	target := goprobe.ScanBinary(uint32(snap.PID), snap.HostPath, snap.Inode)
	if target == nil || target.Inode == 0 {
		return nil
	}

	// Only attach if this binary actually has Go crypto/tls symbols.
	_, hasWrite := target.Symbols["go_tls_write"]
	_, hasRead := target.Symbols["go_tls_read"]
	if !hasWrite && !hasRead {
		return nil
	}

	// Exclude Docker and Containerd from being uprobed.
	if ssl.IsInfraProcess(int(target.PID)) {
		return nil
	}

	// Populate per-TGID BPF maps (ks_go_tls_fd_offsets + ks_tracked_tgids).
	ao.populateGoBPFMaps(*target)

	// Deduplicate uprobe attachment by binary inode (not per-PID path).
	ao.attachedMu.Lock()
	if ao.goAttached[target.Inode] {
		ao.attachedMu.Unlock()
		return nil
	}
	ao.attachedMu.Unlock()

	ex, err := link.OpenExecutable(target.BinaryPath)
	if err != nil {
		ao.Logger.Warnf("Failed to open Go binary %s: %v", target.BinaryPath, err)
		return nil
	}

	tlsEntryProbes := map[string]*ebpf.Program{
		"go_tls_write": ao.objs.KaUprobeGoTlsWrite,
		"go_tls_read":  ao.objs.KaUprobeGoTlsRead,
	}

	probeCount := 0
	for shortID, prog := range tlsEntryProbes {
		addr, ok := target.Symbols[shortID]
		if !ok {
			continue
		}
		select {
		case <-ao.ctx.Done():
			return nil
		default:
		}
		l, err := attachUprobeWithFallback(ex, target.BinaryPath, "", prog, addr)
		if err != nil {
			ao.Logger.Warnf("Failed to attach uprobe %s at 0x%x on %s: %v",
				shortID, addr, target.BinaryPath, err)
		} else {
			ao.appendLinkForInode(target.Inode, l)
			probeCount++
		}
	}

	// Attach Go TLS ret-probes at disassembled ret instruction offsets.
	if target.GoTlsOffsets != nil {
		probeCount += ao.attachGoTlsRetProbes(ex, *target)
	}

	if probeCount > 0 {
		ao.attachedMu.Lock()
		ao.goAttached[target.Inode] = true
		ao.attachedMu.Unlock()
		ao.Logger.Debugf("Attached %d Go TLS uprobes on %s (PID %d, inode %d)",
			probeCount, target.BinaryPath, target.PID, target.Inode)
	}
	return nil
}

// closeLinksForInode removes and closes all uprobe links associated with inode.
func (ao *APIObserver) closeLinksForInode(pid uint32, inode uint64) {
	ao.linksByInodeMu.Lock()
	links := ao.linksByInode[inode]
	delete(ao.linksByInode, inode)
	ao.linksByInodeMu.Unlock()

	for _, l := range links {
		if err := l.Close(); err != nil {
			ao.Logger.Warnf("onPIDGone: failed to close link for PID %d inode %d: %v",
				pid, inode, err)
		}
	}
	if len(links) > 0 {
		ao.Logger.Debugf("onPIDGone: cleaned up %d links for PID %d (inode %d)",
			len(links), pid, inode)
	}
}

// onPIDGone is called by the unified proc walker when a previously cached PID
// no longer exists (or re-exec'd with a new inode). Drops per-TGID BPF entries
// and closes uprobe links for any executable or shared-library inode whose
// last process just exited.
func (ao *APIObserver) onPIDGone(pid uint32, snap ProcSnapshot) {
	// Always drop per-TGID BPF map entries for the exited process.
	defer func() {
		_ = ao.objs.SslSymaddrs.Delete(pid)
		_ = ao.objs.KsGoTlsFdOffsets.Delete(pid)
		if ao.objs.KsTrackedTgids != nil {
			_ = ao.objs.KsTrackedTgids.Delete(pid)
		}
	}()

	// 1. Release shared-library inode references held by this PID.
	var deadLibInodes []uint64
	ao.attachedMu.Lock()
	if libs, ok := ao.pidLibInodes[pid]; ok {
		delete(ao.pidLibInodes, pid)
		for libInode := range libs {
			ao.libInodeRefCount[libInode]--
			if ao.libInodeRefCount[libInode] <= 0 {
				delete(ao.libInodeRefCount, libInode)
				delete(ao.sslProbeState, libInode)
				delete(ao.sslOffsets, libInode)
				deadLibInodes = append(deadLibInodes, libInode)
			}
		}
	}
	ao.attachedMu.Unlock()

	for _, libInode := range deadLibInodes {
		ao.closeLinksForInode(pid, libInode)
	}

	// 2. Release executable-inode uprobes (Go TLS, statically-linked SSL) only
	// when no other cached PID is still running the same binary inode.
	if snap.Inode == 0 {
		return
	}
	if ao.procWalker != nil && ao.procWalker.Cache().InodeInUse(snap.Inode) {
		return
	}

	ao.attachedMu.Lock()
	delete(ao.goAttached, snap.Inode)
	delete(ao.sslProbeState, snap.Inode)
	delete(ao.sslOffsets, snap.Inode)
	ao.attachedMu.Unlock()

	ao.closeLinksForInode(pid, snap.Inode)
}

// reapDeadTrackedPIDs cleans up per-TGID BPF map entries and library inode
// refcounts for ephemeral processes tracked via ExecWatcher that exited before
// UnifiedProcWalker ever observed them.
func (ao *APIObserver) reapDeadTrackedPIDs() {
	var deadPIDs []uint32
	ao.attachedMu.Lock()
	for pid := range ao.pidLibInodes {
		if !ssl.PidExists(int(pid)) {
			deadPIDs = append(deadPIDs, pid)
		}
	}
	ao.attachedMu.Unlock()

	for _, pid := range deadPIDs {
		ao.onPIDGone(pid, ProcSnapshot{PID: pid})
	}
}

// attachExecTracepoints attaches kretprobe/sys_execve from exec_trace.h.
// Fires on every successful execve() and emits ka_found_pid_events so
// ExecWatcher can immediately attach SSL uprobes to short-lived processes.
func (ao *APIObserver) attachExecTracepoints() error {
	execveKretprobeNames := []string{
		"__x64_sys_execve",   // x86_64
		"__arm64_sys_execve", // aarch64
		"sys_execve",         // generic fallback
	}
	for _, name := range execveKretprobeNames {
		l, err := link.Kretprobe(name, ao.objs.KaKretprobeSysExecve, nil)
		if err == nil {
			ao.links = append(ao.links, l)
			ao.Logger.Debugf("exec: kretprobe/%s attached", name)
			return nil
		}
		ao.Logger.Debugf("exec: kretprobe/%s failed: %v", name, err)
	}

	err := fmt.Errorf("kretprobe/sys_execve: all arch names failed")
	ao.Logger.Warnf("exec: %v", err)
	return err
}

// attachSSLProbesForMatch attaches the appropriate SSL uprobe/uretprobe pairs
// for a given library match, choosing the correct BPF programs based on the
// FD access strategy.
func (ao *APIObserver) attachSSLProbesForMatch(m ssl.SSLLibMatch) []link.Link {
	ex, err := link.OpenExecutable(m.LibSSLPath)
	if err != nil {
		ao.Logger.Warnf("SSL: failed to open %s: %v", m.LibSSLPath, err)
		return nil
	}

	var links []link.Link
	isStaticSSL := m.Matcher.SearchType == ssl.MatchExecutable
	// BoringSSL (Netty tcnative, Conscrypt): always try address-based
	// fallback because JNI libraries may not expose standard ELF symbol
	// names that cilium/ebpf can resolve via .dynsym.
	resolveAddr := isStaticSSL || m.Matcher.SocketFDAccess == ssl.SSLFDUserSpaceOffsets

	// One lazily-parsed symbol table shared by every probe pair below.
	syms := ssl.NewSymbolTable(m.LibSSLPath)

	links = append(links, ao.attachSSLProbePair(ex, syms,
		"SSL_write", ao.objs.KsSslWrite, ao.objs.KsSslRetWrite, resolveAddr)...)
	links = append(links, ao.attachSSLProbePair(ex, syms,
		"SSL_read", ao.objs.KsSslRead, ao.objs.KsSslRetRead, resolveAddr)...)
	links = append(links, ao.attachSSLProbePair(ex, syms,
		"SSL_write_ex", ao.objs.KsSslWriteEx, ao.objs.KsSslRetWriteEx, resolveAddr)...)
	links = append(links, ao.attachSSLProbePair(ex, syms,
		"SSL_read_ex", ao.objs.KsSslReadEx, ao.objs.KsSslRetReadEx, resolveAddr)...)

	// SSL_pending — proactive context capture for double-read pattern.
	// SSL_do_handshake — binds SSL* -> FD on read(ServerHello/ClientHello) before first SSL_write.
	// SSL_free — removes SSL* -> FD binding immediately on free to prevent heap-reuse collision.
	singleProbes := []struct {
		sym  string
		prog *ebpf.Program
	}{
		{"SSL_pending", ao.objs.KsSslPending},
		{"SSL_do_handshake", ao.objs.KsSslDoHandshake},
		{"SSL_free", ao.objs.KsSslFree},
	}
	for _, sp := range singleProbes {
		if sp.prog == nil {
			continue
		}
		if l, err := attachUprobeWithFallback(ex, "", sp.sym, sp.prog, 0); err == nil {
			links = append(links, l)
		} else if isStaticSSL {
			if addr, ok := syms.Address(sp.sym); ok {
				if l, err := ex.Uprobe("", sp.prog, &link.UprobeOptions{Address: addr}); err == nil {
					links = append(links, l)
				}
			}
		}
	}

	return links
}

// attachSSLProbePair attaches a uprobe+uretprobe pair for a given symbol.
// If resolveAddr is true, falls back to ELF symbol address resolution for
// statically-linked binaries (e.g. Node.js) where cilium/ebpf can't resolve
// symbols by name.
// Returns attached links (0-2). Failures are logged but not fatal.
func (ao *APIObserver) attachSSLProbePair(
	ex *link.Executable, syms *ssl.SymbolTable, sym string,
	entryProg, retProg *ebpf.Program,
	resolveAddr bool,
) []link.Link {
	var links []link.Link

	if entryProg != nil {
		if l, err := attachUprobeWithFallback(ex, "", sym, entryProg, 0); err == nil {
			links = append(links, l)
		} else if resolveAddr {
			if addr, ok := syms.Address(sym); ok {
				if l, err := ex.Uprobe("", entryProg, &link.UprobeOptions{Address: addr}); err == nil {
					links = append(links, l)
					ao.Logger.Debugf("SSL: uprobe/%s on %s via address 0x%x", sym, syms.Path(), addr)
				} else {
					ao.Logger.Debugf("SSL: uprobe/%s on %s via address 0x%x failed: %v", sym, syms.Path(), addr, err)
				}
			}
		} else {
			ao.Logger.Debugf("SSL: uprobe/%s on %s: %v", sym, syms.Path(), err)
		}
	}
	if retProg != nil {
		l, err := ex.Uretprobe(sym, retProg, nil)
		if err == nil {
			links = append(links, l)
		} else if resolveAddr {
			if addr, ok := syms.Address(sym); ok {
				if l, err := ex.Uretprobe("", retProg, &link.UprobeOptions{Address: addr}); err == nil {
					links = append(links, l)
					ao.Logger.Debugf("SSL: uretprobe/%s on %s via address 0x%x", sym, syms.Path(), addr)
				} else {
					ao.Logger.Debugf("SSL: uretprobe/%s on %s via address 0x%x failed: %v", sym, syms.Path(), addr, err)
				}
			}
		} else {
			ao.Logger.Debugf("SSL: uretprobe/%s on %s: %v", sym, syms.Path(), err)
		}
	}

	return links
}

// getFileInode returns the inode of a file, or 0 on error.
func (ao *APIObserver) getFileInode(path string) uint64 {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return 0
	}
	return stat.Ino
}

// attachGoTlsRetProbes attaches uprobe-at-ret probes for Go crypto/tls.
// For each ret instruction offset found by go_tls_offsets.go, a regular
// uprobe is placed using the _ex BPF programs. Links are tracked per binary
// inode so onPIDGone cleans them up when the last matching process exits.
func (ao *APIObserver) attachGoTlsRetProbes(ex *link.Executable, target goprobe.GoUProbeTarget) int {
	offsets := target.GoTlsOffsets
	if offsets == nil {
		return 0
	}

	probeCount := 0

	// Attach write return probes.
	if offsets.GoWriteOffset != nil {
		for _, exitOff := range offsets.GoWriteOffset.Exits {
			l, err := attachUprobeWithFallback(ex, target.BinaryPath, "", ao.objs.KaUprobeGoTlsWriteEx, exitOff)
			if err != nil {
				ao.Logger.Warnf("Go TLS write_ex at 0x%x on %s: %v", exitOff, target.BinaryPath, err)
				continue
			}
			ao.appendLinkForInode(target.Inode, l)
			probeCount++
		}
		ao.Logger.Debugf("Go TLS write_ex: %d ret probes attached", probeCount)
	}

	// Attach read return probes.
	readCount := 0
	if offsets.GoReadOffset != nil {
		for _, exitOff := range offsets.GoReadOffset.Exits {
			l, err := attachUprobeWithFallback(ex, target.BinaryPath, "", ao.objs.KaUprobeGoTlsReadEx, exitOff)
			if err != nil {
				ao.Logger.Warnf("Go TLS read_ex at 0x%x on %s: %v", exitOff, target.BinaryPath, err)
				continue
			}
			ao.appendLinkForInode(target.Inode, l)
			readCount++
		}
		ao.Logger.Debugf("Go TLS read_ex: %d ret probes attached", readCount)
	}

	return probeCount + readCount
}

// populateGoBPFMaps writes the Go TLS FD offsets and tracked-TGID entry into
// BPF maps for a given target process.
func (ao *APIObserver) populateGoBPFMaps(target goprobe.GoUProbeTarget) {
	if target.Inode == 0 {
		ao.Logger.Warnf("populateGoBPFMaps: no inode for %s, skipping", target.BinaryPath)
		return
	}

	// BPF struct ks_go_tls_symaddrs { u64 conn_data_offset; u64 netfd_sysfd_offset; }
	// Standard Go stdlib layout (all Go >= 1.17):
	//   tls.Conn.conn data pointer: offset 8 (iface second word)
	//   netFD.pfd.Sysfd:           offset 16 (0x10) — after 16-byte fdMutex
	type bpfGoTlsSymaddrs struct {
		ConnDataOffset   uint64
		NetfdSysFdOffset uint64
	}
	tlsOffsets := bpfGoTlsSymaddrs{
		ConnDataOffset:   8,  // tls.Conn.conn iface data ptr at +8
		NetfdSysFdOffset: 16, // netFD.pfd.Sysfd at +0x10
	}
	tgid := uint32(target.PID)
	ao.markTGIDTracked(tgid)
	if err := ao.objs.KsGoTlsFdOffsets.Put(tgid, tlsOffsets); err != nil {
		ao.Logger.Warnf("Failed to update ks_go_tls_fd_offsets for TGID %d: %v", tgid, err)
	} else {
		ao.Logger.Debugf("populateGoBPFMaps: Go TLS fd offsets set for TGID %d (conn_data=8, sysfd=16)", tgid)
	}
}

// isPortExcluded returns true if either srcPort or dstPort is present in the
// runtime excluded-ports set.
func (ao *APIObserver) isPortExcluded(srcPort, dstPort int32) bool {
	ports := ao.excludedPorts.Load()
	if ports == nil || len(*ports) == 0 {
		return false
	}
	if srcPort > 0 && srcPort <= 65535 {
		if _, ok := (*ports)[uint16(srcPort)]; ok {
			return true
		}
	}
	if dstPort > 0 && dstPort <= 65535 {
		if _, ok := (*ports)[uint16(dstPort)]; ok {
			return true
		}
	}
	return false
}

// populatePortExclusions writes user-configured excluded ports into the BPF
// port_exclusion_map and mirrors them into ao.excludedPorts for userspace
// enforcement on the TLS uprobe path. By default no ports are excluded — only
// ports explicitly passed via the apiExcludedPorts flag/config are filtered.
func (ao *APIObserver) populatePortExclusions() {
	excluded := uint8(1)
	count := 0
	portSet := make(map[uint16]struct{})

	if extra := cfg.GlobalCfg.ConfigApiExcludedPorts.Load(); extra != nil {
		if list, ok := extra.([]string); ok {
			for _, s := range list {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				port, err := strconv.ParseUint(s, 10, 16)
				if err != nil {
					ao.Logger.Warnf("Invalid port in apiExcludedPorts: %q", s)
					continue
				}
				p16 := uint16(port)
				portSet[p16] = struct{}{}
				if ao.objs.PortExclusionMap != nil {
					if err := ao.objs.PortExclusionMap.Put(p16, excluded); err != nil {
						ao.Logger.Warnf("Failed to set port_exclusion_map[%d]: %v", port, err)
						continue
					}
				}
				count++
			}
		}
	}

	ao.excludedPorts.Store(&portSet)
	ao.Logger.Printf("Port exclusion map populated: %d ports excluded", count)
}

// SyncPortExclusions clears the BPF port_exclusion_map and connection_filter_cache,
// then re-populates the exclusion map from the current runtime config. This allows
// port exclusions to be changed at runtime without restarting KubeArmor.
func (ao *APIObserver) SyncPortExclusions() {
	if ao == nil {
		return
	}

	// Collect all existing keys first, then delete in a second pass.
	// Mutating a BPF hash map while iterating via NextKey can skip entries.
	var keys []uint16
	iter := ao.objs.PortExclusionMap.Iterate()
	var key uint16
	var val uint8
	for iter.Next(&key, &val) {
		keys = append(keys, key)
	}
	for _, k := range keys {
		_ = ao.objs.PortExclusionMap.Delete(k)
	}
	// Re-populate from current config.
	ao.populatePortExclusions()
	ao.Logger.Print("Port exclusion map re-synced from runtime config")
}

// Namespace filter constants (must match BPF defines in filter_helpers.h).
const (
	nsFilterDisabled  = 0
	nsFilterAllowlist = 1
	nsFilterBlocklist = 2
)

// populateNsFilter sets up the BPF namespace filter based on config flags.
// The filter mode and any static entries (e.g. "host" → cgroup ID 1) are
// written at startup. Dynamic entries are added/removed via OnContainerAdded
// and OnContainerRemoved as containers come and go.
func (ao *APIObserver) populateNsFilter() {
	allow := strings.Trim(strings.TrimSpace(cfg.GlobalCfg.ApiAllowNamespaces), "\"'")
	block := strings.Trim(strings.TrimSpace(cfg.GlobalCfg.ApiBlockNamespaces), "\"'")

	ao.Logger.Printf("Namespace filter: raw config allow=%q block=%q", cfg.GlobalCfg.ApiAllowNamespaces, cfg.GlobalCfg.ApiBlockNamespaces)
	ao.Logger.Printf("Namespace filter: cleaned config allow=%q block=%q", allow, block)

	if allow == "" && block == "" {
		ao.Logger.Print("Namespace filter: disabled (both apiAllowNamespaces and apiBlockNamespaces empty)")
		return
	}

	if allow != "" && block != "" {
		ao.Logger.Warnf("Namespace filter: both apiAllowNamespaces=%q and apiBlockNamespaces=%q set — they are mutually exclusive; disabling filter", allow, block)
		return
	}

	if allow != "" {
		ao.nsFilterMode = nsFilterAllowlist
		for _, ns := range strings.Split(allow, ",") {
			ns = strings.TrimSpace(ns)
			ns = strings.Trim(ns, "\"'") // strip surrounding quotes from config values
			if ns != "" {
				ao.allowedNamespaces = append(ao.allowedNamespaces, ns)
			}
		}
		// In VM/bare-metal mode, host systemd services run in individual cgroups
		// (e.g. /system.slice/*.service) rather than only root cgroup ID 1.
		// When "host" is in allowedNamespaces on a non-K8s host, enforce the
		// allowlist in userspace (shouldDropByNamespace) instead of dropping
		// unknown host cgroups in BPF.
		if !ao.k8sEnabled && slices.Contains(ao.allowedNamespaces, "host") {
			ao.Logger.Printf("Namespace filter: ALLOWLIST mode (userspace for VM host) — tracing namespaces: %v", ao.allowedNamespaces)
			return
		}
		if err := ao.objs.NsFilterConfig.Put(uint32(0), uint8(nsFilterAllowlist)); err != nil {
			ao.Logger.Warnf("Namespace filter: failed to set allowlist mode: %v", err)
			return
		}
		ao.Logger.Printf("Namespace filter: ALLOWLIST mode — tracing namespaces: %v", ao.allowedNamespaces)
	} else {
		ao.nsFilterMode = nsFilterBlocklist
		for _, ns := range strings.Split(block, ",") {
			ns = strings.TrimSpace(ns)
			ns = strings.Trim(ns, "\"'") // strip surrounding quotes from config values
			if ns != "" {
				ao.blockedNamespaces = append(ao.blockedNamespaces, ns)
			}
		}
		if err := ao.objs.NsFilterConfig.Put(uint32(0), uint8(nsFilterBlocklist)); err != nil {
			ao.Logger.Warnf("Namespace filter: failed to set blocklist mode: %v", err)
			return
		}
		ao.Logger.Printf("Namespace filter: BLOCKLIST mode — blocking namespaces: %v", ao.blockedNamespaces)

		// In K8s mode (or when "host" is explicitly blocked), block root cgroup ID 1
		// so host-level K8s daemons (apiserver, kubelet) are dropped early in BPF.
		// In VM mode, host traffic is the primary workload so do not auto-block it.
		if ao.k8sEnabled || slices.Contains(ao.blockedNamespaces, "host") {
			marker := uint8(1)
			if err := ao.objs.NsCgroupMap.Put(uint64(1), marker); err != nil {
				ao.Logger.Warnf("Namespace filter: failed to auto-block host cgroup ID 1: %v", err)
			} else {
				ao.Logger.Print("Namespace filter: auto-blocked host cgroup (root cgroup ID 1)")
			}
		}
	}
}

// OnContainerAdded is called by the core daemon when a container is created.
// It always registers the container's cgroup with the cgroup_skb packet sniffer
// (ka_cgroup_ids map) so traffic capture works. If a namespace filter is also
// configured, it additionally populates the ns_cgroup_map for TLS-level filtering.
func (ao *APIObserver) OnContainerAdded(containerID, k8sNamespace string, pidNS uint32) {
	ao.Logger.Printf("OnContainerAdded called (cid=%.12s, ns=%s, pidNS=%d, nsFilterMode=%d)",
		containerID, k8sNamespace, pidNS, ao.nsFilterMode)

	// Always resolve the cgroup ID — needed for cgroup_skb packet capture.
	cgroupID, err := resolveCgroupIDFromPidNS(pidNS, ao.Logger)
	if err != nil {
		ao.Logger.Warnf("FAILED to resolve cgroup ID for pidNS %d (ns=%s, cid=%.12s): %v", pidNS, k8sNamespace, containerID, err)
		return
	}

	ao.Logger.Printf("Resolved cgroupID=%d for pidNS=%d (ns=%s)", cgroupID, pidNS, k8sNamespace)

	// ── cgroup_skb packet sniffer targeting (always runs) ──
	// Register with the cgroup controller so ka_cgroup_ids BPF map is populated
	// and the cgroup_skb programs actually capture traffic for this container.
	if ao.cgroupCtrl != nil {
		if err := ao.cgroupCtrl.TargetCgroup(cgroupID); err != nil {
			ao.Logger.Warnf("cgroup_skb: failed to target cgroup %d (ns=%s, cid=%.12s): %v", cgroupID, k8sNamespace, containerID, err)
		} else {
			ao.Logger.Debugf("cgroup_skb: targeting cgroup %d for packet capture (ns=%s, cid=%.12s)", cgroupID, k8sNamespace, containerID)
		}
	}

	// Cache containerID → cgroupID for cleanup on removal (always needed).
	ao.nsCgroupCache.Store(containerID, cgroupID)

	// ── Namespace filter (optional, for NsCgroupMap / TLS filtering) ──
	if ao.nsFilterMode != nsFilterDisabled {
		tracked := ao.shouldAddToNsBPFMap(k8sNamespace)
		ao.Logger.Printf("Namespace filter: shouldAddToNsBPFMap(%s) = %v (mode=%d, allow=%v, block=%v)",
			k8sNamespace, tracked, ao.nsFilterMode, ao.allowedNamespaces, ao.blockedNamespaces)
		if tracked {
			marker := uint8(1)
			if err := ao.objs.NsCgroupMap.Put(cgroupID, marker); err != nil {
				ao.Logger.Warnf("Namespace filter: FAILED BPF map Put cgroup %d for ns %s: %v", cgroupID, k8sNamespace, err)
			}
		}
	}

	ao.Logger.Printf("SUCCESS added cgroup %d (ns=%s, pidNS=%d, cid=%.12s)", cgroupID, k8sNamespace, pidNS, containerID)
}

// OnContainerRemoved is called by the core daemon when a container is removed.
// Its cgroup ID is removed from ka_cgroup_ids and optionally from ns_cgroup_map.
func (ao *APIObserver) OnContainerRemoved(containerID string) {
	val, ok := ao.nsCgroupCache.LoadAndDelete(containerID)
	if !ok {
		// Container wasn't tracked.
		return
	}
	cgroupID := val.(uint64)

	// Always remove from cgroup_skb sniffer targeting.
	if ao.cgroupCtrl != nil {
		if err := ao.cgroupCtrl.UntargetCgroup(cgroupID); err != nil {
			ao.Logger.Debugf("cgroup_skb: failed to untarget cgroup %d (cid=%.12s): %v", cgroupID, containerID, err)
		}
	}

	// Remove from namespace filter map if applicable.
	if ao.nsFilterMode != nsFilterDisabled {
		if err := ao.objs.NsCgroupMap.Delete(cgroupID); err != nil {
			ao.Logger.Debugf("Namespace filter: failed to remove cgroup %d (cid=%.12s): %v", cgroupID, containerID, err)
		} else {
			ao.Logger.Debugf("Namespace filter: removed cgroup %d (cid=%.12s)", cgroupID, containerID)
		}
	}
}

// shouldAddToNsBPFMap returns true when the given namespace should have its
// cgroup ID inserted into the BPF namespace filter map.
// In allowlist mode: insert when the namespace IS in the allowed list.
// In blocklist mode: insert when the namespace IS in the blocked list (to block it).
// The naming is intentionally direction-neutral — the BPF map meaning
// changes depending on the filter mode set in NsFilterConfig.
func (ao *APIObserver) shouldAddToNsBPFMap(k8sNamespace string) bool {
	if ao.nsFilterMode == nsFilterAllowlist {
		return slices.Contains(ao.allowedNamespaces, k8sNamespace)
	}
	if ao.nsFilterMode == nsFilterBlocklist {
		return slices.Contains(ao.blockedNamespaces, k8sNamespace)
	}
	return false
}

// resolveCgroupIDFromPidNS finds a running process in the given PID namespace
// and gets its cgroup ID by statting the cgroup root through the process's
// mount namespace.
//
// The key insight: /proc/<pid>/root/sys/fs/cgroup traverses the process's
// mount namespace. In K8s, each container's /sys/fs/cgroup IS its own cgroup
// directory (the cgroup namespace root). Statting it gives us the directory's
// inode, which equals what bpf_get_current_cgroup_id() returns in the kernel.
//
// This avoids the cgroup path parsing problem entirely — cgroup paths from
// /proc/<pid>/cgroup contain relative "../.." components due to cgroup
// namespacing, and the host's cgroup filesystem isn't visible from inside
// the KubeArmor container.
func resolveCgroupIDFromPidNS(pidNS uint32, logger *fd.Feeder) (uint64, error) {
	if pidNS == 0 {
		return 0, fmt.Errorf("pidNS is 0")
	}

	procRoot := cfg.GlobalCfg.ProcFsMount // e.g. "/host/procfs" or "/proc"
	target := fmt.Sprintf("pid:[%d]", pidNS)

	logger.Debugf("Namespace filter [resolve]: scanning procRoot=%s for target=%s", procRoot, target)

	// Scan the host procfs for a process in the target PID namespace.
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, fmt.Errorf("readdir %s: %w", procRoot, err)
	}

	pidCount := 0
	checkedCount := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		// Only consider numeric directories (PIDs).
		pid := entry.Name()
		if pid[0] < '1' || pid[0] > '9' {
			continue
		}
		pidCount++

		// Check if this process is in our target PID namespace.
		nsPath := filepath.Join(procRoot, pid, "ns", "pid")
		nsLink, err := os.Readlink(nsPath)
		if err != nil {
			continue // process may have exited
		}
		checkedCount++

		if nsLink != target {
			continue
		}

		logger.Debugf("Namespace filter [resolve]: MATCH pid=%s nsLink=%s", pid, nsLink)

		// Stat the cgroup root through the process's mount namespace.
		// /proc/<pid>/root/sys/fs/cgroup enters the process's filesystem view
		// where /sys/fs/cgroup is the container's own cgroup directory.
		cgroupDir := filepath.Join(procRoot, pid, "root", "sys", "fs", "cgroup")
		var stat syscall.Stat_t
		if err := syscall.Stat(cgroupDir, &stat); err != nil {
			logger.Debugf("Namespace filter [resolve]: stat(%s) FAILED: %v", cgroupDir, err)
			continue // try next process in the same pidNS
		}
		logger.Debugf("Namespace filter [resolve]: stat(%s) => inode=%d", cgroupDir, stat.Ino)
		return stat.Ino, nil
	}

	return 0, fmt.Errorf("no process found in pidNS %d (scanned %s, %d PIDs found, %d checked)", pidNS, procRoot, pidCount, checkedCount)
}

// Lifecycle
func (ao *APIObserver) DestroyAPIObserver() error {
	if ao == nil {
		return nil
	}
	var cleanupErr error

	// 1. Cancel context — signals all goroutines to exit.
	if ao.cancel != nil {
		ao.cancel()
	}

	// Stop filter resources (DedupCache cleanup goroutine).
	if ao.filterer != nil {
		ao.filterer.Stop()
	}

	// 2. Stop new-pipeline pollers and cgroup controller.
	if ao.tlsPoller != nil {
		if err := ao.tlsPoller.Stop(); err != nil {
			ao.Logger.Err(err.Error())
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if ao.pktsPoller != nil {
		if err := ao.pktsPoller.Stop(); err != nil {
			ao.Logger.Err(err.Error())
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if ao.cgroupCtrl != nil {
		ao.cgroupCtrl.Close()
	}

	// 3. Stop dissector (and its TlsStreamAssembler flush/gc loops) and ExecWatcher.
	if ao.dissect != nil {
		ao.dissect.Close()
	}
	if ao.execWatcher != nil {
		_ = ao.execWatcher.Stop()
	}

	// Wait for all ao.wg goroutines to drain so that they stop accessing feeder
	// state before DestroyFeeder is called by the caller.
	ao.wg.Wait()

	if ao.sockResolver != nil {
		ao.sockResolver.Stop()
	}

	// Close lifecycle-level links (kprobes, tracepoints).
	ao.linksMu.Lock()
	for _, l := range ao.links {
		if err := l.Close(); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	ao.links = nil
	ao.linksMu.Unlock()

	// Close all per-inode uprobe links.
	ao.linksByInodeMu.Lock()
	for _, links := range ao.linksByInode {
		for _, l := range links {
			if err := l.Close(); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			}
		}
	}
	ao.linksByInode = make(map[uint64][]io.Closer)
	ao.linksByInodeMu.Unlock()

	if err := ao.objs.Close(); err != nil {
		cleanupErr = errors.Join(cleanupErr, err)
	}

	return cleanupErr
}

// eNOTSUPP is errno 524 — the Linux kernel's internal "not supported" error
// returned by uprobe_register when the target address contains a trap instruction.
// It is not exported by golang.org/x/sys/unix so we define it directly.
const eNOTSUPP = syscall.Errno(524)

func attachUprobeWithFallback(
	ex *link.Executable,
	binPath string,
	sym string,
	prog *ebpf.Program,
	addr uint64,
) (link.Link, error) {
	var opts *link.UprobeOptions
	if addr != 0 {
		opts = &link.UprobeOptions{Address: addr}
	}

	l, err := ex.Uprobe(sym, prog, opts)
	if err == nil {
		return l, nil
	}

	// Retry at the NEXT INSTRUCTION BOUNDARY (never addr+1, which can land
	// mid-instruction) only when:
	//   (a) we have an explicit address to offset from (addr != 0), AND
	//   (b) the kernel rejected the address as a trap/NOP sled (errno 524), AND
	//   (c) the instruction at addr can be decoded from binPath.
	// When addr==0, cilium/ebpf resolves by symbol name; we have no known
	// base address to offset from, so retrying makes no sense.
	isNotSupp := errors.Is(err, eNOTSUPP) ||
		strings.Contains(err.Error(), "errno 524")

	if addr != 0 && isNotSupp && binPath != "" {
		next, derr := nextInstructionAddr(binPath, addr)
		if derr != nil {
			return nil, fmt.Errorf("%w (no safe retry: %v)", err, derr)
		}
		l2, err2 := ex.Uprobe(sym, prog, &link.UprobeOptions{Address: next})
		if err2 == nil {
			return l2, nil
		}
		// Return the original error — it's more informative than the retry failure.
	}

	return nil, err
}
