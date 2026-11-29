//go:build ignore

// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 Authors of KubeArmor
//
// api_observer.bpf.c — eBPF entry points for the API Observer.
//
// Architecture: dual-path network capture.
//
//   Path A — Plain traffic:
//     cgroup_skb/ingress + cgroup_skb/egress → ka_pkts_buffer (perf array)
//     → Go PacketsPoller → gopacket dissection → pb.APIEvent
//
//   Path B — TLS traffic:
//     OpenSSL uprobes (SSL_write/SSL_read) + Go crypto/tls uprobes
//     → ks_chunks_buffer (perf array) → Go TlsPoller → gopacket dissection
//     → pb.APIEvent
//
//   Path C — Go gRPC/HTTP2 header extraction:
//     uprobes on operateHeaders, handleStream, Invoke, WriteStatus, hpack.WriteField
//     → go_h2_transport_events + go_http2_events + go_h2_single_header_events
//     (ring buffers) → Go header event pipeline
//
//   Path D — gRPC-C (libgrpc.so) for Python/C++/Ruby/PHP/C#:
//     uprobe on grpc_chttp2_maybe_complete_recv_initial_metadata
//     → grpcc_events ring buffer
//

// ARM64 compatibility wrapper:
// If vmlinux.h is dumped from an ARM64 kernel, it defines struct user_pt_regs.
// If vmlinux.h is from an x86 kernel (e.g. checked-in vmlinux.h used during Docker buildx),
// struct user_pt_regs is missing.
// By temporarily aliasing user_pt_regs during shared.h/vmlinux.h inclusion,
// we avoid redefinition errors if it was present, while ensuring a complete definition
// is always available for bpf_tracing.h and uprobe handlers.
#if defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define user_pt_regs __vm_user_pt_regs
#endif

#include "shared.h"

#if defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#undef user_pt_regs

#undef __PT_REGS_CAST
#define __PT_REGS_CAST(x) ((const struct user_pt_regs *)(x))

#ifndef __USER_PT_REGS_DEFINED
#define __USER_PT_REGS_DEFINED
struct user_pt_regs {
    unsigned long long regs[31];
    unsigned long long sp;
    unsigned long long pc;
    unsigned long long pstate;
};
#endif
#endif

#include "apiobserver/common/macros.h"
#include "apiobserver/common/structs.h"
#include "apiobserver/common/maps.h"
#include "apiobserver/filter_helpers.h"
#include "apiobserver/cgroup_target.h"
#include "apiobserver/packet_sniffer.h"

/* SSL capture infrastructure (ks_* probes).
 * These headers define their own SEC() entries inline. */
#include "apiobserver/ks_ssl_common.h"
#include "apiobserver/ks_fd_tracepoints.h"
#include "apiobserver/ks_tcp_kprobes.h"
#include "apiobserver/ks_connect_tracepoints.h"
#include "apiobserver/ks_openssl_uprobes.h"

/* Go crypto/tls uprobes (live TLS capture path). */
#include "apiobserver/go_tls_trace.h"

/* NOTE: Path C (go_http2_trace.h) and Path D (grpc_c_trace.h) header-only
 * probes are intentionally not compiled/attached until a userspace consumer
 * exists; live HTTP/2 and gRPC traffic is captured via cgroup_skb (plain)
 * and OpenSSL/Go-TLS uprobes (TLS) into the dissector pipeline. */

/* Exec-triggered SSL uprobe attachment (Path E).
 * kretprobe/sys_execve emits ka_found_pid_events to userspace so the Go
 * ExecWatcher can attach SSL uprobes within milliseconds of any process
 * starting — catching ephemeral processes (curl, wget, etc.) that the
 * periodic /proc poll would miss. */
#include "apiobserver/exec_trace.h"

// ===========================================================================
// Path A: cgroup_skb packet sniffer (plain / unencrypted traffic)
// Attached to root cgroup via CgroupController.AttachRoot().
// Returns 1 (pass) always — we never drop traffic, only observe.
// ===========================================================================

SEC("cgroup_skb/ingress")
int ka_filter_ingress_packets(struct __sk_buff *skb) {
    return handle_ingress_packets(skb);
}

SEC("cgroup_skb/egress")
int ka_filter_egress_packets(struct __sk_buff *skb) {
    return handle_egress_packets(skb);
}

// ===========================================================================
// Path B: OpenSSL and Go crypto/tls uprobes
// All SEC() entries are defined inline in:
//   ks_openssl_uprobes.h  — ks_ssl_write, ks_ssl_ret_write, ks_ssl_read, etc.
//   go_tls_trace.h        — ka_uprobe_go_tls_{write,read}[_ex]
// ===========================================================================
