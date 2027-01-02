/* SPDX-License-Identifier: GPL-2.0
 * Copyright 2026 Authors of KubeArmor
 *
 * packet_sniffer.h — cgroup_skb packet capture for API Observer.
 *
 * Ported from kubeshark/tracer bpf/packet_sniffer.c (GPL-3.0).
 *
 * Strategy: attach cgroup_skb/ingress + cgroup_skb/egress programs to each
 * targeted pod's cgroup. The kernel calls these for every packet entering or
 * leaving a socket in the cgroup. Packets are chunked (PKT_PART_LEN bytes per
 * perf event) to stay within BPF stack limits and sent via ka_pkts_buffer.
 *
 * Userspace (poller/packets.go) reassembles chunks by packet ID and calls the
 * gopacket dissector pipeline.
 */

#pragma once

#include "common/macros.h"
#include "common/structs.h"
#include "cgroup_target.h"
#include "filter_helpers.h"

/* ---- Packet chunk constants ---- */
/* PKT_PART_LEN must fit in a perf event (≤ 64 KB).
 * We use 4080 bytes: 4096 - 16 bytes for overhead. This gives us
 * 16 full chunks per 64 KB max packet. */
#ifndef PKT_PART_LEN
#define PKT_PART_LEN  4080
#endif

/* Maximum packet length we can handle. 16 chunks × 4080 = ~65 KB.
 * Enough for any Ethernet MTU. */
#ifndef PKT_MAX_LEN
#define PKT_MAX_LEN   (PKT_PART_LEN * 16)
#endif

/* Packet directions — must match Go-side unixpacket.PacketDirection */
#define PKT_DIR_RECEIVED 0
#define PKT_DIR_SENT     1

/* ---- Packet chunk struct ---- */
/* Emitted to ka_pkts_buffer. Userspace reassembles by (id, num). */
struct ka_pkt {
    __u64 timestamp;
    __u64 cgroup_id;
    __u64 id;       /* monotonic per-CPU packet ID */
    __u32 len;      /* bytes in buf[] for this chunk */
    __u32 tot_len;  /* total uncompressed packet length */
    __u32 counter;  /* remaining bytes (decremented as chunks are emitted) */
    __u16 num;      /* chunk sequence number (0-based) */
    __u16 last;     /* 1 if this is the final chunk of the packet */
    __u16 ip_hdr_type; /* ETH_P_IP (0x0800) or ETH_P_IPV6 (0x86DD) */
    __u8  direction;   /* PKT_DIR_RECEIVED or PKT_DIR_SENT */
    __u8  _pad[1];
    __u8  buf[PKT_PART_LEN];
};

/* ---- BPF Maps ---- */

/* Per-CPU scratch space for packet chunk assembly. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, int);
    __type(value, struct ka_pkt);
} ka_pkt_heap SEC(".maps");

/* Separate scratch for the other direction: an ingress softirq can run on
 * top of an in-flight egress program on the same CPU (and vice versa), so
 * the two directions must never share one buffer. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, int);
    __type(value, struct ka_pkt);
} ka_pkt_heap_egress SEC(".maps");

/* Per-CPU monotonic packet ID counter (no global spin lock).
 * Userspace reassembles chunks in per-CPU maps, so per-CPU IDs are unique. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, int);
    __type(value, __u64);
} ka_pkt_id SEC(".maps");

/* Per-packet-ID socket → cgroup mapping (cgroup v1 fallback only). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);   /* socket cookie (bpf_get_socket_cookie) */
    __type(value, __u64); /* cgroup_id */
} ka_socket_cgroups SEC(".maps");

/* Main output buffer: BPF → userspace packet poller.
 * Large perf event array (4096 slots) to handle bursts. */
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(max_entries, 4096);
    __type(key, int);
    __type(value, __u32);
} ka_pkts_buffer SEC(".maps");

/* ---- Protocol constants ---- */
#define ETH_P_IP    0x0800
#define ETH_P_IPV6  0x86DD
#define KA_IPPROTO_TCP 6
#define KA_TCP_CTRL_MASK 0x07 /* FIN (0x01) | SYN (0x02) | RST (0x04) */

/* ---- Internal helpers ---- */

/*
 * ka_is_empty_tcp_ack — returns 1 for TCP segments that have zero L4 payload
 * and none of FIN/SYN/RST set (pure ACKs, window probes, keepalives).
 * Preserves SYN/FIN/RST so userspace can reset stream state on connection
 * boundaries, and preserves all UDP/non-TCP traffic.
 */
static __always_inline int ka_is_empty_tcp_ack(struct __sk_buff *skb)
{
    __u16 proto = bpf_ntohs(skb->protocol);
    __u32 l4_off = 0;

    if (proto == ETH_P_IP) {
        __u8 ip_hdr[10];
        if (bpf_skb_load_bytes(skb, 0, ip_hdr, sizeof(ip_hdr)) != 0)
            return 0;
        if (ip_hdr[9] != KA_IPPROTO_TCP)
            return 0;
        __u32 ihl = (ip_hdr[0] & 0x0f) * 4;
        if (ihl < 20)
            return 0;
        l4_off = ihl;
    } else if (proto == ETH_P_IPV6) {
        __u8 ip6_hdr[7];
        if (bpf_skb_load_bytes(skb, 0, ip6_hdr, sizeof(ip6_hdr)) != 0)
            return 0;
        if (ip6_hdr[6] != KA_IPPROTO_TCP)
            return 0;
        l4_off = 40;
    } else {
        return 0;
    }

    /* TCP data offset is byte 12 (upper nibble * 4); flags is byte 13. */
    __u8 tcp_meta[2];
    if (bpf_skb_load_bytes(skb, l4_off + 12, tcp_meta, sizeof(tcp_meta)) != 0)
        return 0;

    __u32 tcp_hdr_len = (tcp_meta[0] >> 4) * 4;
    if (tcp_hdr_len < 20)
        return 0;

    /* Keep any packet that carries L4 payload or SYN/FIN/RST. */
    if (skb->len > l4_off + tcp_hdr_len)
        return 0;
    if (tcp_meta[1] & KA_TCP_CTRL_MASK)
        return 0;

    return 1;
}

/*
 * ka_save_packet — slice a raw skb into ka_pkt chunks and emit variable-length
 * perf records (header + actual chunk payload bytes only).
 * Uses a per-CPU heap per direction (ka_pkt_heap for ingress,
 * ka_pkt_heap_egress for egress) so nested softirq programs cannot clobber
 * each other's in-flight chunk state.
 */
static __noinline int ka_save_packet(struct __sk_buff *skb, __u64 cgroup_id,
                                     __u8 direction)
{
    int zero = 0;
    int ret  = 0;

    /* Validate packet size before allocating an ID. */
    __u32 tot_len = skb->len;
    if (tot_len == 0 || tot_len > PKT_MAX_LEN)
        return 1;

    /* Allocate monotonic per-CPU packet ID (lock-free). */
    __u64 *pid_ptr = bpf_map_lookup_elem(&ka_pkt_id, &zero);
    if (!pid_ptr)
        return 1;
    __u64 packet_id = ++(*pid_ptr);

    /* Grab per-CPU scratch buffer directly (no hash clone needed). */
    struct ka_pkt *p;
    if (direction == PKT_DIR_SENT)
        p = bpf_map_lookup_elem(&ka_pkt_heap_egress, &zero);
    else
        p = bpf_map_lookup_elem(&ka_pkt_heap, &zero);
    if (!p)
        return 1;

    p->timestamp   = bpf_ktime_get_ns();
    p->cgroup_id   = cgroup_id;
    p->id          = packet_id;
    p->tot_len     = tot_len;
    p->counter     = tot_len;
    p->direction   = direction;
    p->num         = 0;
    p->len         = 0;
    p->last        = 0;
    p->ip_hdr_type = bpf_ntohs(skb->protocol);
    p->_pad[0]     = 0;

#pragma unroll
    for (__u32 i = 0; (i < (PKT_MAX_LEN / PKT_PART_LEN)) && p->counter; i++) {
        __u32 plen = (p->counter <= PKT_PART_LEN) ? p->counter : PKT_PART_LEN;
        p->len     = plen;
        p->num     = i;
        p->counter -= plen;
        p->last    = (p->counter == 0) ? 1 : 0;

        /* Verifier-friendly: branch on exact vs. partial chunk.
         * Note: PKT_PART_LEN (4080) is NOT a power of two, so never mask with
         * (PKT_PART_LEN - 1) = 0xFEF (which clears bit 0x10!). */
        if (plen == PKT_PART_LEN) {
            if (bpf_skb_load_bytes(skb, i * PKT_PART_LEN, &p->buf[0], PKT_PART_LEN) != 0)
                return 1;
        } else {
            if (plen == 0 || plen >= PKT_PART_LEN)
                return 1;
            __u64 rem = (__u64)(plen - 1);
            asm volatile("" : "+r"(rem));
            rem &= 0xFFF;
            if (rem >= PKT_PART_LEN - 1)
                return 1;
            rem += 1;
            if (bpf_skb_load_bytes(skb, i * PKT_PART_LEN, &p->buf[0], rem) != 0)
                return 1;
        }

        /* Emit only header + actual chunk payload bytes (not full 4128B). */
        __u32 out_size = (__u32)offsetof(struct ka_pkt, buf) + (plen & 0xFFF);
        if (out_size < (__u32)offsetof(struct ka_pkt, buf) || out_size > sizeof(struct ka_pkt))
            return 1;
        long err = bpf_perf_event_output(skb, &ka_pkts_buffer, BPF_F_CURRENT_CPU,
                                         p, out_size);
        if (err && !ret)
            ret = (int)err;
    }

    return ret;
}

/*
 * ka_filter_packets — core handler for both ingress and egress hooks.
 *
 * 1. Resolve cgroup ID (cgroup v2: bpf_skb_cgroup_id; v1: socket cookie cache).
 * 2. Check ka_should_target_cgroup().
 * 3. Check port_exclusion_map.
 * 4. Drop payload-less non-control TCP ACKs.
 * 5. Call ka_save_packet() to chunk and emit.
 */
static __always_inline int ka_filter_packets(struct __sk_buff *skb, __u8 direction)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk) return 1; /* pass: not a socket packet */

    /* Cgroup resolution (cgroup v2 fast path avoids touching ka_socket_cgroups). */
    __u64 cgroup_id = bpf_skb_cgroup_id(skb);
    if (cgroup_id == 0) {
        /* Fallback: look up socket-to-cgroup cache (cgroup v1 nodes). */
        __u64 cookie = bpf_get_socket_cookie(skb);
        __u64 *c = bpf_map_lookup_elem(&ka_socket_cgroups, &cookie);
        if (c && *c) {
            cgroup_id = *c;
        } else {
            return 1; /* cannot identify cgroup — skip */
        }
    }

    /* Cgroup targeting & namespace filter check. */
    if (!ka_should_target_cgroup(cgroup_id) || is_ns_filtered_cgroup(cgroup_id)) return 1;

    /* Port exclusion check (BPF-level, loaded from port_exclusion_map). */
    if (ka_is_port_excluded(skb)) return 1;

    /* Skip pure TCP ACKs (no payload and no SYN/FIN/RST). */
    if (ka_is_empty_tcp_ack(skb)) return 1;

    ka_save_packet(skb, cgroup_id, direction);
    return 1; /* always return 1 (pass) for cgroup_skb programs */
}

/* ---- Probe entry points (SEC definitions in api_observer.bpf.c) ---- */

static __always_inline int handle_ingress_packets(struct __sk_buff *skb) {
    return ka_filter_packets(skb, PKT_DIR_RECEIVED);
}

static __always_inline int handle_egress_packets(struct __sk_buff *skb) {
    return ka_filter_packets(skb, PKT_DIR_SENT);
}
