/* SPDX-License-Identifier: GPL-2.0
 * Copyright 2026 Authors of KubeArmor
 *
 * ks_fd_tracepoints.h — Syscall tracepoints for SSL FD resolution.
 * Ported from kubeshark/tracer bpf/fd_tracepoints.c (GPL-3.0)
 *
 * When SSL_write/SSL_read calls the inner write()/read() syscall,
 * these tracepoints fire and capture the FD from the syscall args.
 * The FD is written back into the ssl_info entry in the
 * openssl_write_context or openssl_read_context map.
 *
 * For Go crypto/tls, the FD is stored in a separate kernel context
 * map (go_kernel_write/read_context) because Go's FD was already
 * extracted by the uprobe from the tls.Conn struct.
 */

#pragma once

#include "common/macros.h"
#include "common/maps.h"
#include "common/structs.h"

/* ---- Tracepoint context structs ---- */

struct ks_sys_enter_rw_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  __u64 *buf;
  __u64 count;
};

struct ks_sys_exit_rw_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 ret;
};

struct ks_sys_enter_recvfrom_sendto_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  void *buf;
  __u64 count;
  __u32 flags;
  void *addr;
  void *addrlen;
};

/* ---- Inline handlers ---- */

/* Cache the last socket FD used by this thread.
 * Consumed as fallback by ks_ssl_uretprobe for memory BIO apps (Node.js)
 * where SSL_write/SSL_read make zero syscalls and the FD tracepoint
 * never fires during the SSL operation. */
static __always_inline void ks_cache_socket_fd(__u32 fd) {
  if (fd <= 2)
    return; /* skip stdin/stdout/stderr */
  __u64 id = bpf_get_current_pid_tgid();
  bpf_map_update_elem(&ks_pid_last_socket_fd, &id, &fd, BPF_ANY);

  /* Also cache at process level (tgid-only) for Java/Netty useTasks=true
   * where SSL ops run on a different thread than socket I/O. */
  __u32 tgid = id >> 32;
  bpf_map_update_elem(&ks_tgid_last_socket_fd, &tgid, &fd, BPF_ANY);
}

static __always_inline void
ks_fd_handle_openssl(void *ctx, __u32 fd, __u64 id,
                     struct ks_ssl_info *info_ptr, void *map_fd) {
  /* Only attach this syscall's FD when an SSL_read/SSL_write is actively in
   * flight on this thread. Prevents unrelated file/socket I/O from clobbering
   * the persistent double-read context. */
  if (!info_ptr->in_flight)
    return;
  info_ptr->fd = fd;
}

static __always_inline void
ks_fd_handle_go(void *ctx, __u32 fd, __u64 id, void *map_fd) {
  bpf_map_update_elem(map_fd, &id, &fd, BPF_ANY);
}

static __always_inline void ks_stash_pending_fd(__u64 id, __u32 fd) {
  if (fd <= 2)
    return;
  bpf_map_update_elem(&ks_pending_socket_fd, &id, &fd, BPF_ANY);
}

static __always_inline void ks_handle_read(void *ctx, __u64 fd, int is_socket_syscall) {
  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;
  if (!ks_is_tracked_tgid(tgid))
    return;

  ks_fd_handle_go(ctx, (__u32)fd, id, &ks_go_kernel_read_context);

  /* For socket-only syscalls (recvfrom/recvmsg), attach FD immediately and
   * clear any stale pending FD from an earlier readv/writev on this thread.
   * For generic read/readv, stash as pending and let tcp_recvmsg promote it
   * into both caches AND in-flight OpenSSL context once confirmed to be a TCP
   * socket (prevents file/pipe/eventfd FDs from clobbering info_ptr->fd). */
  if (is_socket_syscall) {
    struct ks_ssl_info *info_ptr =
        bpf_map_lookup_elem(&ks_openssl_read_context, &id);
    if (info_ptr != NULL)
      ks_fd_handle_openssl(ctx, (__u32)fd, id, info_ptr, &ks_openssl_read_context);
    bpf_map_delete_elem(&ks_pending_socket_fd, &id);
    ks_cache_socket_fd((__u32)fd);
    if (fd > 2) {
      __u32 fd_u32 = (__u32)fd;
      bpf_map_update_elem(&ks_pid_last_read_fd, &id, &fd_u32, BPF_ANY);
    }
  } else {
    ks_stash_pending_fd(id, (__u32)fd);
  }
}

static __always_inline void ks_handle_write(void *ctx, __u64 fd, int is_socket_syscall) {
  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;
  if (!ks_is_tracked_tgid(tgid))
    return;

  /* Thread moved on to writing — any previous read() callback is over. */
  bpf_map_delete_elem(&ks_pid_last_read_fd, &id);

  ks_fd_handle_go(ctx, (__u32)fd, id, &ks_go_kernel_write_context);

  if (is_socket_syscall) {
    struct ks_ssl_info *info_ptr =
        bpf_map_lookup_elem(&ks_openssl_write_context, &id);
    if (info_ptr != NULL)
      ks_fd_handle_openssl(ctx, (__u32)fd, id, info_ptr, &ks_openssl_write_context);
    bpf_map_delete_elem(&ks_pending_socket_fd, &id);
    ks_cache_socket_fd((__u32)fd);
  } else {
    ks_stash_pending_fd(id, (__u32)fd);
  }
}

/* ---- SEC entry probes ---- */

SEC("tracepoint/syscalls/sys_enter_read")
int ks_sys_enter_read(struct ks_sys_enter_rw_ctx *ctx) {
  ks_handle_read(ctx, ctx->fd, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int ks_sys_enter_write(struct ks_sys_enter_rw_ctx *ctx) {
  ks_handle_write(ctx, ctx->fd, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int ks_sys_enter_recvfrom(struct ks_sys_enter_recvfrom_sendto_ctx *ctx) {
  ks_handle_read(ctx, ctx->fd, 1);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int ks_sys_enter_sendto(struct ks_sys_enter_recvfrom_sendto_ctx *ctx) {
  ks_handle_write(ctx, ctx->fd, 1);
  return 0;
}

/* Exit probes: clean up Go kernel context and pending FD.
 * OpenSSL context is intentionally kept (with in_flight=0) for double-read. */
SEC("tracepoint/syscalls/sys_exit_read")
int ks_sys_exit_read(struct ks_sys_exit_rw_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid((__u32)(id >> 32)))
    return 0;
  bpf_map_delete_elem(&ks_go_kernel_read_context, &id);
  bpf_map_delete_elem(&ks_pending_socket_fd, &id);
  if ((__s64)ctx->ret <= 0) {
    bpf_map_delete_elem(&ks_pid_last_read_fd, &id);
  }
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_write")
int ks_sys_exit_write(struct ks_sys_exit_rw_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid((__u32)(id >> 32)))
    return 0;
  bpf_map_delete_elem(&ks_go_kernel_write_context, &id);
  bpf_map_delete_elem(&ks_pending_socket_fd, &id);
  return 0;
}

/* ---- sendmsg / recvmsg support (Java NIO, gRPC-C) ---- */

/* Java NIO's SocketChannelImpl uses sendmsg/recvmsg for socket I/O.
 * Without these tracepoints, the FD is never captured for Java SSL
 * operations and all TLS chunks are dropped (fd == ks_invalid_fd).
 *
 * The tracepoint context for sendmsg/recvmsg has fd as the first arg,
 * followed by a pointer to struct msghdr and flags. */

struct ks_sys_enter_sendmsg_recvmsg_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  void *msg;
  __u32 flags;
};

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int ks_sys_enter_sendmsg(struct ks_sys_enter_sendmsg_recvmsg_ctx *ctx) {
  ks_handle_write(ctx, ctx->fd, 1);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int ks_sys_enter_recvmsg(struct ks_sys_enter_sendmsg_recvmsg_ctx *ctx) {
  ks_handle_read(ctx, ctx->fd, 1);
  return 0;
}

/* ---- readv / writev support (Java NIO / Node.js vectored I/O) ---- */

struct ks_sys_enter_rwv_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  const struct iovec *vec;
  __u64 vlen;
};

SEC("tracepoint/syscalls/sys_enter_writev")
int ks_sys_enter_writev(struct ks_sys_enter_rwv_ctx *ctx) {
  ks_handle_write(ctx, ctx->fd, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_readv")
int ks_sys_enter_readv(struct ks_sys_enter_rwv_ctx *ctx) {
  ks_handle_read(ctx, ctx->fd, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_writev")
int ks_sys_exit_writev(struct ks_sys_exit_rw_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid((__u32)(id >> 32)))
    return 0;
  bpf_map_delete_elem(&ks_go_kernel_write_context, &id);
  bpf_map_delete_elem(&ks_pending_socket_fd, &id);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_readv")
int ks_sys_exit_readv(struct ks_sys_exit_rw_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid((__u32)(id >> 32)))
    return 0;
  bpf_map_delete_elem(&ks_go_kernel_read_context, &id);
  bpf_map_delete_elem(&ks_pending_socket_fd, &id);
  if ((__s64)ctx->ret <= 0) {
    bpf_map_delete_elem(&ks_pid_last_read_fd, &id);
  }
  return 0;
}
