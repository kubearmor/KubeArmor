/* SPDX-License-Identifier: GPL-2.0
 * Copyright 2026 Authors of KubeArmor
 *
 * ks_connect_tracepoints.h — Connect/accept tracepoints for connection tracking.
 * Ported from kubeshark/tracer bpf/fd_to_address_tracepoints.c (GPL-3.0)
 *
 * Tracks which FDs are client-side (from connect) vs server-side (from accept).
 * The connection_context map entry is REQUIRED by output_ssl_chunk —
 * without it, we can't determine the connection role and the event is dropped.
 */

#pragma once

#include "common/macros.h"
#include "common/maps.h"
#include "common/structs.h"

/* ---- Accept tracepoint context ---- */

struct ks_accept_info {
  uintptr_t addrlen;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct ks_accept_info);
} ks_accept_syscall_context SEC(".maps");

struct ks_sys_enter_accept4_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  __u64 *sockaddr;
  uintptr_t addrlen;
};

struct ks_sys_exit_accept4_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __s64 ret;
};

static __always_inline void ks_handle_enter_accept(struct ks_sys_enter_accept4_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid(id >> 32))
    return;
  struct ks_accept_info info = { .addrlen = ctx->addrlen };
  bpf_map_update_elem(&ks_accept_syscall_context, &id, &info, BPF_ANY);
}

static __always_inline void ks_handle_exit_accept(struct ks_sys_exit_accept4_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();

  /* Only tracked processes ever insert into ks_accept_syscall_context. */
  if (!ks_is_tracked_tgid(id >> 32))
    return;

  if (ctx->ret < 0) {
    bpf_map_delete_elem(&ks_accept_syscall_context, &id);
    return;
  }

  struct ks_accept_info *info_ptr =
      bpf_map_lookup_elem(&ks_accept_syscall_context, &id);
  if (info_ptr == NULL)
    return;

  bpf_map_delete_elem(&ks_accept_syscall_context, &id);

  /* Server-side: flags = 0 (no CLIENT bit). */
  ks_conn_flags flags = 0;

  __u32 pid = id >> 32;
  __u32 fd = (__u32)ctx->ret; /* accept returns the new FD */

  __u64 key = (__u64)pid << 32 | fd;
  bpf_map_update_elem(&ks_connection_context, &key, &flags, BPF_ANY);

  /* Also cache for memory BIO fallback — covers TLS handshake
   * immediately after accept (before any read/write fires). */
  ks_cache_socket_fd(fd);
}

SEC("tracepoint/syscalls/sys_enter_accept4")
int ks_sys_enter_accept4(struct ks_sys_enter_accept4_ctx *ctx) {
  ks_handle_enter_accept(ctx);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int ks_sys_exit_accept4(struct ks_sys_exit_accept4_ctx *ctx) {
  ks_handle_exit_accept(ctx);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_accept")
int ks_sys_enter_accept(struct ks_sys_enter_accept4_ctx *ctx) {
  ks_handle_enter_accept(ctx);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept")
int ks_sys_exit_accept(struct ks_sys_exit_accept4_ctx *ctx) {
  ks_handle_exit_accept(ctx);
  return 0;
}

/* ---- Connect tracepoint context ---- */

struct ks_connect_info {
  __u64 fd;
  __u32 addrlen;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct ks_connect_info);
} ks_connect_syscall_info SEC(".maps");

struct ks_sys_enter_connect_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
  __u64 *sockaddr;
  __u32 addrlen;
};

struct ks_sys_exit_connect_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __s64 ret;
};

SEC("tracepoint/syscalls/sys_enter_connect")
int ks_sys_enter_connect(struct ks_sys_enter_connect_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid(id >> 32))
    return 0;
  struct ks_connect_info info = { .fd = ctx->fd, .addrlen = ctx->addrlen };
  bpf_map_update_elem(&ks_connect_syscall_info, &id, &info, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int ks_sys_exit_connect(struct ks_sys_exit_connect_ctx *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  if (!ks_is_tracked_tgid(id >> 32))
    return 0;

  /* Note: don't check ret != 0 because async connect returns EINPROGRESS. */
  struct ks_connect_info *info_ptr =
      bpf_map_lookup_elem(&ks_connect_syscall_info, &id);
  if (info_ptr == NULL)
    return 0;

  struct ks_connect_info info;
  bpf_probe_read(&info, sizeof(struct ks_connect_info), info_ptr);
  bpf_map_delete_elem(&ks_connect_syscall_info, &id);

  /* Client-side: set CLIENT bit. */
  ks_conn_flags flags = TLS_FLAGS_IS_CLIENT_BIT;

  __u32 pid = id >> 32;
  __u32 fd = (__u32)info.fd;

  __u64 key = (__u64)pid << 32 | fd;
  bpf_map_update_elem(&ks_connection_context, &key, &flags, BPF_ANY);

  /* Also cache for memory BIO fallback — covers first SSL operation
   * on outgoing connections before any read/write fires. Clear any stale
   * read FD on this thread so the upcoming ClientHello handshake does not
   * inherit a previous connection's read FD. */
  bpf_map_delete_elem(&ks_pid_last_read_fd, &id);
  ks_cache_socket_fd(fd);
  return 0;
}

/* ---- Close tracepoint: clean up (pid, fd) maps on FD close ---- */

struct ks_sys_enter_close_ctx {
  __u64 __unused_syscall_header;
  __u32 __unused_syscall_nr;
  __u64 fd;
};

SEC("tracepoint/syscalls/sys_enter_close")
int ks_sys_enter_close(struct ks_sys_enter_close_ctx *ctx) {
  if (ctx->fd <= 2)
    return 0;
  __u64 id = bpf_get_current_pid_tgid();
  __u32 pid = (__u32)(id >> 32);
  if (!ks_is_tracked_tgid(pid))
    return 0;

  __u32 fd = (__u32)ctx->fd;
  __u64 key = ((__u64)pid << 32) | fd;
  bpf_map_delete_elem(&ks_connection_context, &key);
  bpf_map_delete_elem(&ks_openssl_conn_addr, &key);
  bpf_map_delete_elem(&ks_go_user_kernel_read_context, &key);
  bpf_map_delete_elem(&ks_go_user_kernel_write_context, &key);

  __u32 *last_pid_fd = bpf_map_lookup_elem(&ks_pid_last_socket_fd, &id);
  if (last_pid_fd != NULL && *last_pid_fd == fd) {
    bpf_map_delete_elem(&ks_pid_last_socket_fd, &id);
  }
  __u32 *last_read_fd = bpf_map_lookup_elem(&ks_pid_last_read_fd, &id);
  if (last_read_fd != NULL && *last_read_fd == fd) {
    bpf_map_delete_elem(&ks_pid_last_read_fd, &id);
  }
  __u32 *last_tgid_fd = bpf_map_lookup_elem(&ks_tgid_last_socket_fd, &pid);
  if (last_tgid_fd != NULL && *last_tgid_fd == fd) {
    bpf_map_delete_elem(&ks_tgid_last_socket_fd, &pid);
  }
  return 0;
}
