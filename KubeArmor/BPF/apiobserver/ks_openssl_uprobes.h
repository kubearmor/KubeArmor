/* SPDX-License-Identifier: GPL-2.0
 * Copyright 2026 Authors of KubeArmor
 *
 * ks_openssl_uprobes.h — OpenSSL/BoringSSL uprobe handlers.
 * Ported from kubeshark/tracer bpf/openssl_uprobes.c (GPL-3.0)
 *
 * Clean pattern: entry saves {buffer, count_ptr} → map[pid_tgid].
 * FD is filled by sys_enter_write tracepoint (ks_fd_tracepoints.h).
 * Address is filled by tcp_sendmsg kprobe (ks_tcp_kprobes.h).
 * Return reads byte count, emits chunk via perf buffer.
 */

#pragma once

#include "ks_ssl_common.h"

/* ---- Return value handling ---- */

static __always_inline int
ks_get_count_bytes(struct pt_regs *ctx, struct ks_ssl_info *info) {
  int return_value = PT_REGS_RC(ctx);

  if (info->count_ptr == 0) {
    /* ssl_read / ssl_write: return value IS the byte count. */
    return return_value;
  }

  /* ssl_read_ex / ssl_write_ex: return 1 for success.
   * Actual byte count is at *count_ptr. */
  if (return_value != 1)
    return 0;

  size_t count_bytes;
  long err = bpf_probe_read_user(&count_bytes, sizeof(size_t),
                                 (void *)info->count_ptr);
  if (err != 0)
    return 0;

  return (int)count_bytes;
}

/* Refresh info->address_info from ks_openssl_conn_addr for (tgid, info->fd).
 * Clears address_info.family on miss so a stale peer address from an earlier
 * FD on the same thread can never leak into this chunk. */
static __always_inline void
ks_refresh_ssl_addr(struct ks_ssl_info *info, __u32 tgid) {
  if (info->fd == ks_invalid_fd)
    return;
  __u64 fd_key = ((__u64)tgid << 32) | (__u32)info->fd;
  struct ks_address_info *cached =
      bpf_map_lookup_elem(&ks_openssl_conn_addr, &fd_key);
  if (cached != NULL && cached->family != 0) {
    info->address_info.family = cached->family;
    if (cached->family == AF_INET) {
      info->address_info.saddr4 = cached->saddr4;
      info->address_info.daddr4 = cached->daddr4;
    } else if (cached->family == AF_INET6) {
      __builtin_memcpy(info->address_info.saddr6, cached->saddr6, 16);
      __builtin_memcpy(info->address_info.daddr6, cached->daddr6, 16);
    }
    info->address_info.sport = cached->sport;
    info->address_info.dport = cached->dport;
  } else {
    info->address_info.family = 0;
  }
}

/* ---- Entry handler (shared by all SSL_write/read variants) ---- */

static __always_inline void
ks_ssl_uprobe(struct pt_regs *ctx, void *ssl, uintptr_t buffer,
              int num, void *map_fd, uintptr_t count_ptr) {
  if (!ka_should_target_cgroup(bpf_get_current_cgroup_id()))
    return;

  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;

  /* Reuse existing info if fresh (for double-read pattern), EXCEPT when this
   * thread switched to a different SSL* object — resetting prevents any FD or
   * peer address from bleeding across connections. */
  struct ks_ssl_info info = ks_lookup_ssl_info(ctx, map_fd, id);
  if (ssl != NULL && info.ssl_ptr != 0 && info.ssl_ptr != (uintptr_t)ssl) {
    info = ks_new_ssl_info();
  }
  info.ssl_ptr = (uintptr_t)ssl;
  info.count_ptr = count_ptr;
  info.buffer = buffer;
  info.in_flight = 1;

  /* Strategy B: extract FD directly from SSL struct via rbio->num walk.
   * Always run when offsets exist so switching SSL objects or buffered reads
   * on the same thread refresh info.fd rather than sticking to an old FD. */
  if (ssl != NULL) {
    struct ssl_symaddrs *addrs = bpf_map_lookup_elem(&ssl_symaddrs, &tgid);
    if (addrs != NULL) {
      void *rbio = NULL;
      long err = bpf_probe_read_user(&rbio, sizeof(void *),
                                     (void *)((uintptr_t)ssl + addrs->ssl_rbio_offset));
      if (err == 0 && rbio != NULL) {
        int fd = -1;
        err = bpf_probe_read_user(&fd, sizeof(int),
                                  (void *)((uintptr_t)rbio + addrs->bio_num_offset));
        if (err == 0 && fd > 2) {
          if (info.fd != (__u32)fd) {
            info.address_info.family = 0;
          }
          info.fd = fd;
          struct ks_ssl_ptr_key skey = {
              .ssl_ptr = (__u64)(uintptr_t)ssl,
              .tgid = tgid,
          };
          __u32 fd_u32 = (__u32)fd;
          bpf_map_update_elem(&ks_ssl_to_fd, &skey, &fd_u32, BPF_ANY);
        }
      }
    }
  }

  /* Strategy C (memory BIOs: Node.js, Netty): look up the FD previously bound
   * to this exact SSL* pointer so concurrent connections on the same event-loop
   * thread never cross-attribute SSL_write/SSL_read to another client's FD. */
  if (info.fd == ks_invalid_fd && ssl != NULL) {
    struct ks_ssl_ptr_key skey = {
        .ssl_ptr = (__u64)(uintptr_t)ssl,
        .tgid = tgid,
    };
    __u32 *mapped_fd = bpf_map_lookup_elem(&ks_ssl_to_fd, &skey);
    if (mapped_fd != NULL && *mapped_fd > 2) {
      __u64 fd_key = ((__u64)tgid << 32) | *mapped_fd;
      /* Verify the bound FD is still open (close() deletes both maps). */
      if (bpf_map_lookup_elem(&ks_connection_context, &fd_key) != NULL ||
          bpf_map_lookup_elem(&ks_openssl_conn_addr, &fd_key) != NULL) {
        info.fd = *mapped_fd;
        info.address_info.family = 0;
      } else {
        bpf_map_delete_elem(&ks_ssl_to_fd, &skey);
      }
    }
  }

  /* Refresh address from the persistent per-FD cache whenever the FD is known
   * (clearing stale family on miss) so switching FDs never carries over
   * another connection's peer address. */
  if (info.fd != ks_invalid_fd) {
    ks_refresh_ssl_addr(&info, tgid);
  }

  bpf_map_update_elem(map_fd, &id, &info, BPF_ANY);
}

/* ---- Return handler (shared by all SSL_write/read variants) ---- */

static __always_inline void
ks_ssl_uretprobe(struct pt_regs *ctx, void *map_fd, __u32 flags) {
  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;

  struct ks_ssl_info *info_ptr = bpf_map_lookup_elem(map_fd, &id);
  if (info_ptr == NULL)
    return;

  struct ks_ssl_info info;
  long err = bpf_probe_read(&info, sizeof(struct ks_ssl_info), info_ptr);

  /* Mark no longer in flight so subsequent non-SSL syscalls on this thread
   * cannot overwrite info.fd / address_info, while keeping the entry for the
   * OpenSSL double-read pattern. */
  info_ptr->in_flight = 0;

  if (err != 0)
    return;

  /* Memory BIO fallback chain (only when neither rbio->num nor ks_ssl_to_fd
   * nor an in-flight read/write syscall resolved info.fd):
   * 1. Thread-level cache (same thread did socket I/O before SSL op)
   * 2. Process-level cache (different thread did socket I/O — Java useTasks=true)
   * Needed for Node.js, Python asyncio, Java/Netty where SSL_write/SSL_read
   * use memory BIOs and make zero syscalls. */
  if (info.fd == ks_invalid_fd) {
    __u32 *cached = bpf_map_lookup_elem(&ks_pid_last_socket_fd, &id);
    if (cached && *cached > 2) {
      info.fd = *cached;
    } else {
      /* Fallback 2: process-level cache (tgid only).
       * Less precise but catches Java useTasks=true where
       * SSL ops run on task executor, I/O on event loop. */
      __u32 *tgid_cached = bpf_map_lookup_elem(&ks_tgid_last_socket_fd, &tgid);
      if (tgid_cached && *tgid_cached > 2)
        info.fd = *tgid_cached;
      else
        return;
    }
    /* Refresh address_info for the newly resolved FD (clearing any stale value). */
    ks_refresh_ssl_addr(&info, tgid);
  } else if (info.address_info.family == 0) {
    ks_refresh_ssl_addr(&info, tgid);
  }

  /* Persist SSL* -> FD binding so subsequent SSL_write/SSL_read calls on this
   * SSL object reuse the exact FD even if another connection becomes active on
   * this thread in the meantime. */
  if (info.ssl_ptr != 0 && info.fd != ks_invalid_fd) {
    struct ks_ssl_ptr_key skey = {
        .ssl_ptr = (__u64)info.ssl_ptr,
        .tgid = tgid,
    };
    __u32 fd_u32 = info.fd;
    bpf_map_update_elem(&ks_ssl_to_fd, &skey, &fd_u32, BPF_ANY);
  }

  int count_bytes = ks_get_count_bytes(ctx, &info);
  if (count_bytes <= 0)
    return;

  ks_output_ssl_chunk(ctx, &info, count_bytes, id, flags);
}

/* ---- SEC entries ---- */

SEC("uprobe/ks_ssl_write")
int ks_ssl_write(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  uintptr_t buffer = PT_REGS_PARM2(ctx);
  int num = PT_REGS_PARM3(ctx);
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_write_context, 0);
  return 0;
}

SEC("uretprobe/ks_ssl_ret_write")
int ks_ssl_ret_write(struct pt_regs *ctx) {
  ks_ssl_uretprobe(ctx, &ks_openssl_write_context, 0);
  return 0;
}

SEC("uprobe/ks_ssl_read")
int ks_ssl_read(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  uintptr_t buffer = PT_REGS_PARM2(ctx);
  int num = PT_REGS_PARM3(ctx);
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_read_context, 0);
  return 0;
}

SEC("uretprobe/ks_ssl_ret_read")
int ks_ssl_ret_read(struct pt_regs *ctx) {
  ks_ssl_uretprobe(ctx, &ks_openssl_read_context, TLS_FLAGS_IS_READ_BIT);
  return 0;
}

SEC("uprobe/ks_ssl_write_ex")
int ks_ssl_write_ex(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  uintptr_t buffer = PT_REGS_PARM2(ctx);
  int num = PT_REGS_PARM3(ctx);
  uintptr_t written = PT_REGS_PARM4(ctx);
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_write_context, written);
  return 0;
}

SEC("uretprobe/ks_ssl_ret_write_ex")
int ks_ssl_ret_write_ex(struct pt_regs *ctx) {
  ks_ssl_uretprobe(ctx, &ks_openssl_write_context, 0);
  return 0;
}

SEC("uprobe/ks_ssl_read_ex")
int ks_ssl_read_ex(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  uintptr_t buffer = PT_REGS_PARM2(ctx);
  int num = PT_REGS_PARM3(ctx);
  uintptr_t readbytes = PT_REGS_PARM4(ctx);
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_read_context, readbytes);
  return 0;
}

SEC("uretprobe/ks_ssl_ret_read_ex")
int ks_ssl_ret_read_ex(struct pt_regs *ctx) {
  ks_ssl_uretprobe(ctx, &ks_openssl_read_context, TLS_FLAGS_IS_READ_BIT);
  return 0;
}

/* SSL_pending — proactively captures context for upcoming SSL_read.
 * Important for the double-read pattern. */
SEC("uprobe/ks_ssl_pending")
int ks_ssl_pending(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  ks_ssl_uprobe(ctx, ssl, 0, 0, &ks_openssl_read_context, 0);
  return 0;
}
