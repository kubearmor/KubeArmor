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
              int num, void *map_fd, uintptr_t count_ptr, int is_read,
              int in_flight) {
  if (!ka_should_target_cgroup(bpf_get_current_cgroup_id()))
    return;

  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;

  /* Always start with a fresh ks_ssl_info instead of reusing a cached entry
   * via ks_lookup_ssl_info(). Cached entries live up to SSL_INFO_MAX_TTL_NANO
   * (60s) and can retain a stale/non-socket FD across calls on the same
   * thread, causing Node.js memory-BIO SSL_read chunks to be dropped until TTL
   * expiry. FD is always re-resolved below (B: rbio, C: ks_ssl_to_fd, D: last
   * read); the SSL_pending -> SSL_read and double-read patterns remain
   * supported via ks_ssl_to_fd (Strategy C). */
  struct ks_ssl_info info = ks_new_ssl_info();
  info.ssl_ptr = (uintptr_t)ssl;
  info.count_ptr = count_ptr;
  info.buffer = buffer;
  info.in_flight = in_flight;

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

  /* Strategy D (memory BIO read): on SSL_read, libuv/Node.js calls read(fd)
   * synchronously on this thread right before SSL_read(ssl). Bind SSL* -> FD
   * from ks_pid_last_read_fd if unbound, and ALWAYS consume ks_pid_last_read_fd
   * on every SSL_read/SSL_write so a completed read on one connection can never
   * leak into a subsequent SSL_do_handshake(ClientHello) on another connection. */
  if (is_read && info.fd == ks_invalid_fd && ssl != NULL) {
    __u32 *read_fd = bpf_map_lookup_elem(&ks_pid_last_read_fd, &id);
    if (read_fd != NULL && *read_fd > 2) {
      __u32 fd_u32 = *read_fd;
      info.fd = fd_u32;
      info.address_info.family = 0;
      struct ks_ssl_ptr_key skey = {
          .ssl_ptr = (__u64)(uintptr_t)ssl,
          .tgid = tgid,
      };
      bpf_map_update_elem(&ks_ssl_to_fd, &skey, &fd_u32, BPF_ANY);
    }
  }
  bpf_map_delete_elem(&ks_pid_last_read_fd, &id);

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

  int count_bytes = ks_get_count_bytes(ctx, &info);
  if (count_bytes <= 0)
    return;

  /* Track whether info.fd came from an exact source (rbio->num, in-flight
   * syscall, ks_ssl_to_fd, or ks_pid_last_read_fd). Only exact FDs may be
   * persisted into ks_ssl_to_fd; heuristic fallbacks (ks_pid_last_socket_fd /
   * ks_tgid_last_socket_fd) must NEVER poison ks_ssl_to_fd. */
  int exact_fd = (info.fd != ks_invalid_fd);

  if (info.fd == ks_invalid_fd) {
    if (!(flags & TLS_FLAGS_IS_READ_BIT)) {
      return;
    }
    __u32 *read_fd = bpf_map_lookup_elem(&ks_pid_last_read_fd, &id);
    if (read_fd && *read_fd > 2) {
      info.fd = *read_fd;
      bpf_map_delete_elem(&ks_pid_last_read_fd, &id);
      exact_fd = 1;
    } else {
      __u32 *cached = bpf_map_lookup_elem(&ks_pid_last_socket_fd, &id);
      if (cached && *cached > 2) {
        info.fd = *cached;
      } else {
        __u32 *tgid_cached = bpf_map_lookup_elem(&ks_tgid_last_socket_fd, &tgid);
        if (tgid_cached && *tgid_cached > 2)
          info.fd = *tgid_cached;
        else
          return;
      }
    }
    /* Refresh address_info for the newly resolved FD (clearing any stale value). */
    ks_refresh_ssl_addr(&info, tgid);
  } else if (info.address_info.family == 0) {
    ks_refresh_ssl_addr(&info, tgid);
  }

  /* Persist SSL* -> FD binding ONLY when resolved from an exact source AND
   * confirmed as a live tracked socket, so a non-socket FD can never poison
   * ks_ssl_to_fd. */
  if (exact_fd && info.ssl_ptr != 0 && info.fd != ks_invalid_fd) {
    __u64 fd_key = ((__u64)tgid << 32) | info.fd;
    if (info.address_info.family != 0 ||
        bpf_map_lookup_elem(&ks_connection_context, &fd_key) != NULL ||
        bpf_map_lookup_elem(&ks_openssl_conn_addr, &fd_key) != NULL) {
      struct ks_ssl_ptr_key skey = {
          .ssl_ptr = (__u64)info.ssl_ptr,
          .tgid = tgid,
      };
      __u32 fd_u32 = info.fd;
      bpf_map_update_elem(&ks_ssl_to_fd, &skey, &fd_u32, BPF_ANY);
    }
  }

  ks_output_ssl_chunk(ctx, &info, count_bytes, id, flags);
}

/* ---- SEC entries ---- */

SEC("uprobe/ks_ssl_write")
int ks_ssl_write(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  uintptr_t buffer = PT_REGS_PARM2(ctx);
  int num = PT_REGS_PARM3(ctx);
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_write_context, 0, 0, 1);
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
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_read_context, 0, 1, 1);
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
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_write_context, written, 0, 1);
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
  ks_ssl_uprobe(ctx, ssl, buffer, num, &ks_openssl_read_context, readbytes, 1, 1);
  return 0;
}

SEC("uretprobe/ks_ssl_ret_read_ex")
int ks_ssl_ret_read_ex(struct pt_regs *ctx) {
  ks_ssl_uretprobe(ctx, &ks_openssl_read_context, TLS_FLAGS_IS_READ_BIT);
  return 0;
}

/* SSL_pending — proactively captures SSL* -> FD binding for upcoming SSL_read
 * without leaving in_flight=1 (SSL_pending has no uretprobe and makes no
 * syscalls). */
SEC("uprobe/ks_ssl_pending")
int ks_ssl_pending(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  ks_ssl_uprobe(ctx, ssl, 0, 0, &ks_openssl_read_context, 0, 1, 0);
  return 0;
}

/* SSL_do_handshake — binds SSL* -> FD during TLS handshake when libuv/Node.js
 * synchronously invokes SSL_do_handshake right after read(fd) (ServerHello on
 * client, ClientHello on server). Ensures ks_ssl_to_fd[ssl] is populated BEFORE
 * the first client-side SSL_write runs. */
SEC("uprobe/ks_ssl_do_handshake")
int ks_ssl_do_handshake(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  if (ssl == NULL)
    return 0;
  if (!ka_should_target_cgroup(bpf_get_current_cgroup_id()))
    return 0;

  __u64 id = bpf_get_current_pid_tgid();
  __u32 tgid = id >> 32;

  /* Always consume ks_pid_last_read_fd (whether already bound or not) so it
   * can never leak into a later handshake on a different SSL* object. */
  __u32 fd_u32 = 0;
  __u32 *read_fd = bpf_map_lookup_elem(&ks_pid_last_read_fd, &id);
  if (read_fd != NULL && *read_fd > 2) {
    fd_u32 = *read_fd;
  }
  bpf_map_delete_elem(&ks_pid_last_read_fd, &id);

  struct ks_ssl_ptr_key skey = {
      .ssl_ptr = (__u64)(uintptr_t)ssl,
      .tgid = tgid,
  };

  /* If already bound to a still-open FD, keep the existing binding. */
  __u32 *existing = bpf_map_lookup_elem(&ks_ssl_to_fd, &skey);
  if (existing != NULL && *existing > 2) {
    __u64 fd_key = ((__u64)tgid << 32) | *existing;
    if (bpf_map_lookup_elem(&ks_connection_context, &fd_key) != NULL ||
        bpf_map_lookup_elem(&ks_openssl_conn_addr, &fd_key) != NULL) {
      return 0;
    }
    bpf_map_delete_elem(&ks_ssl_to_fd, &skey);
  }

  /* Bind ONLY from ks_pid_last_read_fd (never from write/connect). */
  if (fd_u32 > 2) {
    bpf_map_update_elem(&ks_ssl_to_fd, &skey, &fd_u32, BPF_ANY);
  }
  return 0;
}

/* SSL_free — immediately remove SSL* -> FD binding so heap address reuse of
 * a freed SSL* struct can never inherit a previous connection's FD. */
SEC("uprobe/ks_ssl_free")
int ks_ssl_free(struct pt_regs *ctx) {
  void *ssl = (void *)PT_REGS_PARM1(ctx);
  if (ssl == NULL)
    return 0;
  __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  struct ks_ssl_ptr_key skey = {
      .ssl_ptr = (__u64)(uintptr_t)ssl,
      .tgid = tgid,
  };
  bpf_map_delete_elem(&ks_ssl_to_fd, &skey);
  return 0;
}
