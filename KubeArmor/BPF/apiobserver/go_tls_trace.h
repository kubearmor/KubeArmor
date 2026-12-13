/* SPDX-License-Identifier: GPL-2.0
 * Copyright 2026 Authors of KubeArmor
 *
 * go_tls_trace.h — BPF uprobes for Go crypto/tls.(*Conn) Read/Write.
 *
 * Captures decrypted plaintext from Go applications that use the standard
 * library's TLS implementation (HTTPS servers, gRPC-TLS, etc).
 *
 * IMPORTANT: uretprobes CANNOT be used for Go programs because goroutine
 * stack relocation corrupts the trampoline return address. Instead, we use
 * the kubeshark approach: disassemble the function body to find all `ret`
 * instructions, and attach regular uprobes at each ret offset (the "_ex"
 * probes). See go_tls_offsets.go for the disassembly code.
 *
 * Architecture support: Both amd64 and arm64 are supported via
 * arch-specific register access macros.
 *
 * Data flow:
 *   1. Entry uprobe (go_tls_write / go_tls_read):
 *      - Saves {buffer_ptr, buffer_len, conn_ptr} in ks_go_write/read_context
 *      - Keyed by (pid << 32 | goroutine_addr)
 *
 *   2. Inner syscall tracepoints (ks_fd_tracepoints.h):
 *      - sys_enter_write captures FD → ks_go_kernel_write_context[pid_tgid]
 *
 *   3. TCP kprobes (ks_tcp_kprobes.h):
 *      - tcp_sendmsg reads sock addr → ks_go_user_kernel_write_context[(pid<<32|fd)]
 *
 *   4. Ret uprobe (go_tls_write_ex / go_tls_read_ex):
 *      - Reads return value from registers
 *      - Looks up address info from ks_go_user_kernel context
 *      - Emits chunk via ks_output_ssl_chunk → ks_chunks_buffer perf
 *
 * Ported from kubeshark/tracer bpf/go_uprobes.c (GPL-3.0)
 */

#pragma once

#include "common/macros.h"
#include "common/maps.h"
#include "common/structs.h"
#include "ks_ssl_common.h"

/* ---- Architecture-specific Go register ABI (ABIInternal, Go >= 1.17) ---- */

/*
 * Go ABIInternal register mapping:
 *   https://go.googlesource.com/go/+/refs/heads/master/src/cmd/compile/abi-internal.md
 *
 * amd64:
 *   I0=AX, I1=BX, I2=CX, I3=DI, I4=SI, I5=R8, I6=R9
 *   SP=SP, GP(goroutine)=R14
 *
 * arm64:
 *   I0=X0, I1=X1, I2=X2, I3=X3, I4=X4, I5=X5, I6=X6
 *   SP=SP, GP(goroutine)=X28
 *
 * For crypto/tls.(*Conn).Write(b []byte) (int, error):
 *   Entry:  I0=receiver(*Conn), I1=b.ptr, I2=b.len, I3=b.cap
 *   Return: I0=n(int), I1=err.type, I2=err.data
 *
 * For crypto/tls.(*Conn).Read(b []byte) (int, error):
 *   Entry:  I0=receiver(*Conn), I1=b.ptr, I2=b.len, I3=b.cap
 *   Return: I0=n(int), I1=err.type, I2=err.data
 */

#if defined(__TARGET_ARCH_x86) || defined(__x86_64__)

#define GO_TLS_PARAM_RECEIVER(ctx) ((u64)__PT_REGS_CAST(ctx)->ax)
#define GO_TLS_PARAM_BUF_PTR(ctx)  ((u64)__PT_REGS_CAST(ctx)->bx)
#define GO_TLS_PARAM_BUF_LEN(ctx)  ((u64)__PT_REGS_CAST(ctx)->cx)
#define GO_TLS_RET_N(ctx)          ((s64)__PT_REGS_CAST(ctx)->ax)
#define GO_TLS_RET_ERR_TYPE(ctx)   ((u64)__PT_REGS_CAST(ctx)->bx)
#define GO_TLS_GOROUTINE_PTR(ctx)  ((u64)__PT_REGS_CAST(ctx)->r14)
#define GO_TLS_SP(ctx)             ((u64)__PT_REGS_CAST(ctx)->sp)

#elif defined(__TARGET_ARCH_arm64) || defined(__aarch64__)

/* arm64: struct user_pt_regs is used (defined in api_observer.bpf.c shim) */
#define GO_TLS_PARAM_RECEIVER(ctx) ((u64)((const volatile struct user_pt_regs *)(ctx))->regs[0])
#define GO_TLS_PARAM_BUF_PTR(ctx)  ((u64)((const volatile struct user_pt_regs *)(ctx))->regs[1])
#define GO_TLS_PARAM_BUF_LEN(ctx)  ((u64)((const volatile struct user_pt_regs *)(ctx))->regs[2])
#define GO_TLS_RET_N(ctx)          ((s64)((const volatile struct user_pt_regs *)(ctx))->regs[0])
#define GO_TLS_RET_ERR_TYPE(ctx)   ((u64)((const volatile struct user_pt_regs *)(ctx))->regs[1])
#define GO_TLS_GOROUTINE_PTR(ctx)  ((u64)((const volatile struct user_pt_regs *)(ctx))->regs[28])
#define GO_TLS_SP(ctx)             ((u64)((const volatile struct user_pt_regs *)(ctx))->sp)

#else
#error "Unsupported architecture for Go TLS probes"
#endif

/* ---- FD extraction from tls.Conn (kubeshark approach) ---- */

/*
 * go_crypto_tls_get_fd — Extract socket FD from *tls.Conn receiver.
 *
 * The dereference chain: tls.Conn → .conn (Go interface {type, data})
 * → data points to net.TCPConn → .fd (netFD) → .pfd.Sysfd (int)
 *
 * approach: read the interface data pointer at
 * receiver+0x08 (the .conn field in tls.Conn is at offset 0), then
 * dereference to get netFD at offset 0, then read Sysfd at offset 0x10.
 *
 * This matches Go stdlib layout for net.TCPConn embedding net.conn.
 */
static __always_inline s32
go_tls_get_fd(struct pt_regs *ctx, u64 conn_ptr) {
  /* Default Go stdlib offsets (correct for all standard Go >= 1.17):
   *   conn_ptr + 8:  data pointer of tls.Conn.conn (net.Conn iface)
   *   netfd   + 16:  netFD.pfd.Sysfd (after 16-byte fdMutex)
   * These can be overridden per-TGID via ks_go_tls_fd_offsets. */
  u64 conn_data_off   = 8;   /* tls.Conn.conn data ptr */
  u64 netfd_sysfd_off = 16;  /* netFD.pfd.Sysfd */

  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  struct ks_go_tls_symaddrs *offsets =
      bpf_map_lookup_elem(&ks_go_tls_fd_offsets, &tgid);
  if (offsets != NULL) {
    if (offsets->conn_data_offset > 0)
      conn_data_off = offsets->conn_data_offset;
    if (offsets->netfd_sysfd_offset > 0)
      netfd_sysfd_off = offsets->netfd_sysfd_offset;
  }

  /* Step 1: Read the data pointer of tls.Conn.conn (a net.Conn interface).
   * tls.Conn.conn is the first field (offset 0); the interface is
   * {type_ptr, data_ptr} so the data pointer is at conn_data_off (+8). */
  void *conn_iface_data = NULL;
  bpf_probe_read_user(&conn_iface_data, sizeof(conn_iface_data),
                      (void *)(conn_ptr + conn_data_off));
  if (!conn_iface_data)
    return -1;

  /* Step 2: Read the *netFD pointer.
   * conn_iface_data → *net.TCPConn; first field is net.conn.fd *netFD
   * at offset 0 in the TCPConn struct. */
  void *netfd_ptr = NULL;
  bpf_probe_read_user(&netfd_ptr, sizeof(netfd_ptr), conn_iface_data);
  if (!netfd_ptr)
    return -1;

  /* Step 3: Read netFD.pfd.Sysfd.
   * netFD.pfd is at offset 0; pfd.Sysfd follows a 16-byte fdMutex
   * → netfd_sysfd_off (+16 = 0x10) in standard Go stdlib. */
  int fd = -1;
  bpf_probe_read_user(&fd, sizeof(fd),
                      (void *)((u64)netfd_ptr + netfd_sysfd_off));
  return (s32)fd;
}

/*
 * go_tls_extract_addr_to_info — eCapture-style direct address extraction.
 *
 * Reads laddr/raddr directly from the Go net.netFD struct in the target
 * process's userspace memory. This eliminates the dependency on the
 * tcp_sendmsg/tcp_recvmsg kprobe chain for address resolution:
 *   - kprobes fire asynchronously and may miss the window
 *   - For connections established before probe attachment, the kprobe
 *     cache is empty (cold start), so the first few chunks get no address
 *
 * Go net.netFD struct layout (standard stdlib, 64-bit, all Go >= 1.9):
 *   offset   0: pfd poll.FD      (size 56 bytes on 64-bit)
 *               - offset 0:  fdMutex (16 bytes)
 *               - offset 16: Sysfd int (8 bytes)
 *   offset  56: family int       (8 bytes)
 *   offset  64: sotype int       (8 bytes)
 *   offset  72: isConnected bool (1 byte + 7 pad)
 *   offset  80: net string       (8+8 bytes)
 *   offset  96: laddr net.Addr   (interface: {itab +96} + {data +104})
 *   offset 112: raddr net.Addr   (interface: {itab +112} + {data +120})
 *
 * For *net.TCPAddr (implements net.Addr):
 *   offset 0:  IP   net.IP ([]byte: {ptr 8, len 8, cap 8} = 24 bytes)
 *   offset 24: Port int    (8 bytes on amd64/arm64)
 *
 * Returns true if at least one address was populated.
 */
static __always_inline bool
go_tls_extract_addr_to_info(u64 conn_ptr, struct ks_ssl_info *info) {
  /* Re-resolve the netFD pointer (same chain as go_tls_get_fd). */
  void *conn_iface_data = NULL;
  bpf_probe_read_user(&conn_iface_data, sizeof(conn_iface_data),
                      (void *)(conn_ptr + 8));
  if (!conn_iface_data)
    return false;

  void *netfd_ptr = NULL;
  bpf_probe_read_user(&netfd_ptr, sizeof(netfd_ptr), conn_iface_data);
  if (!netfd_ptr)
    return false;

  /* Read laddr interface data pointer (at netFD offset +96+8 = +104). */
  void *laddr_data = NULL;
  bpf_probe_read_user(&laddr_data, sizeof(laddr_data),
                      (void *)((u64)netfd_ptr + 104));
  /* Read raddr interface data pointer (at netFD offset +112+8 = +120). */
  void *raddr_data = NULL;
  bpf_probe_read_user(&raddr_data, sizeof(raddr_data),
                      (void *)((u64)netfd_ptr + 120));

  if (!laddr_data && !raddr_data)
    return false;

  /* TCPAddr.IP is a []byte slice at offset 0: {ptr, len, cap} (8+8+8 bytes).
   * Read IP bytes ptr and length. */
  void *lip_ptr = NULL, *rip_ptr = NULL;
  u64   lip_len = 0, rip_len = 0;
  if (laddr_data) {
    bpf_probe_read_user(&lip_ptr, sizeof(lip_ptr), laddr_data);
    bpf_probe_read_user(&lip_len, sizeof(lip_len),
                        (void *)((u64)laddr_data + 8));
  }
  if (raddr_data) {
    bpf_probe_read_user(&rip_ptr, sizeof(rip_ptr), raddr_data);
    bpf_probe_read_user(&rip_len, sizeof(rip_len),
                        (void *)((u64)raddr_data + 8));
  }

  bool got_addr = false;

  if (lip_len == 4 && rip_len == 4 && lip_ptr && rip_ptr) {
    /* IPv4: read 4 bytes from each IP slice pointer. */
    __u8 sip[4] = {0}, dip[4] = {0};
    bpf_probe_read_user(sip, 4, lip_ptr);
    bpf_probe_read_user(dip, 4, rip_ptr);
    /* net.IP is stored in network byte order (big-endian).
     * Our ks_address_info.saddr4 uses __be32. */
    info->address_info.saddr4 = *((__be32 *)sip);
    info->address_info.daddr4 = *((__be32 *)dip);
    info->address_info.family = 2; /* AF_INET */
    got_addr = true;
  } else if (lip_len == 16 && rip_len == 16 && lip_ptr && rip_ptr) {
    /* IPv6: read 16 bytes from each IP slice pointer. */
    bpf_probe_read_user(info->address_info.saddr6, 16, lip_ptr);
    bpf_probe_read_user(info->address_info.daddr6, 16, rip_ptr);
    info->address_info.family = 10; /* AF_INET6 */
    got_addr = true;
  }

  if (got_addr) {
    /* TCPAddr.Port is an int at offset 24 within TCPAddr. */
    s64 lport = 0, rport = 0;
    if (laddr_data)
      bpf_probe_read_user(&lport, sizeof(lport),
                          (void *)((u64)laddr_data + 24));
    if (raddr_data)
      bpf_probe_read_user(&rport, sizeof(rport),
                          (void *)((u64)raddr_data + 24));
    info->address_info.sport = bpf_htons((u16)lport);
    info->address_info.dport = bpf_htons((u16)rport);
  }

  return got_addr;
}




/* ---- Entry probes (same for both architectures) ---- */

/*
 * Entry handler: saves context into ks_go_{write,read}_context.
 * Keyed by (pid << 32 | goroutine_addr) so multiple goroutines
 * in the same process can be tracked independently.
 *
 * The entry also extracts the FD from tls.Conn at entry time.
 * This is important because at the ret point, the receiver register
 * may have been clobbered.
 */
static __always_inline void
go_tls_entry(struct pt_regs *ctx, void *context_map) {
  if (!ka_should_target_cgroup(bpf_get_current_cgroup_id()))
    return;

  u64 pid_tgid = bpf_get_current_pid_tgid();
  u64 pid = pid_tgid >> 32;

  u64 goroutine = GO_TLS_GOROUTINE_PTR(ctx);
  if (!goroutine)
    return;

  u64 key = pid << 32 | (goroutine & 0xFFFFFFFF);

  struct ks_ssl_info info = ks_new_ssl_info();
  info.buffer = (uintptr_t)GO_TLS_PARAM_BUF_PTR(ctx);
  info.buffer_len = (u32)GO_TLS_PARAM_BUF_LEN(ctx);

  /* Extract FD from *tls.Conn receiver at entry time */
  u64 conn_ptr = GO_TLS_PARAM_RECEIVER(ctx);
  s32 fd = go_tls_get_fd(ctx, conn_ptr);
  if (fd > 2)
    info.fd = (__u32)fd;

  /* eCapture-style: extract src/dst addresses directly from netFD.laddr/raddr.
   * This populates address_info WITHOUT depending on the tcp_kprobe chain,
   * ensuring addresses are always available — even for connections established
   * before probe attachment or where tcp_recvmsg doesn't fire. */
  go_tls_extract_addr_to_info(conn_ptr, &info);

  bpf_map_update_elem(context_map, &key, &info, BPF_ANY);
}


/*
 * Return handler (attached at each ret instruction offset):
 * Reads return value, looks up saved context, resolves address
 * info via the ks_go_user_kernel maps, and emits the chunk.
 */
static __always_inline void
go_tls_return(struct pt_regs *ctx, void *context_map,
              void *user_kernel_map, u32 flags) {
  u64 pid_tgid = bpf_get_current_pid_tgid();
  u64 pid = pid_tgid >> 32;

  u64 goroutine = GO_TLS_GOROUTINE_PTR(ctx);
  if (!goroutine)
    return;

  u64 key = pid << 32 | (goroutine & 0xFFFFFFFF);

  struct ks_ssl_info *info_ptr = bpf_map_lookup_elem(context_map, &key);
  if (info_ptr == NULL)
    return;

  struct ks_ssl_info info;
  long err = bpf_probe_read(&info, sizeof(struct ks_ssl_info), info_ptr);
  if (err != 0)
    return;

  /* Delete entry to avoid stale data on re-entry.
   * Unlike OpenSSL, Go TLS doesn't have a double-read pattern. */
  bpf_map_delete_elem(context_map, &key);

  /* Read return value: n (bytes written/read) from R1 register */
  s64 n = GO_TLS_RET_N(ctx);

  /* For reads, update buffer_len from the return value */
  if (flags & TLS_FLAGS_IS_READ_BIT) {
    if (n <= 0)
      return;
    info.buffer_len = (u32)n;
  } else {
    /* For writes, check that n > 0 (no error) */
    if (n <= 0)
      return;
  }

  /* If FD was captured at entry, look up address info */
  if (info.fd != (__u32)ks_invalid_fd) {
    u64 addr_key = pid << 32 | info.fd;
    struct ks_address_info *addr =
        bpf_map_lookup_elem(user_kernel_map, &addr_key);
    if (addr != NULL) {
      info.address_info.family = addr->family;
      if (addr->family == AF_INET) {
        info.address_info.saddr4 = addr->saddr4;
        info.address_info.daddr4 = addr->daddr4;
      } else if (addr->family == AF_INET6) {
        __builtin_memcpy(info.address_info.saddr6, addr->saddr6, 16);
        __builtin_memcpy(info.address_info.daddr6, addr->daddr6, 16);
      }
      info.address_info.sport = addr->sport;
      info.address_info.dport = addr->dport;
    }
  }

  /* Emit via kubeshark perf path */
  int count = (int)info.buffer_len;
  if (count <= 0)
    return;

  ks_output_ssl_chunk(ctx, &info, count, pid_tgid, flags);
}

/* ---- SEC entries ---- */

/*
 * Entry probes — attached at function entry offset.
 * These are regular uprobes (safe for Go programs).
 */
SEC("uprobe/go_tls_write")
int ka_uprobe_go_tls_write(struct pt_regs *ctx) {
  go_tls_entry(ctx, &ks_go_write_context);
  return 0;
}

SEC("uprobe/go_tls_read")
int ka_uprobe_go_tls_read(struct pt_regs *ctx) {
  go_tls_entry(ctx, &ks_go_read_context);
  return 0;
}

/*
 * Return probes — attached at each `ret` instruction offset.
 * These are regular uprobes placed at ret offsets (NOT uretprobes).
 * Multiple instances are attached per function, one per ret instruction.
 */
SEC("uprobe/go_tls_write_ex")
int ka_uprobe_go_tls_write_ex(struct pt_regs *ctx) {
  go_tls_return(ctx, &ks_go_write_context,
                &ks_go_user_kernel_write_context, 0);
  return 0;
}

SEC("uprobe/go_tls_read_ex")
int ka_uprobe_go_tls_read_ex(struct pt_regs *ctx) {
  go_tls_return(ctx, &ks_go_read_context,
                &ks_go_user_kernel_read_context, TLS_FLAGS_IS_READ_BIT);
  return 0;
}
