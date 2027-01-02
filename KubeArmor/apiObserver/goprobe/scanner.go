// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package goprobe discovers Go binaries using gRPC / net/http HTTP/2
// or crypto/tls and resolves the symbol addresses + struct offsets needed
// by the BPF Go HTTP/2 uprobes (go_http2_trace.h) and Go TLS uprobes
// (go_tls_trace.h).
//
// Adapted from Pixie's uprobe_manager.cc + uprobe_symaddrs.cc.
package goprobe

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"strings"
	"syscall"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/elfutil"
	kg "github.com/kubearmor/KubeArmor/KubeArmor/log"

	"github.com/kubearmor/KubeArmor/KubeArmor/apiObserver/ssl"
)

// cachedScanResult stores the results of ELF/DWARF binary analysis
// so that ScanProc can skip the expensive parsing on subsequent scans.
type cachedScanResult struct {
	symbols    map[string]uint64
	offTable   GoOffsetTable
	grpcVer    string
	tlsOffsets *GoTlsOffsets
	inode      uint64 // used to detect binary replacement
	size       int64  // file size at scan time (validated on cache hit)
	mtimeNs    int64  // mtime at scan time (validated on cache hit)
}

// cacheKey identifies a binary across filesystems. Inode numbers are only
// unique per device, so keying on inode alone lets two different binaries
// (e.g. on different overlayfs mounts) collide and reuse the wrong offsets.
type cacheKey struct {
	dev uint64
	ino uint64
}

// fileID is the stat-derived identity used to key and validate cache entries.
type fileID struct {
	key     cacheKey
	size    int64
	mtimeNs int64
}

// statFileID stats path and returns its identity.
func statFileID(path string) (fileID, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil || st.Ino == 0 {
		return fileID{}, false
	}
	return fileID{
		key:     cacheKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}, // #nosec G115
		size:    int64(st.Size),
		mtimeNs: st.Mtim.Nano(),
	}, true
}

// cacheGet returns a cached result only if the file is unchanged since it
// was scanned; a stale entry is evicted.
func cacheGet(fid fileID) (*cachedScanResult, bool) {
	return cacheGetKey(fid.key, fid)
}

func cacheGetKey(k cacheKey, fid fileID) (*cachedScanResult, bool) {
	c, ok := binaryCache.Get(k)
	if !ok {
		return nil, false
	}
	if c.size != fid.size || c.mtimeNs != fid.mtimeNs {
		binaryCache.Remove(k)
		return nil, false
	}
	return c, true
}

func cacheAdd(fid fileID, res *cachedScanResult) {
	res.size, res.mtimeNs = fid.size, fid.mtimeNs
	binaryCache.Add(fid.key, res)
}

// binaryCache is an LRU cache keyed by (dev, inode), validated by size+mtime.
// Capacity 1024 is used to handle large clusters where each pod/container
// might have unique inodes for its binaries, preventing expensive ELF parsing thrashing.
var binaryCache, _ = lru.New[cacheKey, *cachedScanResult](1024)

// pathCache is a secondary LRU keyed by hostPath (the on-disk binary path as seen
// from the host's /proc/<pid>/root). It maps hostPath → the inode of the last
// successful scan for that path.
//
// Why: when a container restarts, its overlayfs layer gets a new inode even though
// the binary content is identical. binaryCache misses on the new inode and would
// re-parse the ELF for every restart. pathCache lets ScanBinary detect this case
// by checking whether the same path was already scanned under a different inode,
// aliasing the new inode to the existing cachedScanResult without re-opening the ELF.
var pathCache, _ = lru.New[string, cacheKey](1024)

// LocType mirrors BPF enum go_location_type.
const (
	LocInvalid  uint32 = 0
	LocStack    uint32 = 1
	LocRegister uint32 = 2
)

// ArgLocation matches BPF struct go_arg_location { type, offset }.
type ArgLocation struct {
	Type   uint32
	Offset int32
}

// InvalidLoc is returned for unresolved argument locations.
var InvalidLoc = ArgLocation{Type: LocInvalid, Offset: -1}

// Offset table indices — must match go_http2_symaddrs.h enum go_offset_kind.
const (
	GoOffGRPCStreamMethod       = 0
	GoOffGRPCStreamID           = 1
	GoOffGRPCTransportConn      = 2
	GoOffGRPCStatusS            = 3
	GoOffGRPCStatusCode         = 4
	GoOffFDSysfd                = 5
	GoOffConnFD                 = 6
	GoOffFDLaddr                = 7
	GoOffFDRaddr                = 8
	GoOffTCPAddrPort            = 9
	GoOffTCPAddrIP              = 10
	GoOffGRPCV160               = 11
	GoOffGRPCV169               = 12
	GoOffGRPCServerStreamStream = 13
	GoOffGRPCServerStreamST     = 14
	GoOffGRPCStreamST           = 15
	GoOffTLSConnConn            = 16
	GoOffMetaFieldsPtr          = 17 // offset of Fields.Ptr in MetaHeadersFrame
	GoOffMetaFieldsLen          = 18 // offset of Fields.Len in MetaHeadersFrame
	GoOffHframeStreamID         = 19 // offset of StreamID in FrameHeader
	GoOffHfieldSize             = 20 // sizeof(hpack.HeaderField)
	GoOffLoopyWriterFramer      = 21 // loopyWriter → framer (Framer ptr)
	GoOffH2SCHpackEncoder       = 22 // http2serverConn → hpackEncoder ptr
	GoOffH2SCConn               = 23 // http2serverConn → conn (net.Conn iface)
	GoOffWriteResStreamID       = 24 // http2writeResHeaders → streamID
	GoOffWriteResEndStream      = 25 // http2writeResHeaders → endStream
	GoOffMax                    = 26
)

// GoOffsetTable matches BPF struct go_offset_table.
// Populated per-binary and pushed to BPF map keyed by inode.
type GoOffsetTable struct {
	Offsets [GoOffMax]int64
}

// GoUProbeTarget is a Go binary that has gRPC / HTTP/2 symbols.
type GoUProbeTarget struct {
	// PID that uses this binary.
	PID uint32
	// Host path to the ELF binary (resolved through /proc/PID/root).
	BinaryPath string
	// Inode of the binary (for offset table BPF map key).
	Inode uint64
	// Resolved symbol addresses for uprobe attachment.
	Symbols map[string]uint64
	// Offset table pushed to BPF map.
	OffsetTable GoOffsetTable
	// GoTlsOffsets holds crypto/tls.(*Conn).Write/Read entry+ret offsets.
	// Nil when the binary doesn't use crypto/tls.
	GoTlsOffsets *GoTlsOffsets
}

// TargetSymbols are the Go function symbols we want to attach uprobes to.
// Keys are short IDs used for probe attachment, values are candidate symbol names.
// Adapted from OpenTelemetry's go_grpc.c probe targets.
var TargetSymbols = map[string][]string{
	"server_handleStream": {
		"google.golang.org/grpc.(*Server).handleStream",
	},
	"transport_writeStatus": {
		"google.golang.org/grpc/internal/transport.(*http2Server).WriteStatus",
	},
	"ClientConn_Invoke": {
		"google.golang.org/grpc.(*ClientConn).Invoke",
	},
	"ClientConn_NewStream": {
		"google.golang.org/grpc.(*ClientConn).NewStream",
	},
	"clientStream_RecvMsg": {
		"google.golang.org/grpc.(*clientStream).RecvMsg",
	},
	"operate_headers_server": {
		"google.golang.org/grpc/internal/transport.(*http2Server).operateHeaders",
	},
	"operate_headers_client": {
		"google.golang.org/grpc/internal/transport.(*http2Client).operateHeaders",
	},
	"net_http_processHeaders": {
		"net/http.(*http2serverConn).processHeaders",
	},
	"loopy_writer_write_header": {
		"google.golang.org/grpc/internal/transport.(*loopyWriter).writeHeader",
	},
	"hpack_write_field": {
		"golang.org/x/net/http2/hpack.(*Encoder).WriteField",
	},
	"http2_write_res_headers": {
		"net/http.(*http2writeResHeaders).writeFrame",
	},
	// Go crypto/tls — entry probes only.
	// Return probes use ret-instruction offsets (not uretprobes) and are
	// attached separately via GoTlsOffsets. See attachGoTlsRetProbes.
	"go_tls_write": {
		"crypto/tls.(*Conn).Write",
	},
	"go_tls_read": {
		"crypto/tls.(*Conn).Read",
	},
}

// ScanBinary checks a single binary (by host path + inode) for Go gRPC symbols
// and returns a GoUProbeTarget if it's a relevant Go binary. Returns nil if the
// binary is not Go, has no gRPC/HTTP2 symbols, or is already negatively cached.
//
// This is the O(1) entry point for the unified proc walker — it avoids the full
// /proc walk that ScanProc() does internally.
func ScanBinary(pid uint32, hostPath string, inode uint64) *GoUProbeTarget {
	if inode == 0 {
		return nil
	}

	// Identify the binary by (dev, ino) and validate size/mtime on cache hits.
	fid, ok := statFileID(hostPath)
	if !ok || fid.key.ino != inode {
		return nil // stat failed or the path no longer refers to this inode
	}

	// Check the binary scan cache (keyed by dev+inode — O(1) fast path).
	if cached, ok := cacheGet(fid); ok {
		if cached.symbols == nil {
			return nil // negative cache: known non-Go or non-gRPC binary
		}
		return &GoUProbeTarget{
			PID:          pid,
			BinaryPath:   hostPath,
			Inode:        inode,
			Symbols:      cached.symbols,
			OffsetTable:  cached.offTable,
			GoTlsOffsets: cached.tlsOffsets,
		}
	}

	// Path-based dedup: container restarts on overlayfs assign a new inode to the
	// same binary content, causing a binaryCache miss even though we already parsed
	// the ELF. Check whether we scanned the same hostPath under a previous inode.
	if prevKey, ok := pathCache.Get(hostPath); ok && prevKey != fid.key {
		// cacheGetKey validates size+mtime, so a different binary that merely
		// lives at the same path is never aliased.
		if cached, ok2 := cacheGetKey(prevKey, fid); ok2 {
			// Alias the new inode to the existing result — no ELF re-open needed.
			cacheAdd(fid, cached)
			pathCache.Add(hostPath, fid.key) // update to the current key
			if cached.symbols == nil {
				return nil
			}
			kg.Debugf("ScanBinary path-cache hit: path=%s old_inode=%d new_inode=%d — skipping ELF re-parse",
				hostPath, prevKey.ino, inode)
			return &GoUProbeTarget{
				PID:          pid,
				BinaryPath:   hostPath,
				Inode:        inode,
				Symbols:      cached.symbols,
				OffsetTable:  cached.offTable,
				GoTlsOffsets: cached.tlsOffsets,
			}
		}
	}

	// Quick check: is it a Go binary?
	if !isGoBinary(hostPath) {
		cacheAdd(fid, &cachedScanResult{symbols: nil}) // negative cache
		pathCache.Add(hostPath, fid.key)
		return nil
	}

	// Open ELF and look for gRPC symbols.
	ef, err := elf.Open(hostPath)
	if err != nil {
		return nil
	}

	syms, err := resolveSymbols(ef, hostPath)
	_ = ef.Close() // #nosec G104 -- best-effort close of read-only ELF fd
	if err != nil || len(syms) == 0 {
		cacheAdd(fid, &cachedScanResult{symbols: nil}) // negative cache
		pathCache.Add(hostPath, fid.key)
		return nil
	}

	kg.Debugf("Found Go HTTP/2 binary for uprobe path=%s pid=%d symbols=%d",
		hostPath, pid, len(syms))

	// Build offset table with defaults.
	offTable := DefaultOffsetTable()

	// Detect gRPC version and apply version-specific offsets.
	grpcVer := GetGrpcLibVersion(hostPath)
	ApplyVersionOffsets(&offTable, grpcVer)

	// Discover Go TLS ret instruction offsets for uprobe-at-ret pattern.
	var tlsOffsets *GoTlsOffsets
	if _, hasTLS := syms["go_tls_write"]; hasTLS {
		offsets, tlsErr := FindGoTlsOffsets(hostPath)
		if tlsErr != nil {
			kg.Warnf("Go TLS offset discovery failed (uretprobe fallback disabled) path=%s err=%v",
				hostPath, tlsErr)
		} else {
			tlsOffsets = &offsets
			kg.Debugf("Go TLS ret offsets discovered path=%s write_exits=%d read_exits=%d abi=%d",
				hostPath, len(offsets.GoWriteOffset.Exits), len(offsets.GoReadOffset.Exits), offsets.Abi)
		}
	}

	// Store in cache for future scan cycles. Also record in pathCache so that
	// a container restart (new inode, same binary content) hits the fast path.
	cacheAdd(fid, &cachedScanResult{
		symbols:    syms,
		offTable:   offTable,
		grpcVer:    grpcVer,
		tlsOffsets: tlsOffsets,
		inode:      inode,
	})
	pathCache.Add(hostPath, fid.key)

	return &GoUProbeTarget{
		PID:          pid,
		BinaryPath:   hostPath,
		Inode:        inode,
		Symbols:      syms,
		OffsetTable:  offTable,
		GoTlsOffsets: tlsOffsets,
	}
}

// ScanProc scans /proc for Go binaries that use gRPC or net/http HTTP/2.
// Returns a list of targets suitable for uprobe attachment.
func ScanProc() ([]GoUProbeTarget, error) {
	entries, err := os.ReadDir(ssl.ProcRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ssl.ProcRoot, err)
	}

	// Track binary→PIDs to avoid redundant ELF analysis.
	type pidEntry struct {
		pid      uint32
		exePath  string
		hostPath string
	}
	binMap := make(map[string][]pidEntry)

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var pid uint32
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil {
			continue
		}
		if pid == 0 {
			continue
		}
		// Skip our own process — attaching uprobes to ourselves corrupts
		// the Go runtime stack during dynamic stack growth, causing
		// "unexpected return pc" panics in the K8s client JSON decoder.
		if pid == 1 || ssl.IsSelfProcess(int(pid)) {
			continue
		}
		// Use native /proc — /proc/<pid>/exe is a magic symlink
		// that fails with ENOENT across bind mounts (like ssl.ProcRoot).
		exeLink := fmt.Sprintf("/proc/%d/exe", pid)
		exePath, err := os.Readlink(exeLink)
		if err != nil {
			continue
		}
		// Resolve through procfs root for containerised binaries.
		// We use native /proc directly instead of ssl.ProcRoot to avoid ebpf/link
		// failing with ENOENT when crossing the /host/procfs bind mount.
		hostPath := fmt.Sprintf("/proc/%d/root%s", pid, exePath)
		if _, err := os.Stat(hostPath); err != nil {
			hostPath = exePath
		}
		binMap[hostPath] = append(binMap[hostPath], pidEntry{pid: pid, exePath: exePath, hostPath: hostPath})
	}

	var targets []GoUProbeTarget
	for hostPath, pids := range binMap {
		// Resolve inode early — needed for both cache validation and BPF map key.
		fid, fidOK := statFileID(hostPath)
		if !fidOK {
			continue // stat failed, can't safely cache or identify
		}
		inode := fid.key.ino

		// Check the binary scan cache.
		if cached, ok := cacheGet(fid); ok {
			if cached.symbols == nil {
				continue // negative cache: known non-Go or non-gRPC binary
			}
			for _, pe := range pids {
				targets = append(targets, GoUProbeTarget{
					PID:          pe.pid,
					BinaryPath:   pe.hostPath,
					Inode:        inode,
					Symbols:      cached.symbols,
					OffsetTable:  cached.offTable,
					GoTlsOffsets: cached.tlsOffsets,
				})
			}
			continue
		}

		// Quick check: is it a Go binary?
		if !isGoBinary(hostPath) {
			cacheAdd(fid, &cachedScanResult{symbols: nil}) // negative cache
			continue
		}

		// Open ELF and look for gRPC symbols.
		ef, err := elf.Open(hostPath)
		if err != nil {
			continue
		}

		syms, err := resolveSymbols(ef, hostPath)
		_ = ef.Close() // #nosec G104 -- best-effort close of read-only ELF fd
		if err != nil {
			continue
		}
		if len(syms) == 0 {
			continue
		}

		kg.Debugf("Found Go HTTP/2 binary for uprobe path=%s pids=%d symbols=%d",
			hostPath, len(pids), len(syms))

		// Build offset table with defaults.
		offTable := DefaultOffsetTable()

		// Detect gRPC version and apply version-specific offsets.
		grpcVer := GetGrpcLibVersion(hostPath)
		ApplyVersionOffsets(&offTable, grpcVer)

		// Discover Go TLS ret instruction offsets for uprobe-at-ret pattern.
		var tlsOffsets *GoTlsOffsets
		if _, hasTLS := syms["go_tls_write"]; hasTLS {
			offsets, tlsErr := FindGoTlsOffsets(hostPath)
			if tlsErr != nil {
				kg.Warnf("Go TLS offset discovery failed (uretprobe fallback disabled) path=%s err=%v",
					hostPath, tlsErr)
			} else {
				tlsOffsets = &offsets
				kg.Debugf("Go TLS ret offsets discovered path=%s write_exits=%d read_exits=%d abi=%d",
					hostPath, len(offsets.GoWriteOffset.Exits), len(offsets.GoReadOffset.Exits), offsets.Abi)
			}
		}

		// Store in cache for future scan cycles.
		cacheAdd(fid, &cachedScanResult{
			symbols:    syms,
			offTable:   offTable,
			grpcVer:    grpcVer,
			tlsOffsets: tlsOffsets,
			inode:      inode,
		})

		for _, pe := range pids {
			targets = append(targets, GoUProbeTarget{
				PID:          pe.pid,
				BinaryPath:   pe.hostPath,
				Inode:        inode,
				Symbols:      syms,
				OffsetTable:  offTable,
				GoTlsOffsets: tlsOffsets,
			})
		}
	}

	return targets, nil
}

// isGoBinary checks if a binary contains Go build info.
func isGoBinary(path string) bool {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return false
	}
	return info.GoVersion != ""
}

// resolveSymbols looks up the target function symbols in the ELF binary.
// Returns a map of short_id → virtual address.
func resolveSymbols(ef *elf.File, path string) (map[string]uint64, error) {
	allSyms, err := ef.Symbols()
	if err != nil {
		return resolveSymbolsFromPclntab(ef, path)
	}

	// Build a map of name → file offset for quick lookup.
	// cilium/ebpf's UprobeOptions.Address expects file offsets, not virtual
	// addresses. Convert using: offset = sym.Value - prog.Vaddr + prog.Off
	// (same logic as cilium/ebpf internal symbol resolution).
	symMap := make(map[string]uint64, len(allSyms))
	for _, s := range allSyms {
		if s.Value == 0 {
			continue
		}
		// Convert vaddr → file offset using program headers.
		offset := s.Value
		for _, prog := range ef.Progs {
			if prog.Type != elf.PT_LOAD {
				continue
			}
			if prog.Vaddr <= s.Value && s.Value < (prog.Vaddr+prog.Memsz) {
				offset = s.Value - prog.Vaddr + prog.Off
				break
			}
		}
		symMap[s.Name] = offset
	}

	result := make(map[string]uint64)
	for shortID, candidates := range TargetSymbols {
		for _, candidate := range candidates {
			// Try exact match first, then vendor-prefixed match.
			if addr, ok := symMap[candidate]; ok {
				result[shortID] = addr
				break
			}
			// Try with vendor prefix: look for suffix match.
			for name, addr := range symMap {
				if strings.HasSuffix(name, candidate) {
					result[shortID] = addr
					break
				}
			}
		}
	}

	return result, nil
}

// resolveSymbolsFromPclntab is a fallback for stripped Go binaries.
// It parses the .gopclntab section using debug/gosym.
func resolveSymbolsFromPclntab(ef *elf.File, path string) (map[string]uint64, error) {
	var pclndata []byte
	if sec := ef.Section(".gopclntab"); sec != nil {
		var rerr error
		pclndata, rerr = elfutil.ReadSection(sec, elfutil.MaxPclntabSize)
		if rerr != nil {
			return nil, fmt.Errorf("read .gopclntab from %s: %w", path, rerr)
		}
	}
	var textAddr uint64
	if sec := ef.Section(".text"); sec != nil {
		textAddr = sec.Addr
	}
	if pclndata == nil {
		return nil, fmt.Errorf("read symbols from %s: no .symtab or .gopclntab", path)
	}

	var symtabdat []byte
	if sec := ef.Section(".gosymtab"); sec != nil {
		var rerr error
		symtabdat, rerr = elfutil.ReadSection(sec, elfutil.MaxPclntabSize)
		if rerr != nil {
			return nil, fmt.Errorf("read .gosymtab from %s: %w", path, rerr)
		}
	}

	lineTab := gosym.NewLineTable(pclndata, textAddr)
	symTab, err := gosym.NewTable(symtabdat, lineTab)
	if err != nil {
		return nil, fmt.Errorf("parse .gopclntab from %s: %w", path, err)
	}

	symMap := make(map[string]uint64)
	for _, f := range symTab.Funcs {
		if f.Value == 0 {
			continue
		}
		offset := f.Value
		for _, prog := range ef.Progs {
			if prog.Type != elf.PT_LOAD {
				continue
			}
			if prog.Vaddr <= f.Value && f.Value < (prog.Vaddr+prog.Memsz) {
				offset = f.Value - prog.Vaddr + prog.Off
				break
			}
		}
		symMap[f.Name] = offset
	}

	result := make(map[string]uint64)
	for shortID, candidates := range TargetSymbols {
		for _, candidate := range candidates {
			if addr, ok := symMap[candidate]; ok {
				result[shortID] = addr
				break
			}
			for name, addr := range symMap {
				if strings.HasSuffix(name, candidate) {
					result[shortID] = addr
					break
				}
			}
		}
	}
	return result, nil
}
