// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// putStr appends a STR_T argument the way save_str_to_buffer() writes it:
// type (u8) | size including the terminating null (int32) | bytes | null
func putStr(t *testing.T, buf *bytes.Buffer, s string, size int32) {
	t.Helper()
	buf.WriteByte(strT)
	if err := binary.Write(buf, binary.LittleEndian, size); err != nil {
		t.Fatal(err)
	}
	buf.WriteString(s)
	if size > 0 {
		buf.WriteByte(0)
	}
}

// putSockaddrIn appends a SOCKADDR_T argument holding a struct sockaddr_in
func putSockaddrIn(t *testing.T, buf *bytes.Buffer, ip [4]byte, port uint16) {
	t.Helper()
	buf.WriteByte(sockAddrT)
	if err := binary.Write(buf, binary.LittleEndian, int16(2)); err != nil { // AF_INET
		t.Fatal(err)
	}
	if err := binary.Write(buf, binary.BigEndian, port); err != nil {
		t.Fatal(err)
	}
	buf.Write(ip[:])
	buf.Write(make([]byte, 8)) // sin_zero
}

func TestReadStringFromBuff(t *testing.T) {
	tests := []struct {
		name string
		str  string
		size int32
	}{
		{name: "regular string", str: "TCP", size: 4},
		{name: "empty string with null", str: "", size: 1},
		{name: "empty string without null", str: "", size: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			putStr(t, buf, tc.str, tc.size)
			buf.WriteByte(0xAB) // sentinel: must be the next unread byte

			if _, err := readArgTypeFromBuff(buf); err != nil {
				t.Fatal(err)
			}
			got, err := readStringFromBuff(buf)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.str {
				t.Fatalf("got %q, want %q", got, tc.str)
			}
			next, err := buf.ReadByte()
			if err != nil || next != 0xAB {
				t.Fatalf("string was not fully consumed: next byte %#x, err %v", next, err)
			}
		})
	}
}

// the tcp_connect/tcp_accept probes send (STR_T protocol, SOCKADDR_T addr):
// an empty protocol name must not cause the whole event to be dropped
func TestGetArgsTCPEventWithEmptyProtocol(t *testing.T) {
	for _, proto := range []string{"TCP", ""} {
		buf := &bytes.Buffer{}
		putStr(t, buf, proto, int32(len(proto)+1))
		putSockaddrIn(t, buf, [4]byte{127, 0, 0, 1}, 18080)

		args, err := GetArgs(buf, 2)
		if err != nil {
			t.Fatalf("protocol %q: unexpected error: %v", proto, err)
		}
		if len(args) != 2 {
			t.Fatalf("protocol %q: got %d args, want 2", proto, len(args))
		}
		if got, _ := args[0].(string); got != proto {
			t.Fatalf("protocol: got %q, want %q", got, proto)
		}
		addr, ok := args[1].(map[string]string)
		if !ok {
			t.Fatalf("protocol %q: sockaddr has type %T", proto, args[1])
		}
		if addr["sin_addr"] != "127.0.0.1" || addr["sin_port"] != "18080" {
			t.Fatalf("protocol %q: got sockaddr %v", proto, addr)
		}
	}
}
