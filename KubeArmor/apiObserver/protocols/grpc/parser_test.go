// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package grpc

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestDecodePBToTextDepthAndOutputCap(t *testing.T) {
	// Build a 20-level nested protobuf message: field 1 containing field 1 containing ... "leaf".
	msg := protowire.AppendTag(nil, 1, protowire.BytesType)
	msg = protowire.AppendString(msg, "leaf")
	for i := 0; i < 20; i++ {
		outer := protowire.AppendTag(nil, 1, protowire.BytesType)
		outer = protowire.AppendBytes(outer, msg)
		msg = outer
	}

	got := DecodePBToText(msg, false)
	if got == "" || got == "<empty>" {
		t.Fatalf("expected non-empty decoded text for nested protobuf, got %q", got)
	}
	if len(got) > maxBodyBytes {
		t.Fatalf("decoded output length %d exceeded maxBodyBytes (%d)", len(got), maxBodyBytes)
	}

	// Build a large flat protobuf (>32KB) and confirm rendered output is capped.
	var big []byte
	val := strings.Repeat("A", 500)
	for i := 1; i <= 80; i++ {
		big = protowire.AppendTag(big, protowire.Number(i), protowire.BytesType)
		big = protowire.AppendString(big, val)
	}
	gotBig := DecodePBToText(big, false)
	if len(gotBig) > maxBodyBytes {
		t.Fatalf("large decoded output length %d exceeded maxBodyBytes (%d)", len(gotBig), maxBodyBytes)
	}
	if !strings.Contains(gotBig, "1: ") {
		t.Fatalf("expected first field to be rendered, got prefix %q", gotBig[:min(len(gotBig), 60)])
	}
}

func TestDecodePBToTextGzipLargePayload(t *testing.T) {
	// Build a valid protobuf > 512 bytes (previously broken by 512-byte gzip cap).
	var raw []byte
	raw = protowire.AppendTag(raw, 1, protowire.BytesType)
	raw = protowire.AppendString(raw, strings.Repeat("hello-grpc-", 80)) // 880 bytes
	raw = protowire.AppendTag(raw, 2, protowire.VarintType)
	raw = protowire.AppendVarint(raw, 42)

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("gzip write failed: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close failed: %v", err)
	}

	got := DecodePBToText(gzBuf.Bytes(), true)
	if got == "<empty>" || got == "<Failed to gunzip data>" {
		t.Fatalf("expected gzipped >512B protobuf to decode, got %q", got)
	}
	if !strings.Contains(got, "2: 42") {
		t.Fatalf("expected varint field 2: 42 in decoded output, got %q", got)
	}
}

func TestDecodePBToTextASCIIFixedAmbiguity(t *testing.T) {
	// Printable ASCII strings whose bytes coincidentally parse as Fixed32/Fixed64
	// protobuf tags (e.g. "e5b-1" -> tag 0x65 = field 12 fixed32 + "5b-1") must
	// render as quoted strings rather than nested submessages.
	for _, s := range []string{"e5b-1", "mmmmm", "uuuuu", "=====", "abcdefghi", "hello-world"} {
		var b []byte
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendString(b, s)
		got := DecodePBToText(b, false)
		want := "1: \"" + s + "\"\n"
		if got != want {
			t.Errorf("DecodePBToText(%q) = %q, want %q", s, got, want)
		}
	}

	// Genuine nested message containing a non-printable Fixed32 (1.5f = 0x3fc00000)
	// must still be decoded as a nested message.
	var inner []byte
	inner = protowire.AppendTag(inner, 1, protowire.Fixed32Type)
	inner = protowire.AppendFixed32(inner, 0x3fc00000)
	var outer []byte
	outer = protowire.AppendTag(outer, 1, protowire.BytesType)
	outer = protowire.AppendBytes(outer, inner)
	got := DecodePBToText(outer, false)
	if !strings.Contains(got, "1 {\n  1: 0x3fc00000\n}") {
		t.Errorf("expected genuine nested fixed32 message to stay nested, got %q", got)
	}
}
