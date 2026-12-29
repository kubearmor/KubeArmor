// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package monitor

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// putFlags appends a flags argument the way save_to_buffer() writes it: type (u8) | flags (u32)
func putFlags(t *testing.T, buf *bytes.Buffer, argType uint8, flags uint32) {
	t.Helper()
	buf.WriteByte(argType)
	if err := binary.Write(buf, binary.LittleEndian, flags); err != nil {
		t.Fatal(err)
	}
}

func TestMountLogData(t *testing.T) {
	tests := []struct {
		name  string
		flags uint32
		want  string
	}{
		{name: "no flags", flags: 0, want: "0"},
		{name: "single flag", flags: unix.MS_BIND, want: "MS_BIND"},
		{name: "recursive bind", flags: unix.MS_BIND | unix.MS_REC, want: "MS_BIND|MS_REC"},
		{name: "read-only remount", flags: unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_REMOUNT, want: "MS_RDONLY|MS_NOSUID|MS_REMOUNT"},
		{name: "shared slave unbindable", flags: unix.MS_SHARED | unix.MS_SLAVE | unix.MS_UNBINDABLE, want: "MS_UNBINDABLE|MS_SLAVE|MS_SHARED"},
		{name: "time flags", flags: unix.MS_NOATIME | unix.MS_NODIRATIME | unix.MS_RELATIME | unix.MS_STRICTATIME | unix.MS_LAZYTIME, want: "MS_NOATIME|MS_NODIRATIME|MS_RELATIME|MS_STRICTATIME|MS_LAZYTIME"},
		{name: "dirsync and nosymfollow", flags: unix.MS_DIRSYNC | unix.MS_NOSYMFOLLOW, want: "MS_DIRSYNC|MS_NOSYMFOLLOW"},
		{name: "private propagation", flags: unix.MS_REC | unix.MS_PRIVATE, want: "MS_REC|MS_PRIVATE"},
		{name: "legacy magic number", flags: unix.MS_MGC_VAL | unix.MS_BIND, want: "MS_BIND"},
		{name: "unknown bit", flags: unix.MS_RDONLY | 1<<9, want: "MS_RDONLY|512"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			putStr(t, buf, "/src", 5)
			putStr(t, buf, "/dst", 5)
			putStr(t, buf, "ext4", 5)
			putFlags(t, buf, mountFlagT, tc.flags)
			putStr(t, buf, "opts", 5)

			args, err := GetArgs(buf, 5)
			if err != nil {
				t.Fatal(err)
			}
			want := " source=/src target=/dst filesystem=ext4 mountflag=" + tc.want + " data=opts"
			if got := mountLogData(args); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestUmountLogData(t *testing.T) {
	tests := []struct {
		name  string
		flags uint32
		want  string
	}{
		{name: "no flags", flags: 0, want: "0"},
		{name: "single flag", flags: unix.MNT_DETACH, want: "MNT_DETACH"},
		{name: "combined flags", flags: unix.MNT_DETACH | unix.UMOUNT_NOFOLLOW, want: "MNT_DETACH|UMOUNT_NOFOLLOW"},
		{name: "unknown bit", flags: unix.MNT_FORCE | 1<<9, want: "MNT_FORCE|512"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			putStr(t, buf, "/dst", 5)
			putFlags(t, buf, umountFlagT, tc.flags)

			args, err := GetArgs(buf, 2)
			if err != nil {
				t.Fatal(err)
			}
			want := " target=/dst flag=" + tc.want
			if got := umountLogData(args); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}
