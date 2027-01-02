// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package goprobe

import "testing"

func TestCacheKeyIncludesDevAndValidatesFile(t *testing.T) {
	a := fileID{key: cacheKey{dev: 1, ino: 42}, size: 10, mtimeNs: 5}
	b := fileID{key: cacheKey{dev: 2, ino: 42}, size: 10, mtimeNs: 5}
	cacheAdd(a, &cachedScanResult{symbols: map[string]uint64{"x": 1}})

	if _, ok := cacheGet(b); ok {
		t.Fatal("same inode on a different device must not hit")
	}
	if _, ok := cacheGet(a); !ok {
		t.Fatal("expected hit for identical file")
	}
	changed := a
	changed.mtimeNs = 6
	if _, ok := cacheGet(changed); ok {
		t.Fatal("changed mtime must miss")
	}
	if _, ok := cacheGet(a); ok {
		t.Fatal("stale entry should have been evicted")
	}
}
