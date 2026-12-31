// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

//go:build fipsstrict

package main

import (
	"crypto/fips140"
	"log"
)

func init() {
	if !fips140.Enforced() {
		log.Fatalf("FIPS 140-3 strict mode is required but not enforced (enabled=%v, enforced=%v, version=%s)",
			fips140.Enabled(), fips140.Enforced(), fips140.Version())
	}
}
