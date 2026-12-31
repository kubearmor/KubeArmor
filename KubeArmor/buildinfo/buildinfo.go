// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package buildinfo is responsible for providing kubearmor build info.
package buildinfo

import (
	"crypto/fips140"

	kg "github.com/kubearmor/KubeArmor/KubeArmor/log"
)

// GitSummary represents build-time info for git commit,tag
var GitSummary string

// GitBranch represents build-time info for git branch
var GitBranch string

// BuildDate represents build-time info for build date
var BuildDate string

// Provides KubeArmor build time info
func PrintBuildDetails() {
	kg.Printf("FIPS-140: enabled=%v, enforced=%v, version=%s",
		fips140.Enabled(), fips140.Enforced(), fips140.Version())
	if GitSummary == "" {
		return
	}
	kg.Printf("BUILD-INFO: version: %v, branch: %v, date: %v",
		GitSummary, GitBranch, BuildDate)
}
