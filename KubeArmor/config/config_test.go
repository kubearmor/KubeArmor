// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package config

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
)

func TestLoadConfigPackagingDefaults(t *testing.T) {
	origArgs := os.Args
	origCommandLine := flag.CommandLine
	origCfg := GlobalCfg
	t.Cleanup(func() {
		os.Args = origArgs
		flag.CommandLine = origCommandLine
		GlobalCfg = origCfg
		viper.Reset()
	})

	os.Args = origArgs[:1]
	flag.CommandLine = flag.NewFlagSet(origArgs[0], flag.ContinueOnError)
	viper.Reset()

	packagingCfg := filepath.Join("..", "packaging", "kubearmor.yaml")
	t.Setenv("KUBEARMOR_CFG", packagingCfg)

	if err := LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() failed with %s: %v", packagingCfg, err)
	}

	if GlobalCfg.LogPath != "/var/log/kubearmor/kubearmor.log" {
		t.Fatalf("expected LogPath=/var/log/kubearmor/kubearmor.log, got %q", GlobalCfg.LogPath)
	}
	if GlobalCfg.HostVisibility != "process,file,network,capabilities" {
		t.Fatalf("expected HostVisibility=process,file,network,capabilities, got %q", GlobalCfg.HostVisibility)
	}
	if !GlobalCfg.HostPolicy || GlobalCfg.K8sEnv {
		t.Fatalf("unexpected systemd defaults: HostPolicy=%v K8sEnv=%v", GlobalCfg.HostPolicy, GlobalCfg.K8sEnv)
	}
}
