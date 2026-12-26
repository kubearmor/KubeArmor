// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package config

import (
	"testing"

	"github.com/spf13/viper"
)

func TestLoadDynamicConfigThrottlingValidation(t *testing.T) {
	tests := []struct {
		name            string
		maxAlertPerSec  int
		throttleSec     int
		wantMaxAlert    int32
		wantThrottleSec int32
	}{
		{"valid values are kept", 25, 60, 25, 60},
		{"negative maxAlertPerSec falls back to default", -5, 30, 10, 30},
		{"zero maxAlertPerSec falls back to default", 0, 30, 10, 30},
		{"negative throttleSec falls back to default", 10, -30, 10, 30},
		{"zero throttleSec falls back to default", 10, 0, 10, 30},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Set(ConfigMaxAlertPerSec, tt.maxAlertPerSec)
			viper.Set(ConfigThrottleSec, tt.throttleSec)

			LoadDynamicConfig()

			if GlobalCfg.MaxAlertPerSec != tt.wantMaxAlert {
				t.Errorf("MaxAlertPerSec = %d, want %d", GlobalCfg.MaxAlertPerSec, tt.wantMaxAlert)
			}
			if GlobalCfg.ThrottleSec != tt.wantThrottleSec {
				t.Errorf("ThrottleSec = %d, want %d", GlobalCfg.ThrottleSec, tt.wantThrottleSec)
			}
		})
	}
}
