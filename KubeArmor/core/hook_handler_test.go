// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fd "github.com/kubearmor/KubeArmor/KubeArmor/feeder"
	"github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func TestHandleK8sConn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		id    string
		input string
		ack   string
	}{
		{name: "normal", id: "normal", ack: "ok"},
		{name: "large", id: strings.Repeat("x", 8192), ack: "ok"},
		{name: "malformed", input: `{]`, ack: "invalid"},
		{name: "oversized", input: `{"container":{"ContainerID":"` + strings.Repeat("x", maxHookRequestSize) + `"}}`, ack: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dm := &KubeArmorDaemon{Logger: &fd.Feeder{}, Containers: map[string]types.Container{}, ContainersLock: &sync.RWMutex{}}
			ready := &atomic.Bool{}
			ready.Store(true)
			server, client := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			done := make(chan struct{})
			go func() { defer close(done); dm.handleK8sConn(server, ready) }()
			payload := []byte(tc.input)
			if tc.input == "" {
				var err error
				payload, err = json.Marshal(types.HookRequest{Container: types.Container{ContainerID: tc.id}})
				if err != nil {
					t.Fatal(err)
				}
			}
			go func() { _, _ = client.Write(payload) }()
			ack := make([]byte, len(tc.ack))
			if _, err := io.ReadFull(client, ack); err != nil {
				t.Fatal(err)
			}
			if string(ack) != tc.ack {
				t.Fatalf("ack = %q, want %q", ack, tc.ack)
			}
			_ = client.Close()
			<-done
			if tc.id != "" {
				if _, ok := dm.Containers[tc.id]; !ok {
					t.Fatal("container was not handled")
				}
			} else if len(dm.Containers) != 0 {
				t.Fatal("invalid request was handled")
			}
		})
	}
}
