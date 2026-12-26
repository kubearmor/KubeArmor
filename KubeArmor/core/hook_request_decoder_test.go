// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

type testHookRequest struct{ Container struct{ ContainerID string } }

type fragmentedReader struct{ r io.Reader }

func (r fragmentedReader) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	return r.r.Read(p)
}

func TestHookRequestDecoder(t *testing.T) {
	for _, size := range []int{10, 8192} {
		t.Run(fmtSize(size), func(t *testing.T) {
			var want testHookRequest
			want.Container.ContainerID = strings.Repeat("x", size)
			b, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			d := newHookRequestDecoder(fragmentedReader{strings.NewReader(string(b) + string(b))})
			for i := 0; i < 2; i++ {
				var got testHookRequest
				if err := d.decode(&got); err != nil {
					t.Fatal(err)
				}
				if got.Container.ContainerID != want.Container.ContainerID {
					t.Fatal("container ID changed")
				}
			}
		})
	}
}

func fmtSize(size int) string {
	if size > 4096 {
		return "large"
	}
	return "normal"
}

func TestHookRequestDecoderRejectsInvalid(t *testing.T) {
	tests := []struct {
		name, input string
		want        error
	}{
		{"malformed", `{]`, nil},
		{"oversized", `{"container":{"ContainerID":"` + strings.Repeat("x", maxHookRequestSize) + `"}}`, errHookRequestTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newHookRequestDecoder(strings.NewReader(tc.input))
			var req testHookRequest
			err := d.decode(&req)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
