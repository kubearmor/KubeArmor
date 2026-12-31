// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package core

import (
	"encoding/json"
	"errors"
	"io"
)

const maxHookRequestSize = 1024 * 1024

var errHookRequestTooLarge = errors.New("hook request exceeds size limit")

type hookRequestDecoder struct {
	limited *io.LimitedReader
	decoder *json.Decoder
}

func newHookRequestDecoder(r io.Reader) *hookRequestDecoder {
	limited := &io.LimitedReader{R: r, N: maxHookRequestSize + 1}
	return &hookRequestDecoder{limited: limited, decoder: json.NewDecoder(limited)}
}

func (d *hookRequestDecoder) decode(req any) error {
	d.limited.N = maxHookRequestSize + 1
	start := d.decoder.InputOffset()
	err := d.decoder.Decode(req)
	if d.decoder.InputOffset()-start > maxHookRequestSize || (err != nil && d.limited.N == 0) {
		return errHookRequestTooLarge
	}
	return err
}
