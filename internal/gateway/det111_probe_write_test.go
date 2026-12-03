// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"io"
	"testing"
)

type det111FailWriter struct {
	short bool
}

func (w det111FailWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 1, nil
	}
	return 0, io.ErrClosedPipe
}

func TestDET111WriteRowFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		w    det111FailWriter
		want error
	}{
		{"closed", det111FailWriter{}, io.ErrClosedPipe},
		{"short", det111FailWriter{short: true}, io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := det111WriteRow(tc.w, "key", "strict", "hook-cc", "allow NONE "); !errors.Is(err, tc.want) {
				t.Fatalf("write error = %v, want %v", err, tc.want)
			}
		})
	}
}
