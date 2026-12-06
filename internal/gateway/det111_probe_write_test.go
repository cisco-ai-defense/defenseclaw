// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

type det111FaultSink struct{ fail string }

func (s det111FaultSink) Write(p []byte) (int, error) {
	if s.fail == "trailer" {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (s det111FaultSink) Sync() error {
	if s.fail == "sync" {
		return io.ErrClosedPipe
	}
	return nil
}

func (s det111FaultSink) Close() error {
	if s.fail == "close" {
		return io.ErrClosedPipe
	}
	return nil
}

func TestDET111FatalPersistence(t *testing.T) {
	if mode := os.Getenv("DET111_FATAL_CASE"); mode != "" {
		switch mode {
		case "emit":
			written, errs := 0, 0
			det111EmitRow(t, det111FailWriter{}, "key", "strict", "hook-cc", "allow NONE ", &written, &errs)
		case "trailer", "sync", "close":
			closed := false
			det111FinishRows(t, det111FaultSink{fail: mode}, "#DET111_TRAILER rows=1 lines=1 errors=0 shard=0/1\n", &closed)
		case "skipped":
			det111WriteSkipped(t, filepath.Join(t.TempDir(), "missing", "rows"), []string{"case"})
		default:
			t.Fatalf("unknown fault mode %q", mode)
		}
		return
	}
	for _, tc := range []struct{ mode, want string }{
		{"emit", "DET111 write row"},
		{"trailer", "DET111 write trailer"},
		{"sync", "DET111 sync rows"},
		{"close", "DET111 close rows"},
		{"skipped", "DET111 skipped rows"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDET111FatalPersistence$")
			cmd.Env = append(os.Environ(), "DET111_FATAL_CASE="+tc.mode)
			output, err := cmd.CombinedOutput()
			if err == nil || !bytes.Contains(output, []byte(tc.want)) {
				t.Fatalf("fault %s: subprocess error=%v, want failure containing %q; output=%s", tc.mode, err, tc.want, output)
			}
		})
	}
}

func TestDET111ProbeCallSitesFailOnOutputErrors(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux write-failure devices")
	}
	invalidCase := filepath.Join(t.TempDir(), "invalid.cases.jsonl")
	if err := os.WriteFile(invalidCase, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validCase := filepath.Join(t.TempDir(), "valid.cases.jsonl")
	if err := os.WriteFile(validCase, []byte(`{"id":"probe-write-failure","surface":"tool_call","payload":{"tool_name":"Bash","args":{"command":"echo ok"}}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseEnv := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "DET111_") {
			baseEnv = append(baseEnv, entry)
		}
	}
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"row", []string{"DET111_OUT=/dev/full", "DET111_GEN=corpus", "DET111_CASES=" + validCase, "DET111_ROUTES=hook-cc", "DET111_BENIGN=0", "DET111_NATIVE=0"}, "DET111 write row"},
		{"trailer", []string{"DET111_OUT=/dev/full", "DET111_GEN=corpus"}, "DET111 write trailer"},
		{"skipped", []string{"DET111_OUT=/proc/self/status", "DET111_GEN=corpus", "DET111_CASES=" + invalidCase}, "DET111 skipped rows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDET111Probe$", "-test.timeout=5m")
			cmd.Env = append(append([]string{}, baseEnv...), tc.env...)
			output, err := cmd.CombinedOutput()
			if err == nil || !bytes.Contains(output, []byte(tc.want)) {
				t.Fatalf("probe %s: subprocess error=%v, want failure containing %q; output=%s", tc.name, err, tc.want, output)
			}
		})
	}
}
