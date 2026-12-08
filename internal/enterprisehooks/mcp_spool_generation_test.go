// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A generation always moves forward: past the previous one when the clock
// went back, and to the clock when the previous one is behind it.
func TestNextMCPSpoolGenerationOnlyMovesForward(t *testing.T) {
	now := time.Unix(0, 1_000_000)
	for _, tc := range []struct{ previous, want uint64 }{
		{0, 1_000_000},
		{999_999, 1_000_000},
		{1_000_000, 1_000_001},
		{5_000_000, 5_000_001},
	} {
		if got := nextMCPSpoolGeneration(tc.previous, now); got != tc.want {
			t.Errorf("next after %d at %d = %d, want %d", tc.previous, now.UnixNano(), got, tc.want)
		}
	}
	if got := nextMCPSpoolGeneration(7, time.Unix(0, 0)); got != 8 {
		t.Errorf("next after 7 with no usable clock = %d, want 8", got)
	}
}

// A missing sidecar is a record without a generation, not an error; one
// that names another account, does not parse or is not trusted is an error.
func TestReadMCPSpoolGeneration(t *testing.T) {
	dir := t.TempDir()
	const sid = "S-1-5-21-1-2-3-1001"
	path := filepath.Join(dir, sid+MCPSpoolGenerationSuffix)
	if generation, ok, err := ReadMCPSpoolGeneration(dir, sid, nil); generation != 0 || ok || err != nil {
		t.Fatalf("no sidecar: %d %v %v, want none and no error", generation, ok, err)
	}
	data, err := MarshalMCPSpoolGeneration(sid, 42)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if generation, ok, err := ReadMCPSpoolGeneration(dir, sid, nil); generation != 42 || !ok || err != nil {
		t.Fatalf("sidecar: %d %v %v, want 42", generation, ok, err)
	}
	if _, _, err := ReadMCPSpoolGeneration(dir, sid, func(string, string) error { return errors.New("untrusted") }); err == nil {
		t.Fatal("an untrusted sidecar was read")
	}
	other, err := MarshalMCPSpoolGeneration("S-1-5-21-1-2-3-1002", 42)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"another account": other, "not JSON": []byte("42"),
		"unknown field": []byte(`{"version":1,"key":"` + sid + `","generation":1,"extra":true}`)} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := ReadMCPSpoolGeneration(dir, sid, nil); ok || err == nil {
			t.Errorf("%s: read as a generation", name)
		}
	}
}
