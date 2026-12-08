// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func testRecordStore(t *testing.T) recordStore {
	t.Helper()
	// Owner-private fixture directories: an elevated Windows token would
	// otherwise give new folders to the Administrators group.
	data := testenv.PrivateSubdir(t, testenv.PrivateTempDir(t), "data")
	testenv.PrivateSubdir(t, data, "sandbox")
	return newRecordStore(data)
}

func testRecord(name, id string) *record {
	return &record{Version: recordVersion, Name: name, ID: id, Harness: "codex",
		Phase: "creating", Project: filepath.Join(os.TempDir(), "project"), Mode: "mount",
		Tier: "user", CreatedAt: time.Now().UTC()}
}

func TestBoxRecordStoreRecoversAValidName(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	loaded := s.loadAll()
	if loaded.unavailable || len(loaded.errs) != 0 || len(loaded.records) != 1 ||
		loaded.records[0].ID != r.ID || loaded.failedNames[r.Name] {
		t.Fatalf("saved Box record did not reload: %+v", loaded)
	}
}

func TestBoxRecordStoreHoldsMalformedNameUntilRepair(t *testing.T) {
	s := testRecordStore(t)
	r := testRecord("alpha", "bx-000000000001")
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte(`{"version":1,"name":"alpha"}`),
		bytes.Replace(good, []byte(`"version":1,`), []byte(`"version":1,"version":1,`), 1),
		bytes.Repeat([]byte("x"), maxRecordBytes+1),
	} {
		if err := safefile.WritePrivate(path, bad); err != nil {
			t.Fatal(err)
		}
		loaded := s.loadAll()
		if loaded.unavailable || !loaded.failedNames[r.Name] || len(loaded.records) != 0 || len(loaded.errs) != 1 {
			t.Fatalf("bad record lost its name hold: %+v", loaded)
		}
	}
	if err := s.save(r); err != nil {
		t.Fatal(err)
	}
	loaded := s.loadAll()
	if loaded.failedNames[r.Name] || len(loaded.records) != 1 || len(loaded.errs) != 0 {
		t.Fatalf("repaired record did not reload: %+v", loaded)
	}
}

func TestBoxRecordStoreHoldsDirectoryAndDuplicateID(t *testing.T) {
	s := testRecordStore(t)
	first := testRecord("alpha", "bx-000000000001")
	if err := s.save(first); err != nil {
		t.Fatal(err)
	}
	second := testRecord("beta", first.ID)
	if err := s.save(second); err != nil {
		t.Fatal(err)
	}
	loaded := s.loadAll()
	if !loaded.failedNames["alpha"] || !loaded.failedNames["beta"] || len(loaded.records) != 0 {
		t.Fatalf("duplicate id did not hold both names: %+v", loaded)
	}
	path, err := s.path("gamma")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	loaded = s.loadAll()
	if !loaded.failedNames["gamma"] || len(loaded.errs) < 2 {
		t.Fatalf("directory record did not hold its name: %+v", loaded)
	}
}

func TestBoxRecordStoreRefusesInvalidSaveWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*record)
	}{
		{"invalid-id", func(r *record) { r.ID = "other" }},
		{"invalid-harness", func(r *record) { r.Harness = "other" }},
		{"relative-project", func(r *record) { r.Project = "relative" }},
		{"invalid-tier", func(r *record) { r.Tier = "admin" }},
		{"stopped-with-restart-marker", func(r *record) { r.Phase = "stopped"; r.Restarting = true }},
		{"ready-without-start", func(r *record) { r.Phase = "ready" }},
		{"ready-without-scope-invocation", func(r *record) { r.Phase = "ready"; r.StartedAt = time.Now().UTC() }},
		{"ready-without-prelaunch-nonce", func(r *record) {
			r.Phase = "ready"
			r.StartedAt = time.Now().UTC()
			r.ScopeInvocation = "0123456789abcdef0123456789abcdef"
		}},
		{"invalid-scope-invocation", func(r *record) { r.ScopeInvocation = "not-an-invocation" }},
		{"invalid-scope-nonce", func(r *record) { r.ScopeNonce = "not-a-nonce" }},
		{"uncertain-without-nonce", func(r *record) { r.Phase = "uncertain" }},
		{"uncertain-with-invocation", func(r *record) {
			r.Phase = "uncertain"
			r.ScopeNonce = "fedcba9876543210fedcba9876543210"
			r.ScopeInvocation = "0123456789abcdef0123456789abcdef"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testRecordStore(t)
			r := testRecord("alpha", "bx-000000000001")
			tc.change(r)
			if err := s.save(r); err == nil {
				t.Fatal("invalid Box record was saved")
			}
			path, err := s.path(r.Name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("invalid record was written: %v", err)
			}
		})
	}
}

func TestBoxRecordStoreStrictlyDecodesRestartMarker(t *testing.T) {
	s := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	rec.Phase = "stopped"
	if err := s.save(rec); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		value string
		valid bool
	}{
		{"false", "false", true},
		{"null", "null", false},
		{"string", `"true"`, false},
		{"true-on-stopped", "true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := bytes.Replace(good, []byte(`"tier":`), []byte(`"restarting":`+tc.value+`,"tier":`), 1)
			if bytes.Equal(candidate, good) {
				t.Fatal("fixture did not add restart marker")
			}
			if err := safefile.WritePrivate(path, candidate); err != nil {
				t.Fatal(err)
			}
			loaded := s.loadAll()
			if tc.valid && (loaded.unavailable || len(loaded.records) != 1 || loaded.failedNames[rec.Name]) ||
				!tc.valid && (loaded.unavailable || len(loaded.records) != 0 || !loaded.failedNames[rec.Name]) {
				t.Fatalf("restart marker decode=%q valid=%t loaded=%+v", tc.value, tc.valid, loaded)
			}
		})
	}
}

func TestBoxRecordStoreRejectsAmbiguousCreationOptions(t *testing.T) {
	s := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	rec.Options = &boxCreateOptions{NoMCP: true}
	if err := s.save(rec); err != nil {
		t.Fatal(err)
	}
	path, err := s.path(rec.Name)
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		old  string
		new  string
	}{
		{"duplicate", `"no_mcp":true`, `"no_mcp":true,"no_mcp":false`},
		{"case-folded duplicate", `"no_mcp":true`, `"no_mcp":true,"NO_MCP":false`},
		{"null array", `"no_mcp":true`, `"no_mcp":true,"unmask":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := bytes.Replace(good, []byte(tc.old), []byte(tc.new), 1)
			if bytes.Equal(candidate, good) {
				t.Fatal("fixture did not change options")
			}
			if err := safefile.WritePrivate(path, candidate); err != nil {
				t.Fatal(err)
			}
			loaded := s.loadAll()
			if loaded.unavailable || len(loaded.records) != 0 || !loaded.failedNames[rec.Name] {
				t.Fatalf("ambiguous options were accepted: records=%d failed=%t errors=%v",
					len(loaded.records), loaded.failedNames[rec.Name], loaded.errs)
			}
		})
	}
}
