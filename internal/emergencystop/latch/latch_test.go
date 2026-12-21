// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package latch

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRenderParseAndMatch(t *testing.T) {
	now := time.Unix(1700000000, 0)
	raw, err := Render(7, []Entry{
		{ExpiresAtUnix: 0, ScopeKind: ScopeConnectors, Connectors: []string{"claude-code", "cursor"}},
		{ExpiresAtUnix: now.Add(time.Hour).Unix(), ScopeKind: ScopeConnectors, Connectors: []string{"codex"}},
		{ExpiresAtUnix: now.Add(-time.Second).Unix(), ScopeKind: ScopeAll}, // expired
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	doc, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.Epoch != 7 || len(doc.Entries) != 3 {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	if !doc.Matches("claudecode", now) || !doc.Matches("claude-code", now) {
		t.Fatal("expected claudecode to match")
	}
	if !doc.Matches("cursor", now) || !doc.Matches("codex", now) {
		t.Fatal("expected cursor and codex to match")
	}
	if doc.Matches("opencode", now) {
		t.Fatal("expected opencode NOT to match (expired all + non-matching connectors)")
	}
	// After 2 hours, codex expires, claudecode stays (persistent).
	later := now.Add(2 * time.Hour)
	if doc.Matches("codex", later) {
		t.Fatal("expected codex to expire")
	}
	if !doc.Matches("claudecode", later) {
		t.Fatal("expected persistent claudecode entry to remain active")
	}
}

func TestRenderOverflowWidensNeverDrops(t *testing.T) {
	entries := make([]Entry, 0, MaxLines+5)
	for i := 0; i < MaxLines+5; i++ {
		entries = append(entries, Entry{
			ExpiresAtUnix: int64(1800000000 + i),
			ScopeKind:     ScopeConnectors,
			Connectors:    []string{"claudecode"},
		})
	}
	raw, err := Render(3, entries)
	if err != nil {
		t.Fatalf("Render overflow: %v", err)
	}
	doc, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse widened: %v", err)
	}
	if len(doc.Entries) != 1 || doc.Entries[0].ScopeKind != ScopeScoped || doc.Entries[0].ExpiresAtUnix != int64(1800000000+MaxLines+4) {
		t.Fatalf("expected single widened scoped entry with max expiry, got %+v", doc.Entries)
	}

	// Persistent entry in overflow forces expiry=0 (persistent).
	entries[10].ExpiresAtUnix = 0
	raw, err = Render(4, entries)
	if err != nil {
		t.Fatalf("Render persistent overflow: %v", err)
	}
	doc, err = Parse(raw)
	if err != nil {
		t.Fatalf("Parse persistent widened: %v", err)
	}
	if doc.Entries[0].ExpiresAtUnix != 0 {
		t.Fatalf("expected persistent widened expiry 0, got %d", doc.Entries[0].ExpiresAtUnix)
	}
}

func TestCheckFailClosedOnCorruptSymlinkOversizedAndUntrusted(t *testing.T) {
	now := time.Unix(1700000000, 0)
	dir := t.TempDir()

	// Missing file -> not held.
	missing := filepath.Join(dir, "absent")
	res := Check(missing, "claudecode", now, Options{})
	if res.Held || res.Corrupt {
		t.Fatalf("missing latch must not be held: %+v", res)
	}

	// Corrupt bytes -> fail closed.
	corrupt := filepath.Join(dir, "corrupt")
	if err := os.WriteFile(corrupt, []byte("not-a-latch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = Check(corrupt, "claudecode", now, Options{})
	if !res.Held || !res.Corrupt {
		t.Fatalf("corrupt latch must fail closed: %+v", res)
	}

	// Oversized file -> fail closed.
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", MaxBytes+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	res = Check(big, "claudecode", now, Options{})
	if !res.Held || !res.Corrupt {
		t.Fatalf("oversized latch must fail closed: %+v", res)
	}

	// Symlink -> fail closed.
	valid := filepath.Join(dir, "valid")
	raw, _ := Render(1, []Entry{{ExpiresAtUnix: now.Add(-time.Hour).Unix(), ScopeKind: ScopeAll}})
	if err := os.WriteFile(valid, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	// Expired valid file is not held.
	if r := Check(valid, "claudecode", now, Options{}); r.Held || r.Corrupt || r.Epoch != 1 {
		t.Fatalf("expired valid latch should not hold: %+v", r)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(valid, link); err != nil {
			t.Fatal(err)
		}
		res = Check(link, "claudecode", now, Options{})
		if !res.Held || !res.Corrupt {
			t.Fatalf("symlink latch must fail closed: %+v", res)
		}
	}

	// TrustCheck failure -> fail closed.
	res = Check(valid, "claudecode", now, Options{
		TrustCheck: func(string) error { return errors.New("untrusted") },
	})
	if !res.Held || !res.Corrupt {
		t.Fatalf("untrusted latch must fail closed: %+v", res)
	}

	// Non-root owner when RequireTrustedOwner=true on Unix -> fail closed (when running non-root).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		res = Check(valid, "claudecode", now, Options{RequireTrustedOwner: true})
		if !res.Held || !res.Corrupt {
			t.Fatalf("non-root owner must fail closed when RequireTrustedOwner=true: %+v", res)
		}
	}
}
