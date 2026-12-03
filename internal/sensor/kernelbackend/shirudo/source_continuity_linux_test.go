// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

const (
	shieldLine = `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1","entries":1,"dropped":"0","events":[]}` + "\n"
	otherLine  = `{"schema":1,"upatch":"other","map":"dc_events","time_unix_nano":"1","entries":0,"events":[]}` + "\n"
)

// After a complete snapshot, loss stays exact only while the export file
// keeps its continuity: a line that cannot be read, a file that vanished,
// shrank or was replaced (by an empty or unrelated file too), or a read
// that fails makes it unknown; another complete snapshot keeps it exact.
func TestSourceLossUnknownAfterContinuityLoss(t *testing.T) {
	replace := func(t *testing.T, path, content string) {
		t.Helper()
		next := path + ".next"
		writeFile(t, next, content)
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
	}
	appendLine := func(t *testing.T, path, line string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		change func(t *testing.T, path string, trust *bool)
		known  bool
		reason bool
	}{
		"another snapshot": {func(t *testing.T, path string, _ *bool) { appendLine(t, path, shieldLine) }, true, false},
		"other maps added": {func(t *testing.T, path string, _ *bool) { appendLine(t, path, otherLine) }, true, false},
		"bad line":         {func(t *testing.T, path string, _ *bool) { appendLine(t, path, "not json\n") }, false, false},
		"oversized line": {func(t *testing.T, path string, _ *bool) {
			appendLine(t, path, `{"pad":"`+strings.Repeat("x", maxLine)+`"}`+"\n")
		}, false, false},
		"replaced by an empty file":     {func(t *testing.T, path string, _ *bool) { replace(t, path, "") }, false, false},
		"replaced by other maps":        {func(t *testing.T, path string, _ *bool) { replace(t, path, otherLine) }, false, false},
		"replaced by a shield snapshot": {func(t *testing.T, path string, _ *bool) { replace(t, path, shieldLine) }, false, false},
		"truncated": {func(t *testing.T, path string, _ *bool) {
			if err := os.Truncate(path, 0); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		"removed": {func(t *testing.T, path string, _ *bool) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, false, false},
		"untrusted": {func(_ *testing.T, _ string, trust *bool) { *trust = false }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			export := filepath.Join(t.TempDir(), "export.jsonl")
			trust := true
			src := NewSource(SourceOptions{Native: &fakeNative{events: make(chan plane.Event, 1)}, Rules: liveRules, Interval: time.Hour,
				Export: &ExportReader{Path: export, Trusted: func(string) bool { return trust }}})
			writeFile(t, export, otherLine+shieldLine)
			src.readOnce()
			if b := src.Coverage().Backend; !b.LossKnown {
				t.Fatalf("a complete snapshot: %+v", b)
			}
			c.change(t, export, &trust)
			src.readOnce()
			b := src.Coverage().Backend
			if b.LossKnown != c.known || (b.FallbackReason != "") != c.reason {
				t.Fatalf("loss known %v reason %q, want known %v reason %v", b.LossKnown, b.FallbackReason, c.known, c.reason)
			}
		})
	}
}

// The production trust check refuses a missing path; the reader and the
// export check still say the file does not exist.
func TestExportMissingUnderTheHostTrustCheck(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent", "export.jsonl")
	if _, err := ExportHasShield(missing, kernelpolicy.RootTrusted); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ExportHasShield of a missing file: %v", err)
	}
	if _, _, err := (&ExportReader{Path: missing, Trusted: kernelpolicy.RootTrusted}).Read(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Read of a missing file: %v", err)
	}
	// A file that exists but is not root-owned is still refused.
	present := filepath.Join(t.TempDir(), "export.jsonl")
	writeFile(t, present, shieldLine)
	if os.Geteuid() != 0 {
		if _, err := ExportHasShield(present, kernelpolicy.RootTrusted); !errors.Is(err, ErrExportUntrusted) {
			t.Fatalf("ExportHasShield of a user-owned file: %v", err)
		}
	}
}

// A record of a rule the build does not have counts every match it
// aggregates as unknown.
func TestPlaneEventsUnknownRuleCountsEveryMatch(t *testing.T) {
	none := func(uint16) (string, bool) { return "", false }
	snap := Snapshot{Entries: 3, DropRecord: true, Events: []Event{
		{Count: 7, TGID: 10, Rule: 9, Op: OpOpenRead},
		{Count: 1, TGID: 11, Rule: 9, Op: OpOpenRead},
		{Count: 0, TGID: 12, Rule: 9, Op: OpOpenRead},
	}}
	if events, unknown := PlaneEvents(snap, none, MonotonicClock(time.Now(), time.Second)); len(events) != 0 || unknown != 9 {
		t.Fatalf("%d events, %d unknown; want 0, 9", len(events), unknown)
	}
}
