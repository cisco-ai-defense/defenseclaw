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
	"math"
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
		// Truncated and written again past the offset between two reads:
		// same inode, larger size, other lines before the offset that end
		// exactly where the read stopped, then a complete snapshot.
		"truncated and regrown": {func(t *testing.T, path string, _ *bool) {
			if err := os.Truncate(path, 0); err != nil {
				t.Fatal(err)
			}
			later := strings.ReplaceAll(otherLine+shieldLine, `"time_unix_nano":"1"`, `"time_unix_nano":"2"`)
			appendLine(t, path, later+shieldLine)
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

// Under the production trust check, a file missing below trusted folders
// (root-owned, also when folders below them are missing too) is missing;
// below an untrusted folder the file is untrusted whether or not it exists,
// so the answer does not tell what is in a folder someone else controls.
func TestExportMissingUnderTheHostTrustCheck(t *testing.T) {
	for _, missing := range []string{"/dc-shirudo-absent-export.jsonl", "/dc-shirudo-absent/kernel/export.jsonl"} {
		if _, err := ExportHasShield(missing, kernelpolicy.RootTrusted); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ExportHasShield of %s: %v", missing, err)
		}
		if _, _, err := (&ExportReader{Path: missing, Trusted: kernelpolicy.RootTrusted}).Read(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Read of %s: %v", missing, err)
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("the user-owned folder twin needs a non-root test user")
	}
	dir := t.TempDir()
	present, absent := filepath.Join(dir, "export.jsonl"), filepath.Join(dir, "absent", "export.jsonl")
	writeFile(t, present, shieldLine)
	for _, file := range []string{present, absent} {
		if _, err := ExportHasShield(file, kernelpolicy.RootTrusted); !errors.Is(err, ErrExportUntrusted) {
			t.Fatalf("ExportHasShield of %s below a user-owned folder: %v", file, err)
		}
		if _, _, err := (&ExportReader{Path: file, Trusted: kernelpolicy.RootTrusted}).Read(); !errors.Is(err, ErrExportUntrusted) {
			t.Fatalf("Read of %s below a user-owned folder: %v", file, err)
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
	// A count past 32 bits is counted in full; one past 63 bits saturates.
	snap.Events = []Event{{Count: 2147483652, Rule: 9, Op: OpOpenRead}}
	if _, unknown := PlaneEvents(snap, none, MonotonicClock(time.Now(), time.Second)); unknown != 2147483652 {
		t.Fatalf("large count: %d unknown", unknown)
	}
	snap.Events = []Event{{Count: math.MaxUint64, Rule: 9, Op: OpOpenRead}, {Count: 5, Rule: 9, Op: OpOpenRead}}
	if _, unknown := PlaneEvents(snap, none, MonotonicClock(time.Now(), time.Second)); unknown != math.MaxInt64 {
		t.Fatalf("saturated count: %d unknown", unknown)
	}
}

// A lost count that no longer fits is not exact: the source says loss is
// unknown, for an unknown rule's aggregate and for a drop record alike.
func TestSourceLossUnknownWhenTheCountSaturates(t *testing.T) {
	for name, line := range map[string]string{
		"unknown rule": `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1","entries":2,"dropped":"0","events":[` +
			`{"tgid":10,"pid":10,"uid":1001,"rule":9,"op":"open_read","enforced":true,"count":"18446744073709551615","first_ns":"1","last_ns":"2","comm":"cat","target":"x"}]}`,
		"drop record": `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1","entries":1,"dropped":"18446744073709551615","events":[]}`,
	} {
		export := filepath.Join(t.TempDir(), "export.jsonl")
		writeFile(t, export, shieldLine+line+"\n")
		src := NewSource(SourceOptions{Native: &fakeNative{events: make(chan plane.Event, 1)}, Rules: liveRules, Interval: time.Hour,
			Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }}})
		src.readOnce()
		if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != math.MaxInt64 {
			t.Errorf("%s: loss known %v, lost %d", name, b.LossKnown, b.EventsLost)
		}
	}
	// Benign twin: a large count that fits stays exact.
	export := filepath.Join(t.TempDir(), "export.jsonl")
	writeFile(t, export, `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1","entries":1,"dropped":"2147483652","events":[]}`+"\n")
	src := NewSource(SourceOptions{Native: &fakeNative{events: make(chan plane.Event, 1)}, Rules: liveRules, Interval: time.Hour,
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }}})
	src.readOnce()
	if b := src.Coverage().Backend; !b.LossKnown || b.EventsLost != 2147483652 {
		t.Errorf("a large drop count: %+v", b)
	}
}

// A reset is counted once: an ordinary append after it is not another one,
// and after a line longer than the kept tail the next append still reads as
// continuous; the kept tail stays at most tailSize bytes.
func TestExportReaderCountsAResetOnce(t *testing.T) {
	export := filepath.Join(t.TempDir(), "export.jsonl")
	r := &ExportReader{Path: export, Trusted: func(string) bool { return true }}
	read := func() {
		t.Helper()
		if _, _, err := r.Read(); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, export, otherLine+shieldLine)
	read()
	next := export + ".next"
	writeFile(t, next, shieldLine)
	if err := os.Rename(next, export); err != nil {
		t.Fatal(err)
	}
	read()
	f, err := os.OpenFile(export, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"pad":"` + strings.Repeat("x", 1<<20) + `"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	read()
	if _, err := f.WriteString(otherLine); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	read()
	if r.Resets() != 1 || r.tailLen > tailSize || r.tailLen == 0 {
		t.Fatalf("resets %d, tail %d bytes", r.Resets(), r.tailLen)
	}
}

// Lost counts saturate instead of wrapping: a saturated drop record is not
// exact; two exact large counts over two reads, or two in one read, give a
// saturated, non-negative total and batch, and loss unknown.
func TestLostCountsSaturate(t *testing.T) {
	if s := (Snapshot{DropRecord: true, Entries: 1, Dropped: math.MaxUint64}); s.LossKnown() || s.Lost() != math.MaxInt64 {
		t.Fatalf("saturated drop record: known %v lost %d", s.LossKnown(), s.Lost())
	}
	big := `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1","entries":1,"dropped":"6000000000000000000","events":[]}` + "\n"
	export := filepath.Join(t.TempDir(), "export.jsonl")
	var batches []int64
	src := NewSource(SourceOptions{Native: &fakeNative{events: make(chan plane.Event, 1)}, Rules: liveRules, Interval: time.Hour,
		Tap:    func(b plane.KernelBatch) { batches = append(batches, b.Dropped) },
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }}})
	writeFile(t, export, big)
	src.readOnce()
	if b := src.Coverage().Backend; !b.LossKnown || b.EventsLost != 6000000000000000000 {
		t.Fatalf("one large exact count: %+v", b)
	}
	writeFile(t, export, big+big)
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != math.MaxInt64 {
		t.Fatalf("two large counts over two reads: %+v", b)
	}
	// Two in one read: the batch saturates too.
	export2 := filepath.Join(t.TempDir(), "export.jsonl")
	batches = nil
	src = NewSource(SourceOptions{Native: &fakeNative{events: make(chan plane.Event, 1)}, Rules: liveRules, Interval: time.Hour,
		Tap:    func(b plane.KernelBatch) { batches = append(batches, b.Dropped) },
		Export: &ExportReader{Path: export2, Trusted: func(string) bool { return true }}})
	writeFile(t, export2, big+big)
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != math.MaxInt64 || len(batches) != 1 || batches[0] != math.MaxInt64 {
		t.Fatalf("two large counts in one read: %+v, batches %v", b, batches)
	}
}

// Shirudo writes a line's keys in no fixed order (live: one export ended
// with time_unix_nano, the next began with it and ended with the events).
// A file truncated and written again to the same length whose lines differ
// only in their export time is a reset, with the time first and a long
// events array after it (only the head differs) or the time last (only the
// tail differs).
func TestExportReaderFramesTheLastLineInAnyKeyOrder(t *testing.T) {
	event := `{"first_ns":"115658235852","last_ns":"115658235852","pid":7,"uid":1001,"enforced":true,"comm":"cat",` +
		`"target":"application_default_credentials.json","op":"open_read","tgid":7,"rule":5,"count":"1"}`
	events := "[" + strings.TrimSuffix(strings.Repeat(event+",", 20), ",") + "]"
	timeFirst := func(time string) string {
		return `{"map":"dc_events","time_unix_nano":"` + time + `","dropped":"0","truncated":false,"entries":20,"events":` + events +
			`,"schema":1,"upatch":"agent-shield"}` + "\n"
	}
	timeLast := func(time string) string {
		return `{"events":` + events + `,"schema":1,"upatch":"agent-shield","map":"dc_events","entries":20,"time_unix_nano":"` + time + `"}` + "\n"
	}
	for name, line := range map[string]func(string) string{"time first": timeFirst, "time last": timeLast} {
		t.Run(name, func(t *testing.T) {
			first, again := line("1796279704936347442"), line("1796279709936347442")
			if len(first) != len(again) || len(first) < 3*max(headSize, tailSize) || first == again {
				t.Fatal("fixture: same-length lines longer than the frame windows that differ")
			}
			export := filepath.Join(t.TempDir(), "export.jsonl")
			r := &ExportReader{Path: export, Trusted: func(string) bool { return true }}
			writeFile(t, export, shieldLine+first)
			if snaps, _, err := r.Read(); err != nil || len(snaps) != 2 {
				t.Fatalf("first read: %d snapshots, %v", len(snaps), err)
			}
			writeFile(t, export, shieldLine+again)
			if _, _, err := r.Read(); err != nil {
				t.Fatal(err)
			}
			if r.Resets() != 1 {
				t.Fatalf("a same-length rewrite with another export time is not a reset: resets %d", r.Resets())
			}
			writeFile(t, export, shieldLine+again+shieldLine)
			if snaps, _, err := r.Read(); err != nil || len(snaps) != 1 || r.Resets() != 1 {
				t.Fatalf("an append after the rewrite: %d snapshots, resets %d, %v", len(snaps), r.Resets(), err)
			}
		})
	}
}

// The helper trusts the export file only when root alone can change it
// along the whole path; a managed install gives the DefenseClaw data folder
// to the service account, and the helper's own state folder to root.
func TestExportFileIsInTheHelpersRootOnlyFolder(t *testing.T) {
	if got := filepath.Dir(ExportPath); got != kernelpolicy.DefaultStateDir {
		t.Fatalf("export file folder %s; want the sensor helper state folder %s", got, kernelpolicy.DefaultStateDir)
	}
}
