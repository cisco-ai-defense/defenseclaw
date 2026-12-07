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

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

func appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExportReaderSkipExistingReadsOnlyNewLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "export.jsonl")
	recorded := strings.TrimSpace(string(fixture(t, "export.jsonl")))
	other := `{"schema":1,"upatch":"other","map":"m","events":[]}`
	appendFile(t, file, other+"\n"+recorded+"\n"+recorded[:40])
	r := &ExportReader{Path: file, Trusted: func(string) bool { return true }, SkipExisting: true}
	if snaps, bad, err := r.Read(); err != nil || bad != 0 || len(snaps) != 0 {
		t.Fatalf("existing lines were read: %d snaps, bad %d, %v", len(snaps), bad, err)
	}
	// The line being written when the reader started ends after it: new.
	appendFile(t, file, recorded[40:]+"\n")
	if snaps, bad, err := r.Read(); err != nil || bad != 0 || len(snaps) != 1 {
		t.Fatalf("completed line: %d snaps, bad %d, %v", len(snaps), bad, err)
	}
	appendFile(t, file, recorded+"\n")
	if snaps, _, _ := r.Read(); len(snaps) != 1 || r.Resets() != 0 {
		t.Fatalf("appended line: %d snaps, %d resets", len(snaps), r.Resets())
	}
	// A replaced file is still read from its start.
	writeFile(t, file, recorded+"\n")
	if snaps, _, _ := r.Read(); len(snaps) != 1 || r.Resets() != 1 {
		t.Fatalf("after rotation: %d snaps, %d resets", len(snaps), r.Resets())
	}

	// A file that did not exist when the reader started is all new.
	missing := filepath.Join(t.TempDir(), "export.jsonl")
	r = &ExportReader{Path: missing, Trusted: func(string) bool { return true }, SkipExisting: true}
	if _, _, err := r.Read(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	appendFile(t, missing, recorded+"\n")
	if snaps, _, err := r.Read(); err != nil || len(snaps) != 1 {
		t.Fatalf("file created after start: %d snaps, %v", len(snaps), err)
	}
}

// GAP-3867: every source the helper serves (a helper restart, a new gateway
// stream) makes a new reader of the same export file, and the gateway adds
// the ended source's loss to its total. A drop record of 213 read by one
// source must not count again in the next (213 -> 426 -> 639), nor its
// events replay; a record written after the next source starts counts.
func TestSourceRestartDoesNotRecountUnchangedExport(t *testing.T) {
	export := filepath.Join(t.TempDir(), "export.jsonl")
	writeFile(t, export, "")
	stamped := strings.TrimSpace(exportAt(t, time.Now()))
	dropped := func(n string) string {
		return strings.Replace(stamped, `{"truncated":`, `{"dropped":"`+n+`","truncated":`, 1) + "\n"
	}
	newSource := func(tapped *int) *Source {
		return NewSource(SourceOptions{
			Native: &fakeNative{events: make(chan plane.Event)}, Mode: "enforce", Rules: liveRules,
			Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }, SkipExisting: true},
			Tap:    func(b plane.KernelBatch) { *tapped += len(b.Events) },
		})
	}
	backend := func(s *Source) *plane.Backend {
		t.Helper()
		b := s.Coverage().Backend
		if b == nil {
			t.Fatal("no backend in coverage")
		}
		return b
	}

	var firstEvents int
	first := newSource(&firstEvents)
	first.readOnce()
	appendFile(t, export, dropped("213"))
	first.readOnce()
	if b := backend(first); b.EventsLost != 213 || !b.LossKnown || firstEvents != 12 {
		t.Fatalf("first source: lost %d known %v, %d events", b.EventsLost, b.LossKnown, firstEvents)
	}
	retired := backend(first).EventsLost

	for restart := 1; restart <= 2; restart++ {
		var events int
		next := newSource(&events)
		next.readOnce()
		next.readOnce()
		if b := backend(next); b.EventsLost != 0 || b.LossKnown || events != 0 {
			t.Fatalf("restart %d re-read the unchanged export: lost %d known %v, %d events (gateway total %d)",
				restart, b.EventsLost, b.LossKnown, events, retired+b.EventsLost)
		}
		if restart == 2 {
			appendFile(t, export, dropped("5"))
			next.readOnce()
			if b := backend(next); b.EventsLost != 5 || !b.LossKnown || events != 12 {
				t.Fatalf("record after restart: lost %d known %v, %d events", b.EventsLost, b.LossKnown, events)
			}
		}
		retired += backend(next).EventsLost
	}
	if retired != 218 {
		t.Fatalf("gateway total %d, want 213 + 5", retired)
	}
}
