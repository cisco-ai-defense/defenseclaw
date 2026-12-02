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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRecordedExport(t *testing.T) {
	line := bytes.TrimSpace(fixture(t, "export.jsonl"))
	snap, ours, err := ParseExportLine(line)
	if err != nil || !ours {
		t.Fatal(ours, err)
	}
	if snap.Entries != 12 || len(snap.Events) != 12 || snap.Truncated || snap.TimeUnixNano == 0 {
		t.Fatalf("snapshot %+v", snap)
	}
	enforced, observed := 0, 0
	ops := map[Op]int{}
	for _, e := range snap.Events {
		ops[e.Op]++
		if e.Count == 0 || e.FirstNS == 0 || e.LastNS < e.FirstNS || e.TGID == 0 || e.Comm == "" {
			t.Fatalf("event %+v", e)
		}
		switch {
		case e.Enforced && e.Rule == 0 && e.Target == "settings.json":
			enforced++
		case !e.Enforced && e.Rule == 1 && e.Target == "credentials" && e.Op == OpOpenRead:
			observed++
		default:
			t.Fatalf("unexpected event %+v", e)
		}
	}
	// The live lane refused 11 writes by children (open, rename, unlink)
	// and recorded one observe-only read.
	if enforced != 11 || observed != 1 || ops[OpRename] == 0 || ops[OpUnlink] == 0 {
		t.Fatalf("enforced %d observed %d ops %v", enforced, observed, ops)
	}
}

func TestParseExportLineOthersAndErrors(t *testing.T) {
	if _, ours, err := ParseExportLine([]byte(`{"schema":1,"upatch":"kernel-obs","map":"file","events":[]}`)); ours || err != nil {
		t.Fatalf("another upatch: ours=%v err=%v", ours, err)
	}
	for name, line := range map[string]string{
		"schema":   `{"schema":2,"upatch":"agent-shield","map":"dc_events"}`,
		"op":       `{"schema":1,"upatch":"agent-shield","map":"dc_events","events":[{"op":"chmod","count":"1"}]}`,
		"count":    `{"schema":1,"upatch":"agent-shield","map":"dc_events","events":[{"op":"unlink","count":"-1"}]}`,
		"not json": `{"schema":1,`,
	} {
		if _, _, err := ParseExportLine([]byte(line)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExportReaderFollowsTheFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "export.jsonl")
	recorded := strings.TrimSpace(string(fixture(t, "export.jsonl")))
	other := `{"schema":1,"upatch":"kernel-obs","map":"file","events":[]}`
	write := func(s string, appendTo bool) {
		t.Helper()
		flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appendTo {
			flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(file, flag, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	r := &ExportReader{Path: file, Trusted: func(string) bool { return true }}

	write(other+"\n"+recorded+"\n", false)
	snaps, bad, err := r.Read()
	if err != nil || bad != 0 || len(snaps) != 1 || len(snaps[0].Events) != 12 {
		t.Fatalf("first read: %d snaps, bad %d, %v", len(snaps), bad, err)
	}
	// Nothing new: nothing returned (every record is read once).
	if snaps, _, _ := r.Read(); len(snaps) != 0 {
		t.Fatalf("re-read returned %d", len(snaps))
	}
	// A bad line is counted and skipped; a partial line waits.
	write("{broken\n"+recorded+"\n"+recorded[:40], true)
	snaps, bad, err = r.Read()
	if err != nil || bad != 1 || len(snaps) != 1 {
		t.Fatalf("append: %d snaps, bad %d, %v", len(snaps), bad, err)
	}
	write(recorded[40:]+"\n", true)
	if snaps, _, _ := r.Read(); len(snaps) != 1 {
		t.Fatalf("completed line: %d", len(snaps))
	}
	// A rotated (smaller) file is read from its start.
	write(recorded+"\n", false)
	if snaps, _, _ := r.Read(); len(snaps) != 1 {
		t.Fatalf("after rotation: %d", len(snaps))
	}
}

func TestExportReaderRefusesUntrustedOrRelative(t *testing.T) {
	file := filepath.Join(t.TempDir(), "export.jsonl")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&ExportReader{Path: file, Trusted: func(string) bool { return false }}).Read(); !errors.Is(err, ErrExportUntrusted) {
		t.Fatalf("untrusted: %v", err)
	}
	if _, _, err := (&ExportReader{Path: file}).Read(); !errors.Is(err, ErrExportUntrusted) {
		t.Fatalf("no trust check: %v", err)
	}
	if _, _, err := (&ExportReader{Path: "export.jsonl", Trusted: func(string) bool { return true }}).Read(); err == nil {
		t.Fatal("relative path accepted")
	}
}
