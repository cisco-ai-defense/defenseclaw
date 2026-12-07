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
		if e.Count != 1 || e.FirstNS == 0 || e.LastNS < e.FirstNS || e.TGID == 0 || e.Comm == "" {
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
		"first_ns": `{"schema":1,"upatch":"agent-shield","map":"dc_events","events":[{"op":"unlink","first_ns":"-1"}]}`,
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

// The drop record counts matches that found no room; a truncated body
// counts every entry it left out, the drop record aside. A snapshot without
// a drop record (a shield build that has none) cannot say what it lost.
func TestSnapshotLoss(t *testing.T) {
	head := `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1",`
	event := `{"tgid":7,"rule":0,"op":"open_write","first_ns":"1","last_ns":"2"}`
	for _, c := range []struct {
		name  string
		line  string
		lost  int64
		known bool
	}{
		{"full map", head + `"entries":2,"dropped":"40","events":[` + event + `]}`, 40, true},
		{"nothing lost", head + `"entries":2,"dropped":"0","events":[` + event + `]}`, 0, true},
		{"empty map", head + `"entries":0,"events":[]}`, 0, true},
		{"truncated with the drop record", head + `"truncated":true,"entries":10,"dropped":"3","events":[` + event + `]}`, 3 + 8, true},
		{"truncated before the drop record", head + `"truncated":true,"entries":10,"events":[` + event + `]}`, 9, false},
		{"truncated, nothing missing", head + `"truncated":true,"entries":1,"events":[` + event + `]}`, 1, false},
		{"older build", head + `"entries":1,"events":[` + event + `]}`, 0, false},
	} {
		snap, ours, err := ParseExportLine([]byte(c.line))
		if err != nil || !ours {
			t.Fatalf("%s: %v %v", c.name, ours, err)
		}
		if snap.Lost() != c.lost || snap.LossKnown() != c.known {
			t.Errorf("%s: lost %d known %v, want %d %v", c.name, snap.Lost(), snap.LossKnown(), c.lost, c.known)
		}
	}
	if _, _, err := ParseExportLine([]byte(head + `"entries":1,"dropped":"x","events":[]}`)); err == nil {
		t.Error("a dropped count that is not a decimal was accepted")
	}
}

// ExportHasShield finds a snapshot of the shield's map at the end of the
// export file; an empty file or other maps only have none.
func TestExportHasShield(t *testing.T) {
	file := filepath.Join(t.TempDir(), "export.jsonl")
	trusted := func(string) bool { return true }
	if _, err := ExportHasShield(file, trusted); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	other := `{"schema":1,"upatch":"other","map":"dc_events","time_unix_nano":"1","entries":0,"events":[]}` + "\n"
	for content, want := range map[string]bool{
		"": false, other: false, other + string(fixture(t, "export.jsonl")): true, "not json\n" + other: false,
	} {
		writeFile(t, file, content)
		if got, err := ExportHasShield(file, trusted); err != nil || got != want {
			t.Errorf("%.40q: %v, %v; want %v", content, got, err, want)
		}
	}
	if _, err := ExportHasShield(file, func(string) bool { return false }); !errors.Is(err, ErrExportUntrusted) {
		t.Fatalf("untrusted: %v", err)
	}
}
