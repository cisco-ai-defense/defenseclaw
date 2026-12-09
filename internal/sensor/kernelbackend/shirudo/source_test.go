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
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

func exportAt(t *testing.T, at time.Time) string {
	t.Helper()
	raw := string(fixture(t, "export.jsonl"))
	stamped := regexp.MustCompile(`"time_unix_nano":"[0-9]+"`).ReplaceAllString(raw,
		`"time_unix_nano":"`+strconv.FormatInt(at.UnixNano(), 10)+`"`)
	if stamped == raw {
		t.Fatal("fixture has no export timestamp")
	}
	return stamped
}

// The live lane's rule table: rule 0 the hook-config control, rule 1 the
// AWS credentials control (observe only).
func liveRules(index uint16) (string, bool) {
	switch index {
	case 0:
		return "kernel.agent_hook_config_write", true
	case 1:
		return "kernel.credential_file_read.aws_credentials", true
	}
	return "", false
}

func TestPlaneEventsFromRecordedExport(t *testing.T) {
	snap, _, err := ParseExportLine(bytes.TrimSpace(fixture(t, "export.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	events, unknown := PlaneEvents(snap, liveRules, MonotonicClock(now, 300*time.Second))
	if unknown != 0 || len(events) != 12 {
		t.Fatalf("%d events, %d unknown", len(events), unknown)
	}
	blocked, wouldBlock := 0, 0
	for _, e := range events {
		if e.Source != plane.SourceShirudo || e.Policy != PolicyName || e.PolicyOwner != plane.PolicyOwnerDefenseClaw ||
			e.UID == nil || e.PID == 0 || e.Detail == "" || e.ExecID != "" {
			t.Fatalf("event %+v", e)
		}
		if e.At.After(now) || now.Sub(e.At) > 300*time.Second {
			t.Fatalf("time %v not in the last 300 s before %v", e.At, now)
		}
		switch e.Outcome {
		case plane.OutcomeBlocked:
			blocked++
			if e.Control != "kernel.agent_hook_config_write" || e.Kind != plane.KindFileWrite || e.Path != "settings.json" {
				t.Fatalf("blocked event %+v", e)
			}
		case plane.OutcomeWouldBlock:
			wouldBlock++
			if e.Control != "kernel.credential_file_read.aws_credentials" || e.Kind != plane.KindFileRead {
				t.Fatalf("would-block event %+v", e)
			}
		default:
			t.Fatalf("outcome %q", e.Outcome)
		}
	}
	if blocked != 11 || wouldBlock != 1 {
		t.Fatalf("blocked %d would_block %d", blocked, wouldBlock)
	}
	// A build that does not name rule 1 drops its record and counts it.
	only0 := func(i uint16) (string, bool) { return liveRules(i * 2) }
	if _, unknown := PlaneEvents(snap, only0, MonotonicClock(now, time.Second)); unknown != 1 {
		t.Fatalf("unknown = %d", unknown)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRules(t *testing.T) {
	dir := t.TempDir()
	trusted := func(string) bool { return true }
	good := filepath.Join(dir, "rules.json")
	writeFile(t, good, `{"version":2,"rules":[{"index":0,"control":"kernel.agent_hook_config_write"},{"index":3,"control":"kernel.credential_file_read.kube"}]}`)
	rules, err := LoadRules(good, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := rules(3); !ok || c != "kernel.credential_file_read.kube" {
		t.Fatal(c, ok)
	}
	if _, ok := rules(1); ok {
		t.Fatal("rule 1 is not in the table")
	}
	for name, body := range map[string]string{
		"version":  `{"version":1,"rules":[]}`,
		"repeated": `{"version":2,"rules":[{"index":0,"control":"a"},{"index":0,"control":"b"}]}`,
		"empty":    `{"version":2,"rules":[{"index":0,"control":""}]}`,
		"range":    `{"version":2,"rules":[{"index":64,"control":"a"}]}`,
		"not json": `{`,
	} {
		path := filepath.Join(dir, name+".json")
		writeFile(t, path, body)
		if _, err := LoadRules(path, trusted); err == nil || !strings.HasPrefix(err.Error(), ReasonRulesUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadRules(good, func(string) bool { return false }); err == nil {
		t.Fatal("untrusted rules file accepted")
	}
	if _, err := LoadRules(good, nil); err == nil {
		t.Fatal("rules file without a trust check accepted")
	}
}

// fakeNative is a native source with a fixed coverage.
type fakeNative struct {
	events   chan plane.Event
	closed   bool
	startErr error
}

type fileDropNative struct {
	*fakeNative
	enabled bool
	roots   []string
}

func (n *fileDropNative) EnableFileDropAccess() { n.enabled = true }
func (n *fileDropNative) SetFileDropRoots(roots []string) {
	n.roots = append([]string(nil), roots...)
}

func TestShirudoSourceForwardsHelperFileDropScope(t *testing.T) {
	native := &fileDropNative{fakeNative: &fakeNative{events: make(chan plane.Event)}}
	source := NewSource(SourceOptions{Native: native})
	source.EnableFileDropAccess()
	plane.SetFileDropRoots(source, []string{"/tmp/private"})
	if !native.enabled || !slices.Equal(native.roots, []string{"/tmp/private"}) {
		t.Fatalf("native file-drop scope was not forwarded: enabled=%t roots=%q", native.enabled, native.roots)
	}
}

func (f *fakeNative) Start(context.Context) error { return f.startErr }
func (f *fakeNative) Events() <-chan plane.Event  { return f.events }
func (f *fakeNative) Coverage() plane.Coverage    { return plane.Coverage{BufferDropped: 2} }
func (f *fakeNative) Close() error                { f.closed = true; close(f.events); return nil }

func collect(t *testing.T, ch <-chan plane.Event, n int) []plane.Event {
	t.Helper()
	var out []plane.Event
	deadline := time.After(5 * time.Second)
	for len(out) < n {
		select {
		case e := <-ch:
			out = append(out, e)
		case <-deadline:
			t.Fatalf("got %d of %d events", len(out), n)
		}
	}
	return out
}

func TestSourceMergesNativeAndShieldEvents(t *testing.T) {
	dir := t.TempDir()
	export := filepath.Join(dir, "export.jsonl")
	writeFile(t, export, string(fixture(t, "export.jsonl"))+"{bad\n")
	native := &fakeNative{events: make(chan plane.Event, 4)}
	var tapped []plane.KernelBatch
	src := NewSource(SourceOptions{
		Native: native, Mode: "enforce", Rules: liveRules, Interval: 20 * time.Millisecond,
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }},
		Tap:    func(b plane.KernelBatch) { tapped = append(tapped, b) },
	})
	if err := src.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	native.events <- plane.Event{Kind: plane.KindExec, PID: 42, Source: plane.SourceCNProc}
	got := collect(t, src.Events(), 13)
	shield, other := 0, 0
	for _, e := range got {
		if e.Source == plane.SourceShirudo {
			shield++
		} else {
			other++
		}
	}
	if shield != 12 || other != 1 {
		t.Fatalf("shield %d other %d", shield, other)
	}
	cov := src.Coverage()
	if cov.Backend == nil || cov.Backend.Kind != plane.BackendShirudo || cov.Backend.Mode != "enforce" ||
		cov.Backend.EventsLost != 1 || cov.Backend.FallbackReason != "" || cov.BufferDropped != 2 {
		t.Fatalf("coverage %+v %+v", cov, cov.Backend)
	}
	if err := src.Close(); err != nil || !native.closed {
		t.Fatal(err, native.closed)
	}
	if len(tapped) == 0 || len(tapped[0].Events) != 12 || tapped[0].Dropped != 1 {
		t.Fatalf("tap %+v", tapped)
	}
}

func TestSourceReadsShieldWhenNativePlaneIsUnavailable(t *testing.T) {
	export := filepath.Join(t.TempDir(), "export.jsonl")
	line := strings.Replace(exportAt(t, time.Now()), `{"truncated":`, `{"dropped":"3","truncated":`, 1)
	writeFile(t, export, line)
	native := &fakeNative{events: make(chan plane.Event), startErr: errors.New("cn_proc and fanotify unavailable")}
	src := NewSource(SourceOptions{Native: native, Mode: "enforce", Rules: liveRules,
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }}})
	if err := src.Start(context.Background()); err != nil {
		t.Fatalf("the working Shirudo map cannot run without native Plane C: %v", err)
	}
	defer func() { _ = src.Close() }()
	if got := collect(t, src.Events(), 12); len(got) != 12 {
		t.Fatalf("Shirudo records: %d", len(got))
	}
	cov := src.Coverage()
	if cov.Backend == nil || cov.Backend.Kind != plane.BackendShirudo || cov.Backend.EventsLost != 3 || !cov.Backend.LossKnown ||
		!slices.Contains(cov.Kinds, plane.KindFileRead) || !slices.Contains(cov.Kinds, plane.KindFileWrite) ||
		slices.Contains(cov.MissingKinds, plane.KindFileRead) || slices.Contains(cov.MissingKinds, plane.KindFileWrite) ||
		!strings.Contains(cov.Backend.FallbackReason, "cn_proc and fanotify unavailable") ||
		!strings.Contains(strings.Join(cov.Limitations, " "), "cn_proc and fanotify unavailable") {
		t.Fatalf("degraded native coverage is not named: %+v", cov)
	}
}

func TestSourceDoesNotClaimFileEventsWhenBothSourcesAreUnavailable(t *testing.T) {
	for name, export := range map[string]func(string) *ExportReader{
		"untrusted export": func(path string) *ExportReader {
			writeFile(t, path, string(fixture(t, "export.jsonl")))
			return &ExportReader{Path: path, Trusted: func(string) bool { return false }}
		},
		"missing export": func(path string) *ExportReader {
			return &ExportReader{Path: path, Trusted: func(string) bool { return true }}
		},
	} {
		t.Run(name, func(t *testing.T) {
			native := &fakeNative{events: make(chan plane.Event), startErr: errors.New("native unavailable")}
			src := NewSource(SourceOptions{Native: native, Mode: "enforce", Rules: liveRules,
				Export: export(filepath.Join(t.TempDir(), "export.jsonl")), Interval: time.Hour})
			if err := src.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = src.Close() }()
			deadline := time.Now().Add(2 * time.Second)
			for {
				cov := src.Coverage()
				if len(cov.Kinds) == 0 && slices.Contains(cov.MissingKinds, plane.KindFileRead) &&
					slices.Contains(cov.MissingKinds, plane.KindFileWrite) && cov.Backend != nil &&
					strings.Contains(cov.Backend.FallbackReason, "native unavailable") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("unavailable sources claim file coverage: %+v", cov)
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestSourceClearsFileCoverageAfterExportStopsBeingReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.jsonl")
	valid := exportAt(t, time.Now())
	writeFile(t, path, valid)
	trusted := true
	native := &fakeNative{events: make(chan plane.Event), startErr: errors.New("native unavailable")}
	src := NewSource(SourceOptions{Native: native, Mode: "enforce", Rules: liveRules,
		Export: &ExportReader{Path: path, Trusted: func(string) bool { return trusted }}, Interval: time.Hour})
	if err := src.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	collect(t, src.Events(), 12)
	check := func(label string, want bool) {
		t.Helper()
		cov := src.Coverage()
		for _, kind := range []plane.Kind{plane.KindFileRead, plane.KindFileWrite} {
			if slices.Contains(cov.Kinds, kind) != want || slices.Contains(cov.MissingKinds, kind) == want {
				t.Fatalf("%s: kind %s coverage=%+v", label, kind, cov)
			}
		}
	}
	check("valid", true)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	src.readOnce()
	check("removed", false)
	writeFile(t, path, valid+valid)
	src.readOnce()
	check("restored", true)
	trusted = false
	src.readOnce()
	check("untrusted", false)
	trusted = true
	writeFile(t, path, valid+valid+valid)
	src.readOnce()
	check("trusted again", true)
	writeFile(t, path, "{bad\n")
	src.readOnce()
	check("bad reset", false)
	writeFile(t, path, valid)
	src.readOnce()
	check("restored after bad reset", true)
	other := strings.Replace(valid, `"dc_events"`, `"other_map"`, 1)
	if other == valid {
		t.Fatal("fixture has no dc_events map")
	}
	writeFile(t, path, other)
	src.readOnce()
	check("other map", false)
}

func TestSourceFileCoverageExpiresAfterOtherMapsAndTime(t *testing.T) {
	for _, nativeFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "native available", true: "native unavailable"}[nativeFails], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "export.jsonl")
			now := time.Unix(100, 0)
			fresh := exportAt(t, now)
			stale := exportAt(t, now.Add(-maxShieldSnapshotAge-time.Second))
			other := strings.Replace(fresh, `"dc_events"`, `"other_map"`, 1)
			if other == fresh {
				t.Fatal("fixture has no dc_events map")
			}
			writeFile(t, path, fresh)
			native := &fakeNative{events: make(chan plane.Event)}
			if nativeFails {
				native.startErr = errors.New("native unavailable")
			}
			src := NewSource(SourceOptions{Native: native, Mode: "enforce", Rules: liveRules,
				Export:   &ExportReader{Path: path, Trusted: func(string) bool { return true }},
				Interval: time.Hour, Now: func() time.Time { return now }})
			if err := src.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = src.Close() }()
			collect(t, src.Events(), 12)
			claims := func() bool {
				cov := src.Coverage()
				return slices.Contains(cov.Kinds, plane.KindFileRead) && slices.Contains(cov.Kinds, plane.KindFileWrite)
			}
			if !claims() {
				t.Fatal("fresh shield snapshot did not advertise file coverage")
			}
			for _, order := range []struct {
				name        string
				shieldFirst bool
			}{
				{"shield first", true}, {"shield last", false},
			} {
				for _, age := range []struct {
					name   string
					shield string
					want   bool
				}{
					{"fresh", fresh, true}, {"stale", stale, false},
				} {
					t.Run(order.name+"/"+age.name, func(t *testing.T) {
						batch := strings.Repeat(other, 4) + age.shield
						if order.shieldFirst {
							batch = age.shield + strings.Repeat(other, 4)
						}
						writeFile(t, path, batch)
						src.readOnce()
						if got := claims(); got != age.want {
							t.Fatalf("file coverage=%t, want %t", got, age.want)
						}
					})
				}
			}
			writeFile(t, path, fresh)
			src.readOnce()
			if !claims() {
				t.Fatal("fresh snapshot did not restore coverage")
			}
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(strings.Repeat(other, 5)); err != nil {
				f.Close()
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			src.readOnce()
			if !claims() {
				t.Fatal("other maps cleared fresh shield coverage")
			}
			appendShield := func(line string) {
				t.Helper()
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.WriteString(line); err != nil {
					f.Close()
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				src.readOnce()
			}
			appendShield(exportAt(t, now.Add(time.Nanosecond)))
			if claims() {
				t.Fatal("future shield timestamp retained an earlier file claim")
			}
			appendShield(fresh)
			if !claims() {
				t.Fatal("valid shield timestamp did not recover after future timestamp")
			}
			now = now.Add(maxShieldSnapshotAge + time.Second)
			if claims() {
				t.Fatal("stale shield timestamp retained file coverage")
			}
		})
	}
}

func TestSourceNewestShieldSnapshotWinsAcrossOnePoll(t *testing.T) {
	for _, nativeFails := range []bool{false, true} {
		for _, freshFirst := range []bool{false, true} {
			name := "fresh-last"
			if freshFirst {
				name = "fresh-first"
			}
			if nativeFails {
				name += "/native-unavailable"
			} else {
				name += "/native-available"
			}
			t.Run(name, func(t *testing.T) {
				now := time.Unix(100, 0)
				fresh := exportAt(t, now)
				stale := exportAt(t, now.Add(-maxShieldSnapshotAge-time.Nanosecond))
				batch := stale + fresh
				if freshFirst {
					batch = fresh + stale
				}
				path := filepath.Join(t.TempDir(), "export.jsonl")
				writeFile(t, path, batch)
				native := &fakeNative{events: make(chan plane.Event)}
				if nativeFails {
					native.startErr = errors.New("native unavailable")
				}
				src := NewSource(SourceOptions{Native: native, Mode: "enforce", Rules: liveRules,
					Export:   &ExportReader{Path: path, Trusted: func(string) bool { return true }},
					Interval: time.Hour, Now: func() time.Time { return now }})
				if err := src.Start(context.Background()); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = src.Close() }()
				collect(t, src.Events(), 24)
				k := src.Coverage().Kinds
				if !slices.Contains(k, plane.KindFileRead) || !slices.Contains(k, plane.KindFileWrite) {
					t.Fatalf("newest fresh snapshot lost file coverage with freshFirst=%v nativeFails=%v", freshFirst, nativeFails)
				}
			})
		}
	}
}

func TestSourceSaysWhyItReadsNothing(t *testing.T) {
	native := &fakeNative{events: make(chan plane.Event)}
	src := NewSource(SourceOptions{Native: native, Mode: "consume", RulesErr: os.ErrNotExist,
		Export: &ExportReader{Path: "/nonexistent", Trusted: func(string) bool { return true }}})
	if err := src.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := src.Coverage().Backend.FallbackReason; !strings.Contains(r, "not exist") {
		t.Fatalf("reason %q", r)
	}
	_ = src.Close()

	// An export file that exists but is not trusted is read as nothing,
	// and the reason says so (a missing one is not untrusted: it is absent).
	export := filepath.Join(t.TempDir(), "export.jsonl")
	writeFile(t, export, "")
	native = &fakeNative{events: make(chan plane.Event)}
	src = NewSource(SourceOptions{Native: native, Rules: liveRules, Interval: time.Hour,
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return false }}})
	if err := src.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.HasPrefix(src.Coverage().Backend.FallbackReason, ReasonExportUnreadable) {
		if time.Now().After(deadline) {
			t.Fatalf("reason %q", src.Coverage().Backend.FallbackReason)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = src.Close()
}

// Loss is known only once the export file was read and every snapshot said
// what it lost; map-full drops and a truncated body count as lost.
func TestSourceLossKnown(t *testing.T) {
	dir := t.TempDir()
	export := filepath.Join(dir, "export.jsonl")
	native := &fakeNative{events: make(chan plane.Event, 4)}
	src := NewSource(SourceOptions{Native: native, Rules: liveRules, Interval: time.Hour,
		Export: &ExportReader{Path: export, Trusted: func(string) bool { return true }}})
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != 0 {
		t.Fatalf("no export file yet: %+v", b)
	}
	// An export file with no snapshot of the shield's map says nothing
	// about its loss: an empty file, then other maps only.
	writeFile(t, export, "")
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != 0 || b.FallbackReason != "" {
		t.Fatalf("an empty export file: %+v", b)
	}
	other := `{"schema":1,"upatch":"other","map":"dc_events","time_unix_nano":"1","entries":0,"events":[]}` + "\n"
	writeFile(t, export, other)
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != 0 {
		t.Fatalf("an export file of other maps only: %+v", b)
	}
	head := `{"schema":1,"upatch":"agent-shield","map":"dc_events","time_unix_nano":"1",`
	writeFile(t, export, other+head+`"entries":1,"dropped":"5","events":[]}`+"\n")
	src.readOnce()
	if b := src.Coverage().Backend; !b.LossKnown || b.EventsLost != 5 {
		t.Fatalf("a drop record of 5: %+v", b)
	}
	// The recorded export of a build without the drop record.
	writeFile(t, export, other+head+`"entries":1,"dropped":"5","events":[]}`+"\n"+string(fixture(t, "export.jsonl")))
	src.readOnce()
	if b := src.Coverage().Backend; b.LossKnown || b.EventsLost != 5 {
		t.Fatalf("a snapshot without a drop record: %+v", b)
	}
	_ = src.Close()
}

// A record that matched more than once says how often; one match is the
// operation alone.
func TestPlaneEventsCarryTheMatchCount(t *testing.T) {
	snap := Snapshot{Entries: 2, DropRecord: true, Events: []Event{
		{Count: 1, TGID: 10, PID: 10, Rule: 1, Op: OpOpenRead, Target: "credentials"},
		{Count: 7, TGID: 11, PID: 11, Rule: 1, Op: OpOpenRead, Target: "credentials"},
	}}
	events, unknown := PlaneEvents(snap, liveRules, MonotonicClock(time.Unix(1_800_000_000, 0), time.Second))
	if unknown != 0 || len(events) != 2 {
		t.Fatalf("%d events, %d unknown", len(events), unknown)
	}
	if events[0].Detail != "open_read" || events[1].Detail != "open_read (7 times since the last export)" {
		t.Fatalf("details %q, %q", events[0].Detail, events[1].Detail)
	}
}
