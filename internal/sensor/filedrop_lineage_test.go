// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
)

func TestFileDropNativeLineageAcrossExecutionClocks(t *testing.T) {
	t.Parallel()
	const (
		writerRoot = 100
		writer     = 101
		reader     = 200
	)
	base := time.Unix(1_760_000_000, 0)
	uid, other := 1001, 1002
	for _, tc := range []struct {
		name     string
		siblings bool
		gap      bool
		edit     func(*[]procprobe.Process, *plane.Event)
		want     bool
	}{
		{name: "distinct sessions across independent clocks", want: true},
		{name: "different native birth for reused PID", edit: func(_ *[]procprobe.Process, read *plane.Event) {
			read.NativeStartTicks++
		}},
		{name: "missing fanotify birth proof", edit: func(_ *[]procprobe.Process, read *plane.Event) {
			read.NativeStartTicks = 0
		}},
		{name: "same session after a new poll", edit: func(processes *[]procprobe.Process, read *plane.Event) {
			read.PID, read.NativeStartTicks = writerRoot, 100
			(*processes)[0].StartedAt = base.Add(50 * time.Millisecond)
		}},
		{name: "same session after peer agents are reparented", siblings: true, edit: func(processes *[]procprobe.Process, _ *plane.Event) {
			*processes = (*processes)[1:]
			(*processes)[0].PPID = 1
			(*processes)[1].PPID = 1
		}},
		{name: "same session after ownership gap and reparenting", siblings: true, gap: true, edit: func(processes *[]procprobe.Process, read *plane.Event) {
			*processes = (*processes)[1:2]
			(*processes)[0].PPID = 1
			read.PID++
			*processes = append(*processes, procprobe.Process{
				PID: read.PID, PPID: writer, Name: "sh", EffectiveUID: read.UID,
				StartedAt: base.Add(time.Second), NativeStartTicks: read.NativeStartTicks,
			})
		}},
		{name: "no native reader row", edit: func(processes *[]procprobe.Process, _ *plane.Event) {
			*processes = (*processes)[:2]
		}},
		{name: "different verified account", edit: func(processes *[]procprobe.Process, read *plane.Event) {
			read.UID = &other
			(*processes)[2].EffectiveUID = &other
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newHost(nil)
			host.enableFileDropDetection = true
			host.fileDropBrokered = true
			host.nativeFileDropOn = true
			for _, exec := range []struct {
				pid, ppid int
				name, id  string
			}{
				{writerRoot, 1, "codex", "tetragon-writer-root"},
				{writer, writerRoot, "cat", "tetragon-writer"},
				{reader, 1, "codex", "tetragon-reader"},
			} {
				host.tracker.ObserveExecEvent(agentchain.ExecObservation{
					PID: exec.pid, PPID: exec.ppid, Name: exec.name, ExecID: exec.id, UID: &uid,
					StartNS: base.Add(900 * time.Millisecond).UnixNano(),
				})
			}
			processes := []procprobe.Process{
				{PID: writerRoot, PPID: 1, Name: "codex", EffectiveUID: &uid, StartedAt: base, NativeStartTicks: 100},
				{PID: writer, PPID: writerRoot, Name: "cat", EffectiveUID: &uid, StartedAt: base, NativeStartTicks: 110},
				{PID: reader, PPID: 1, Name: "codex", EffectiveUID: &uid, StartedAt: base, NativeStartTicks: 120},
			}
			if tc.siblings {
				processes[1].Name = "codex"
				processes[2].PPID = writerRoot
			}
			previous := newNativeFileDropSnapshot(processes, nil)
			host.nativeFileDrops.Store(previous)
			write := plane.Event{
				Kind: plane.KindFileAccess, PID: writer, Path: filepath.Join(t.TempDir(), "file"),
				At: base.Add(time.Second), StartNS: base.UnixNano(), NativeStartTicks: 110, UID: &uid,
				FileAccess: plane.FileAccessWrite, FileAccessEvidence: plane.FileAccessEvidenceKernelIO,
				FileDevice: 1, FileInode: 2,
			}
			host.handle(write)
			if len(host.fileDrops) != 1 {
				t.Fatal("the verified writer did not seed a file-drop observation")
			}
			read := write
			read.PID, read.NativeStartTicks = reader, 120
			read.FileAccess = plane.FileAccessRead
			read.At = base.Add(2 * time.Second)
			if tc.gap {
				unverified := slices.Clone(processes[:2])
				for i := range unverified {
					unverified[i].EffectiveUID = nil
					unverified[i].NativeStartTicks = 0
				}
				previous = newNativeFileDropSnapshot(unverified, previous)
				host.nativeFileDrops.Store(previous)
				if _, ok := host.fileDropLineage(writer, ""); ok {
					t.Fatal("an unverified poll made the writer eligible for attribution")
				}
			}
			if tc.edit != nil {
				tc.edit(&processes, &read)
			}
			host.nativeFileDrops.Store(newNativeFileDropSnapshot(processes, previous))
			if tc.siblings {
				lineage, ok := host.fileDropLineage(read.PID, "")
				root := reader
				if tc.gap {
					root = writer
				}
				if !ok || lineage.RootPID != root || lineage.session.pid != writerRoot {
					t.Fatal("reparented reader did not retain its original session")
				}
			}
			host.handle(read)
			findings := host.harvest(read.At, scoring.DefaultMinRiskToReport)
			if !tc.want {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].RootPID != reader ||
				len(findings[0].Signals) != 1 || findings[0].Signals[0].ID != "agent_shared_channel_use_local" {
				t.Fatalf("expected native reader finding, got %+v", findings)
			}
		})
	}
}
