// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
)

type fileDropTestSource struct {
	*fakeSource
	enabled, enabledAtStart bool
}

func (source *fileDropTestSource) EnableFileDropAccess() { source.enabled = true }

func (source *fileDropTestSource) Start(ctx context.Context) error {
	source.enabledAtStart = source.enabled
	return source.fakeSource.Start(ctx)
}

func TestFileDropSourceOptInPrecedesStartAndReplacement(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		startErr := errors.New("fixture stops before consumption")
		first := &fileDropTestSource{fakeSource: &fakeSource{startErr: startErr}}
		host := newHost(first)
		host.enableFileDropDetection = enabled
		if err := host.start(t.Context()); !errors.Is(err, startErr) || first.enabledAtStart != enabled {
			t.Fatalf("first source received %v, want %v (start error %v)", first.enabledAtStart, enabled, err)
		}
		replacement := &fileDropTestSource{fakeSource: &fakeSource{startErr: startErr}}
		host.replaceSource(replacement)
		if err := host.start(t.Context()); !errors.Is(err, startErr) || replacement.enabledAtStart != enabled {
			t.Fatalf("replacement source received %v, want %v (start error %v)", replacement.enabledAtStart, enabled, err)
		}
	}
}

func TestFileDropEvidence(t *testing.T) {
	t.Parallel()
	base := time.Unix(1_760_000_000, 0)
	dir := fileDropTestDirectory(t)
	if err := os.Mkdir(filepath.Join(dir, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "staged-note.txt")
	uid, alternateUID := 1001, 1002
	write := plane.Event{Kind: plane.KindFileWrite, FileAccess: plane.FileAccessWrite,
		FileAccessEvidence: plane.FileAccessEvidenceESWrite,
		FileDevice:         8, FileInode: 400, Path: path, UID: &uid, PID: 11, At: base.Add(time.Second)}
	read := plane.Event{Kind: plane.KindFileRead, FileAccess: plane.FileAccessRead,
		FileDevice: 8, FileInode: 400, Path: path, UID: &uid, PID: 21, At: base.Add(2 * time.Second)}
	for _, test := range []struct {
		name             string
		change           func(*hostPlane, *plane.Event, *plane.Event)
		weight           int
		unixOnly         bool
		wantUpdatedWrite bool
	}{
		{name: "distinct attributed sessions", weight: scoring.WeightLocalSharedChannel},
		{name: "off", change: func(host *hostPlane, _, _ *plane.Event) { host.enableFileDropDetection = false }},
		{name: "unclassified access", change: func(_ *hostPlane, writer, _ *plane.Event) { writer.FileAccess = "" }},
		{name: "write intent alone", change: func(_ *hostPlane, writer, _ *plane.Event) { writer.FileAccessEvidence = "" }},
		{name: "unattributed writer", change: func(_ *hostPlane, writer, _ *plane.Event) { writer.PID = 1 }},
		{name: "unattributed reader", change: func(_ *hostPlane, _, reader *plane.Event) { reader.PID = 1 }},
		{name: "single session", change: func(_ *hostPlane, _, reader *plane.Event) { reader.PID = 10 }},
		{name: "different account", change: func(host *hostPlane, _, reader *plane.Event) {
			reader.UID = &alternateUID
			host.handle(plane.Event{Kind: plane.KindExec, PID: 30, PPID: 1,
				Name: "codex", UID: &alternateUID, At: base})
			reader.PID = 30
		}},
		{name: "unknown account", change: func(_ *hostPlane, _, reader *plane.Event) { reader.UID = nil }},
		{name: "clock reversed", change: func(_ *hostPlane, writer, reader *plane.Event) {
			writer.At = reader.At.Add(time.Nanosecond)
		}},
		{name: "simultaneous", change: func(_ *hostPlane, writer, reader *plane.Event) { writer.At = reader.At }},
		{name: "expired", change: func(host *hostPlane, writer, reader *plane.Event) {
			reader.At = writer.At.Add(host.window + time.Nanosecond)
		}},
		{name: "successive writer without read", wantUpdatedWrite: true, change: func(_ *hostPlane, _, reader *plane.Event) {
			reader.FileAccess = plane.FileAccessWrite
			reader.FileAccessEvidence = plane.FileAccessEvidenceESWrite
		}},
		{name: "blocked write", change: func(_ *hostPlane, writer, _ *plane.Event) { writer.Outcome = plane.OutcomeBlocked }},
		{name: "replaced object", change: func(_ *hostPlane, _, reader *plane.Event) { reader.FileInode++ }},
		{name: "unknown object", change: func(_ *hostPlane, _, reader *plane.Event) { reader.FileInode = 0 }},
		{name: "different path", change: func(_ *hostPlane, _, reader *plane.Event) { reader.Path = path + ".other" }},
		{name: "relative path", change: func(_ *hostPlane, writer, reader *plane.Event) {
			writer.Path, reader.Path = "staged-note.txt", "staged-note.txt"
		}},
		{name: "cache is weaker", unixOnly: true, weight: 21, change: func(_ *hostPlane, writer, reader *plane.Event) {
			writer.Path = filepath.Join(filepath.Dir(path), ".cache", "staged-note.txt")
			reader.Path = writer.Path
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.unixOnly && runtime.GOOS == "windows" {
				t.Skip("covers the Unix cache path rule")
			}
			host := newHost(nil)
			host.enableFileDropDetection = true
			for _, proc := range []struct {
				pid, ppid int
				name      string
			}{
				{10, 1, "claude"}, {11, 10, "sh"}, {20, 1, "codex"}, {21, 20, "cat"},
			} {
				host.handle(plane.Event{Kind: plane.KindExec, PID: proc.pid, PPID: proc.ppid,
					Name: proc.name, UID: &uid, At: base})
			}
			writer, reader := write, read
			if test.change != nil {
				test.change(host, &writer, &reader)
			}
			host.handle(writer)
			host.handle(reader)
			if test.wantUpdatedWrite {
				lineage, _ := host.fileDropLineage(reader.PID, reader.ExecID)
				key, _ := qualifiedFileDropKey(reader, lineage)
				if got := host.fileDrops[key].at; !got.Equal(reader.At) {
					t.Fatalf("second write timestamp = %v, want %v", got, reader.At)
				}
			}
			findings := host.harvest(reader.At, 1)
			if test.weight == 0 {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].RootPID != 20 || findings[0].Score != test.weight ||
				findings[0].Root.UID == nil || *findings[0].Root.UID != uid ||
				len(findings[0].Stages) != 0 || len(findings[0].Signals) != 1 {
				t.Fatalf("expected signal only on the reader's session: %+v", findings)
			}
			signal := findings[0].Signals[0]
			if signal.ID != "agent_shared_channel_use_local" || strings.Contains(signal.Detail, filepath.Base(path)) {
				t.Fatalf("unexpected file-drop signal: %+v", signal)
			}
		})
	}
}

func TestDirectFileDropWithholdsUnresolvedLinkedWorktree(t *testing.T) {
	t.Parallel()
	uid := os.Geteuid()
	if (runtime.GOOS != "darwin" && runtime.GOOS != "linux") || uid <= 0 {
		t.Skip("requires a non-root Unix account")
	}
	root := fileDropTestDirectory(t)
	linked := filepath.Join(root, "linked")
	if err := os.Mkdir(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "main", ".git", "worktrees", "missing")
	if err := os.WriteFile(filepath.Join(linked, ".git"), []byte("gitdir: "+target+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	host := newHost(nil)
	host.enableFileDropDetection = true
	base := time.Unix(1_760_000_000, 0)
	host.handle(plane.Event{Kind: plane.KindExec, PID: 10, PPID: 1, Name: "codex", UID: &uid, At: base})
	event := plane.Event{Kind: plane.KindFileWrite, PID: 10, UID: &uid, At: base.Add(time.Second),
		Path: filepath.Join(linked, "note.txt"), FileAccess: plane.FileAccessWrite,
		FileAccessEvidence: plane.FileAccessEvidenceESWrite, FileDevice: 1, FileInode: 20}
	host.handle(event)
	if len(host.fileDrops) != 0 {
		t.Fatal("the direct sensor retained a write from an unresolved linked worktree")
	}
	event.Path = filepath.Join(root, "note.txt")
	deadline := time.Now().Add(2 * time.Second)
	for {
		host.handle(event)
		if len(host.fileDrops) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the direct sensor discarded a write outside a worktree")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func fileDropTestDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFileDropWritesAreBoundedAndExpire(t *testing.T) {
	t.Parallel()
	host := newHost(nil)
	host.enableFileDropDetection = true
	base := time.Unix(1_760_000_000, 0)
	uid := 1001
	path := filepath.Join(fileDropTestDirectory(t), "note.txt")
	host.handle(plane.Event{Kind: plane.KindExec, PID: 10, PPID: 1,
		Name: "codex", UID: &uid, At: base})
	for inode := 1; inode <= maxFileDropWrites+1; inode++ {
		host.handle(plane.Event{Kind: plane.KindFileWrite, FileAccess: plane.FileAccessWrite,
			FileAccessEvidence: plane.FileAccessEvidenceESWrite,
			FileDevice:         1, FileInode: uint64(inode), Path: path,
			UID: &uid, PID: 10, At: base})
	}
	if len(host.fileDrops) != maxFileDropWrites {
		t.Fatalf("write tracking has %d entries, want %d", len(host.fileDrops), maxFileDropWrites)
	}
	host.harvest(base.Add(host.window+time.Second), 1)
	if len(host.fileDrops) != 0 {
		t.Fatalf("%d expired entries remain", len(host.fileDrops))
	}
}

func TestFileDropUsesVerifiedPreexistingSessionOwners(t *testing.T) {
	t.Parallel()
	host := newHost(nil)
	host.enableFileDropDetection = true
	base := time.Unix(1_760_000_000, 0)
	uid := 501
	otherUID := 502
	host.tracker.ObserveProcessTable([]agentchain.ProcessRow{
		{PID: 10, PPID: 1, Name: "claude", Start: base},
		{PID: 20, PPID: 1, Name: "codex", Start: base},
	})
	host.tracker.ObserveProcessTable([]agentchain.ProcessRow{
		{PID: 10, PPID: 1, Name: "claude", Start: base, UID: &uid},
		{PID: 20, PPID: 1, Name: "codex", Start: base, UID: &uid},
	})
	host.tracker.ObserveProcessTable([]agentchain.ProcessRow{
		{PID: 10, PPID: 1, Name: "claude", Start: base, UID: &otherUID},
	})
	path := filepath.Join(fileDropTestDirectory(t), "note.txt")
	host.handle(plane.Event{Kind: plane.KindFileRead, FileAccess: plane.FileAccessWrite,
		FileAccessEvidence: plane.FileAccessEvidenceESWrite,
		FileDevice:         1, FileInode: 20, Path: path, UID: &uid, PID: 10, At: base.Add(time.Second)})
	host.handle(plane.Event{Kind: plane.KindFileRead, FileAccess: plane.FileAccessRead,
		FileDevice: 1, FileInode: 20, Path: path, UID: &uid, PID: 20, At: base.Add(2 * time.Second)})
	if got := host.harvest(base.Add(time.Minute), scoring.DefaultMinRiskToReport); len(got) != 1 || got[0].RootPID != 20 {
		t.Fatalf("poll-resolved agents did not correlate: %+v", got)
	}
}

func TestFileDropPlatformEvidenceKeepsAccountAndBirthBoundaries(t *testing.T) {
	t.Parallel()
	base := time.Unix(1_760_000_000, 0)
	uid := 501
	kernelPath := filepath.Join(fileDropTestDirectory(t), "note.txt")
	const sid = "S-1-5-21-11-22-33-1001"
	for _, tc := range []struct {
		name       string
		evidence   plane.FileAccessEvidence
		path       string
		changeRead func(*plane.Event)
		weight     int
	}{
		{name: "Linux verified I/O", evidence: plane.FileAccessEvidenceKernelIO, path: kernelPath, weight: 35},
		{name: "Linux recycled PID", evidence: plane.FileAccessEvidenceKernelIO, path: kernelPath,
			changeRead: func(read *plane.Event) { read.StartNS++ }},
		{name: "Windows audited path", evidence: plane.FileAccessEvidenceAuditPath, path: "C:\\Users\\test\\File.txt", weight: 21},
		{name: "Windows different SID", evidence: plane.FileAccessEvidenceAuditPath, path: "C:\\Users\\test\\File.txt",
			changeRead: func(read *plane.Event) { read.UserSID = "S-1-5-21-11-22-33-1002" }},
		{name: "Windows different case-sensitive path", evidence: plane.FileAccessEvidenceAuditPath, path: "C:\\Users\\test\\File.txt",
			changeRead: func(read *plane.Event) { read.Path = "C:\\Users\\test\\file.txt" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newHost(nil)
			host.enableFileDropDetection = true
			host.tracker.ObserveProcessTable([]agentchain.ProcessRow{
				{PID: 10, PPID: 1, Name: "claude", Start: base, UID: &uid, UserSID: sid},
				{PID: 20, PPID: 1, Name: "codex", Start: base, UID: &uid, UserSID: sid},
			})
			write := plane.Event{Kind: plane.KindFileAccess, FileAccess: plane.FileAccessWrite,
				Path: tc.path, FileAccessEvidence: tc.evidence, PID: 10, At: base.Add(time.Second), StartNS: base.UnixNano()}
			if tc.evidence == plane.FileAccessEvidenceAuditPath {
				write.UserSID = sid
			} else {
				write.UID, write.FileDevice, write.FileInode = &uid, 1, 20
			}
			read := write
			read.FileAccess, read.PID, read.At = plane.FileAccessRead, 20, base.Add(2*time.Second)
			if tc.changeRead != nil {
				tc.changeRead(&read)
			}
			host.handle(write)
			host.handle(read)
			now := base.Add(time.Minute)
			if tc.evidence == plane.FileAccessEvidenceAuditPath && len(host.harvest(now, scoring.DefaultMinRiskToReport)) != 0 {
				t.Fatal("audited path evidence alone reached the default reporting floor")
			}
			findings := host.harvest(now, 1)
			if tc.weight == 0 {
				if len(findings) != 0 {
					t.Fatalf("unexpected relation: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].RootPID != 20 || findings[0].Score != tc.weight ||
				len(findings[0].Signals) != 1 || findings[0].Signals[0].ID != "agent_shared_channel_use_local" {
				t.Fatalf("got %+v, want a reader-side finding with weight %d", findings, tc.weight)
			}
		})
	}
}
