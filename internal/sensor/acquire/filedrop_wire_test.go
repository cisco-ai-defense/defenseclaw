// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acquire

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

type brokeredFileAccessSource struct {
	*stubSource
	event   plane.Event
	enabled bool
}

func (s *brokeredFileAccessSource) EnableFileDropAccess() { s.enabled = true }

func (s *brokeredFileAccessSource) Start(context.Context) error {
	coverage := s.Coverage()
	coverage.FileDropAccess = s.enabled
	s.setCoverage(coverage)
	event := s.event
	if s.enabled {
		event.FileAccess, event.FileDevice, event.FileInode = plane.FileAccessWrite, 12, 35
		event.NativeStartTicks = 617
	}
	s.events <- event
	return nil
}

func eventTestHelper(t *testing.T, acquirer Acquirer) *Helper {
	t.Helper()
	server := NewServer(ServerConfig{FileDropEnabled: true})
	server.acquirer = acquirer
	return &Helper{dialer: func(ctx context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() { defer peer.Close(); server.handle(ctx, peer) }()
		return client, nil
	}}
}

func TestFileDropPeerCannotEnableProtectedHelperScope(t *testing.T) {
	t.Parallel()
	path := filepath.Join(fileDropEventTestDirectory(t), "note.txt")
	source := &brokeredFileAccessSource{
		stubSource: newStubSource(plane.Coverage{Mechanism: "fixture"}),
		event:      plane.Event{Kind: plane.KindFileRead, PID: 20, Path: path, At: time.Unix(10, 20)},
	}
	server := NewServer(ServerConfig{Acquirer: stubAcquirer{source: source}})
	helper := &Helper{dialer: func(ctx context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() { defer peer.Close(); server.handle(ctx, peer) }()
		return client, nil
	}}
	client := helper.PlaneSource(nil).(plane.FileDropSource)
	client.EnableFileDropAccess()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if source.enabled || client.Coverage().FileDropAccess {
		t.Fatal("a peer enabled file access without the helper opt-in")
	}
}

func TestFileDropEventStreamOptInAndLegacyFallback(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name               string
		selected, supports bool
	}{
		{name: "ordinary stream", supports: true},
		{name: "file-drop stream", selected: true, supports: true},
		{name: "helper without file-drop stream", selected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(fileDropEventTestDirectory(t), "note.txt")
			want := plane.Event{Kind: plane.KindFileRead, PID: 20, Path: path, At: time.Unix(10, 20), UID: intPtr(501)}
			stub := newStubSource(plane.Coverage{Mechanism: "fixture"})
			var source plane.Source = stub
			if test.supports {
				source = &brokeredFileAccessSource{stubSource: stub, event: want}
			} else {
				stub.events <- want
			}
			helper := eventTestHelper(t, stubAcquirer{source: source})
			client := helper.PlaneSource([]string{"/ignored-caller-home"}).(plane.FileDropSource)
			if test.selected {
				client.EnableFileDropAccess()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := client.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			enhanced := test.selected && test.supports
			if got := client.Coverage().FileDropAccess; got != enhanced {
				t.Fatalf("file-drop coverage is %t, want %t", got, enhanced)
			}
			if enhanced {
				want.FileAccess, want.FileDevice, want.FileInode = plane.FileAccessWrite, 12, 35
				want.NativeStartTicks = 617
			}
			select {
			case got := <-client.Events():
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("event = %+v, want %+v", got, want)
				}
			case <-ctx.Done():
				t.Fatal("timed out reading file event")
			}
		})
	}
}

func TestBrokeredFileDropWithholdsUnresolvedLinkedWorktree(t *testing.T) {
	t.Parallel()
	uid := os.Geteuid()
	if (runtime.GOOS != "darwin" && runtime.GOOS != "linux") || uid <= 0 {
		t.Skip("requires a non-root Unix account")
	}
	root := fileDropEventTestDirectory(t)
	linked := filepath.Join(root, "linked")
	if err := os.Mkdir(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "main", ".git", "worktrees", "missing")
	if err := os.WriteFile(filepath.Join(linked, ".git"), []byte("gitdir: "+target+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := plane.Event{Kind: plane.KindFileAccess, PID: 20, UID: &uid, At: time.Unix(10, 20),
		Path: filepath.Join(linked, "note.txt"), FileAccess: plane.FileAccessWrite,
		FileAccessEvidence: plane.FileAccessEvidenceESWrite, FileDevice: 12, FileInode: 35}
	source := &brokeredFileAccessSource{stubSource: newStubSource(plane.Coverage{Mechanism: "fixture"}), event: write}
	client := eventTestHelper(t, stubAcquirer{source: source}).PlaneSource(nil).(plane.FileDropSource)
	client.EnableFileDropAccess()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if !client.Coverage().FileDropAccess {
		t.Fatal("the helper stream did not enable file-drop acquisition")
	}

	ordinary := write
	ordinary.Kind = plane.KindFileWrite
	outside := write
	outside.Path = filepath.Join(root, "note.txt")
	source.events <- ordinary
	ordinary.FileAccess, ordinary.FileAccessEvidence = "", ""
	ordinary.FileDevice, ordinary.FileInode = 0, 0
	select {
	case got := <-client.Events():
		if !reflect.DeepEqual(got, ordinary) {
			t.Fatalf("event = %+v, want %+v", got, ordinary)
		}
	case <-ctx.Done():
		t.Fatal("timed out reading the ordinary event")
	}
	// If the unresolved worktree lookup hit the 20 ms budget, Suppresses enters
	// a 1 s backoff and withholds events until it expires. Retry the outside
	// control so this test remains deterministic under race/CPU contention.
	for {
		source.events <- outside
		select {
		case got := <-client.Events():
			if !reflect.DeepEqual(got, outside) {
				t.Fatalf("event = %+v, want %+v", got, outside)
			}
			return
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("timed out reading the remaining helper events")
		}
	}
}

func fileDropEventTestDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFileDropProcessNativeBirthWireOptional(t *testing.T) {
	base := procprobe.Process{PID: 25, StartedAt: time.Unix(10, 20)}
	for _, ticks := range []uint64{0, 617} {
		base.NativeStartTicks = ticks
		if ticks != 0 {
			base.EffectiveUID = intPtr(501)
		}
		encoded, err := json.Marshal(encodeProcess(base))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte(`"native_start_ticks"`)) != (ticks != 0) {
			t.Fatalf("unexpected native birth field in process row %s", encoded)
		}
		var row wireProcess
		if err := json.Unmarshal(encoded, &row); err != nil {
			t.Fatal(err)
		}
		got := decodeProcess(row)
		if got.NativeStartTicks != ticks || !got.StartedAt.Equal(base.StartedAt) ||
			!reflect.DeepEqual(got.EffectiveUID, base.EffectiveUID) {
			t.Fatalf("native birth did not survive the broker: %+v", got)
		}
	}
}
