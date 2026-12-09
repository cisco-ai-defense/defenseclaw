// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
)

type macFileDropFixtureSource struct {
	*fakeSource
	selected atomic.Bool
}

func (s *macFileDropFixtureSource) EnableFileDropAccess() { s.selected.Store(true) }

func (s *macFileDropFixtureSource) Coverage() plane.Coverage {
	coverage := s.fakeSource.Coverage()
	coverage.FileDropAccess = s.selected.Load()
	return coverage
}

func (s *macFileDropFixtureSource) replay(event plane.Event) {
	if !s.selected.Load() {
		event.FileAccess, event.FileDevice, event.FileInode = "", 0, 0
	}
	s.buffer.Push(event)
}

type macFileDropFixtureAcquirer struct {
	acquire.Acquirer
	source     *macFileDropFixtureSource
	started    time.Time
	uid        int
	ownerReads atomic.Int64
}

func (a *macFileDropFixtureAcquirer) Processes(context.Context) ([]procprobe.Process, int, error) {
	return []procprobe.Process{
		{PID: 701, PPID: 1, Name: "claude", StartedAt: a.started},
		{PID: 702, PPID: 1, Name: "codex", StartedAt: a.started},
		{PID: 703, PPID: 701, Name: "sh", StartedAt: a.started},
	}, 0, nil
}

func (a *macFileDropFixtureAcquirer) ProcessesWithOwnership(ctx context.Context) ([]procprobe.Process, int, error) {
	a.ownerReads.Add(1)
	rows, skipped, err := a.Processes(ctx)
	for index := range rows {
		rows[index].EffectiveUID = &a.uid
	}
	return rows, skipped, err
}

func (*macFileDropFixtureAcquirer) Connections(context.Context) ([]netprobe.Connection, int, error) {
	return nil, 0, nil
}

func (a *macFileDropFixtureAcquirer) PlaneSource([]string) plane.Source { return a.source }

func startMacFileDropFixtureHelper(t *testing.T, fixture acquire.Acquirer) *acquire.Helper {
	t.Helper()
	dir, err := os.MkdirTemp("", "dcfd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("removing fixture directory %s: %v", dir, err)
		}
	})
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skipf("Unix sockets unavailable in the test directory: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	server := acquire.NewServer(acquire.ServerConfig{
		Acquirer:        fixture,
		AllowedUIDs:     []int{os.Geteuid()},
		FileDropEnabled: true,
	})
	done := make(chan error, 1)
	go func() { done <- server.Serve(t.Context(), listener) }()
	t.Cleanup(func() {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("fixture helper: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("fixture helper did not stop")
			_ = listener.Close()
		}
	})
	return acquire.NewHelper(socket)
}

func TestMacFileDropManagedHelperFixture(t *testing.T) {
	t.Parallel()
	uid := os.Geteuid()
	if uid <= 0 {
		t.Skip("requires a non-root fixture owner")
	}
	for _, test := range []struct {
		name    string
		enabled bool
		reader  int
		want    bool
	}{
		{name: "distinct sessions", enabled: true, reader: 702, want: true},
		{name: "same session", enabled: true, reader: 701},
		{name: "off", reader: 702},
	} {
		t.Run(test.name, func(t *testing.T) {
			birth := time.Unix(1_760_000_000, 0)
			now := birth.Add(3 * time.Second)
			source := &macFileDropFixtureSource{fakeSource: newFake(fullCoverage())}
			fixture := &macFileDropFixtureAcquirer{source: source, started: birth, uid: uid}
			helper := startMacFileDropFixtureHelper(t, fixture)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			service, err := New(Options{
				Config: config.AIRuntimeConfig{
					Enabled: true, EnableHostPlane: true, Planes: []string{"c"},
					EnableFileDropDetection: test.enabled,
				},
				Acquirer: helper, Platform: allPlanesAvailable(), Providers: testCatalog(),
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.hostPlane.close() })
			service.startHostPlane(ctx)
			_, _, running, coverage := service.hostPlane.stats()
			if !running || coverage.FileDropAccess != test.enabled {
				t.Fatalf("unexpected broker coverage: running=%v, coverage=%+v, start error=%s", running, coverage, service.hostPlaneStartErr)
			}
			directory := filepath.Join(fileDropTestDirectory(t), ".docker")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			fixturePath := filepath.Join(directory, "fixture-note.txt")
			if got := service.Poll(ctx); len(got.Findings) != 0 {
				t.Fatalf("unexpected findings before access: %+v", got.Findings)
			}
			if got := fixture.ownerReads.Load() > 0; got != test.enabled {
				t.Fatalf("owner-aware broker reads = %v, want %v", got, test.enabled)
			}
			write := plane.Event{Kind: plane.KindFileRead, FileAccess: plane.FileAccessWrite,
				FileAccessEvidence: plane.FileAccessEvidenceESWrite,
				PID:                703, UID: &fixture.uid, FileDevice: 8, FileInode: 412,
				Path: fixturePath, At: birth.Add(time.Second)}
			read := write
			read.PID, read.At, read.FileAccess = test.reader, birth.Add(2*time.Second), plane.FileAccessRead
			read.FileAccessEvidence = ""
			source.replay(write)
			source.replay(read)
			waitForMacFileDropFixture(t, ctx, service.hostPlane)
			findings := service.Poll(ctx).Findings
			if !test.want {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].PID != test.reader || findings[0].Score != scoring.WeightLocalSharedChannel ||
				len(findings[0].Signals) != 1 || findings[0].Signals[0].ID != "agent_shared_channel_use_local" ||
				findings[0].UID == nil || *findings[0].UID != fixture.uid {
				t.Fatalf("expected an owned finding only on the reader: %+v", findings)
			}
			serialized, err := json.Marshal(findings[0])
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(serialized), filepath.Base(fixturePath)) {
				t.Fatalf("finding retained the private fixture filename: %s", serialized)
			}
		})
	}
}

func waitForMacFileDropFixture(t *testing.T, ctx context.Context, host *hostPlane) {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for host.handled.Load() < 2 {
		select {
		case <-ctx.Done():
			t.Fatalf("only %d fixture events reached the sensor: %v", host.handled.Load(), ctx.Err())
		case <-ticker.C:
		}
	}
}
