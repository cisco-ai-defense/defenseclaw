// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/platform"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

func TestRuntimeVisibilityClassification(t *testing.T) {
	for _, tc := range []struct {
		executable, command, name, basis string
	}{
		{"Codex.exe", "codex --prompt example", "codex", "executable"},
		{"node", "node /opt/tools/claude.js --prompt example", "claude", "script"},
		{"node.exe", "node.exe C:\\tools\\codex.js", "codex", "script"},
		{"python3.12", "python3.12 -m crewai run", "crewai", "module"},
		{"python3.12", "python3.12 helper.py --note crewai", "python", "interpreter"},
		{"node", "node --eval /var/tmp/codex", "node", "interpreter"},
		{"node", "node https://example.invalid/codex.js", "node", "interpreter"},
		{"node", "other /opt/tools/codex.js", "node", "interpreter"},
		{"shell", "shell tool-codex", "", ""},
		{"crewai-unrecognized-suffix", "", "", ""},
	} {
		t.Run(tc.command, func(t *testing.T) {
			name, basis := runtimeLabel(procprobe.Process{Name: tc.executable, Cmdline: tc.command})
			if name != tc.name || basis != tc.basis {
				t.Fatalf("label = (%q, %q), want (%q, %q)", name, basis, tc.name, tc.basis)
			}
		})
	}
}

func TestRuntimeVisibilityLifecycle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	first := procprobe.Process{PID: 42, StartedAt: now.Add(-time.Minute), Name: "codex"}
	tracker := &runtimeTracker{}
	started := tracker.observe(now, []procprobe.Process{first, {PID: 51, Name: "node"}}, 0, nil)
	if !started.Partial || len(started.Observed) != 1 || len(started.Entered) != 1 || len(started.Left) != 0 {
		t.Fatalf("first observation = %+v", started)
	}
	for _, result := range []*RuntimeVisibility{
		tracker.observe(now.Add(time.Second), nil, 1, nil),
		tracker.observe(now.Add(2*time.Second), nil, 0, errors.New("read failed")),
	} {
		if !result.Partial || len(result.Observed) != 0 || len(result.Left) != 0 {
			t.Fatalf("partial observation = %+v", result)
		}
	}
	reused := procprobe.Process{PID: 42, StartedAt: now.Add(2 * time.Second), Name: "node"}
	replaced := tracker.observe(now.Add(3*time.Second), []procprobe.Process{reused}, 0, nil)
	if replaced.Partial || len(replaced.Left) != 1 || len(replaced.Entered) != 1 ||
		!replaced.Left[0].StartedAt.Equal(first.StartedAt) ||
		!replaced.Entered[0].StartedAt.Equal(reused.StartedAt) {
		t.Fatalf("recycled PID observation = %+v", replaced)
	}
	stable := tracker.observe(now.Add(4*time.Second), []procprobe.Process{reused}, 0, nil)
	if len(stable.Observed) != 1 || len(stable.Entered) != 0 || len(stable.Left) != 0 {
		t.Fatalf("unchanged observation = %+v", stable)
	}
}

func TestRuntimeVisibilityCapsState(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rows := make([]procprobe.Process, maxRuntimeInstances+1)
	for i := range rows {
		rows[i] = procprobe.Process{PID: i + 1, Name: "node", StartedAt: now.Add(-time.Second)}
	}
	tracker := &runtimeTracker{}
	result := tracker.observe(now, rows, 0, nil)
	if !result.Partial || len(result.Observed) != maxRuntimeInstances || len(tracker.seen) != maxRuntimeInstances {
		t.Fatalf("capped observation = %+v with %d retained instances", result.Partial, len(tracker.seen))
	}
}

type runtimeVisibilityAcquirer struct {
	acquire.Acquirer
	now time.Time
}

func (a runtimeVisibilityAcquirer) Processes(context.Context) ([]procprobe.Process, int, error) {
	return []procprobe.Process{{PID: 317, Name: "claude", StartedAt: a.now.Add(-time.Minute)}}, 0, nil
}

func (runtimeVisibilityAcquirer) Connections(context.Context) ([]netprobe.Connection, int, error) {
	return nil, 0, nil
}

func TestRuntimeVisibilityOptInAndFindingIndependence(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	host := allPlanesAvailable()
	host.capabilities[platform.PlaneD] = platform.Capability{Plane: platform.PlaneD, Available: true, Mechanism: "stub"}
	for _, test := range []struct {
		name         string
		planes       []string
		secureClient bool
		want         bool
	}{
		{"unchanged defaults", nil, false, false},
		{"selected", []string{"d"}, false, true},
		{"secure client", []string{"b", "d"}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := New(Options{
				Config:       config.AIRuntimeConfig{Enabled: true, Planes: test.planes},
				SecureClient: test.secureClient,
				Platform:     host,
				Providers:    testCatalog(),
				Acquirer:     runtimeVisibilityAcquirer{Acquirer: acquire.NewLocal(), now: now},
				Now:          func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			got := service.Poll(context.Background())
			if (service.runtimeVisibility != nil) != test.want || (got.RuntimeVisibility != nil) != test.want {
				t.Fatalf("Plane D selection = %+v, want %v", got.RuntimeVisibility, test.want)
			}
			running := false
			for _, health := range got.Planes {
				if health.Plane == platform.PlaneD {
					running = health.Running
				}
			}
			if running != test.want || len(got.Findings) != 0 {
				t.Fatalf("Plane D running = %v, findings = %+v", running, got.Findings)
			}
			if test.want && len(got.RuntimeVisibility.Observed) != 1 {
				t.Fatalf("observed = %+v", got.RuntimeVisibility)
			}
		})
	}
}
