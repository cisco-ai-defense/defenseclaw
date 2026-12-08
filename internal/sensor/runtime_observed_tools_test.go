// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

func TestRuntimeObservedToolsFromHostStream(t *testing.T) {
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	rootBirth := at.Add(-time.Minute)
	tracker := agentchain.NewTracker()
	tracker.ObserveProcessTable([]agentchain.ProcessRow{
		{PID: 101, Name: "codex", Start: rootBirth},
		{PID: 201, Name: "python", Start: rootBirth},
		{PID: 301, Name: "codex"},
	})
	host := newHostPlane(nil, tracker, tactics.Indicators(), time.Minute, 3)
	var got []RuntimeLifecycleEvent
	child := plane.Event{
		Kind: plane.KindExec, PID: 111, PPID: 101, Name: "probe-tool",
		Exe: "/private/test-path/probe-tool", Cmdline: "probe-tool synthetic-argument", At: at,
	}
	host.handle(child)
	if len(got) != 0 || host.runtimeTools != nil {
		t.Fatal("tool capture is optional")
	}
	host.runtimeTools = newRuntimeObservedTools(func(event RuntimeLifecycleEvent) { got = append(got, event) }, nil)
	ignored := []plane.Event{child, child, child, child, child, child}
	ignored[0].ContainerID = "container-fixture"
	ignored[1].Self = true
	ignored[2].Hook = plane.HookVerified
	ignored[3].Fork = true
	ignored[4].PPID = 201
	ignored[5].PPID = 301
	for index, event := range ignored {
		event.PID = 120 + index
		host.handle(event)
	}
	if len(got) != 0 {
		t.Fatalf("events without a verified host harness bind: %+v", got)
	}

	host.handle(child)
	host.handle(child)
	reexec := child
	reexec.At, reexec.Exe, reexec.Name = at.Add(2*time.Second), "/usr/bin/wc", "wc"
	host.handle(reexec)
	stale := plane.Event{Kind: plane.KindExit, PID: child.PID, At: at.Add(time.Second)}
	host.handle(stale)
	if len(got) != 1 {
		t.Fatalf("exec replay, re-exec, or stale exit emitted events: %+v", got)
	}
	exit := stale
	exit.At = at.Add(3 * time.Second)
	host.handle(exit)
	host.handle(exit)
	host.handle(child)
	if len(got) != 2 {
		t.Fatalf("got %+v, want one start and one finish", got)
	}
	start, finish := got[0], got[1]
	if start.Kind != "tool.started" || finish.Kind != "tool.finished" || start.Source != "host_process" ||
		finish.Evidence != "observed" || start.InvocationID == "" || finish.InvocationID != start.InvocationID ||
		start.HarnessPID != child.PPID || !start.HarnessStartedAt.Equal(rootBirth) || !finish.At.Equal(exit.At) ||
		start.ToolName != "probe-tool" || finish.Status != "unknown" {
		t.Fatalf("unexpected tool lifecycle: %+v", got)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "test-path") || strings.Contains(string(encoded), "synthetic-argument") {
		t.Fatalf("unexpected path or command data: %s", encoded)
	}
}

func TestRuntimeObservedToolsBoundStateAndPIDReuse(t *testing.T) {
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var got []RuntimeLifecycleEvent
	var losses int
	tools := newRuntimeObservedTools(func(event RuntimeLifecycleEvent) { got = append(got, event) }, func() { losses++ })
	lineage := agentchain.Lineage{Attribution: agentchain.Attribution{RootPID: 1, RootStart: at.Add(-time.Minute)}}
	for pid := 2; pid < maxRuntimeObservedTools+3; pid++ {
		lineage.ActorInstance = agentchain.Instance{ID: uint64(pid), Born: at}
		tools.observeExec(plane.Event{Kind: plane.KindExec, PID: pid, At: at, Name: "helper"}, lineage)
	}
	if len(tools.tools) != maxRuntimeObservedTools || losses != 1 {
		t.Fatalf("retained %d observations, counted %d losses", len(tools.tools), losses)
	}

	const pid = 3
	previous := agentchain.Instance{ID: pid, Born: at}
	tools.observeExit(plane.Event{Kind: plane.KindExit, PID: pid, At: at.Add(time.Second)}, previous)
	oldID := got[len(got)-1].InvocationID
	lineage.ActorInstance = agentchain.Instance{ID: 10000, Born: at.Add(2 * time.Second)}
	tools.observeExec(plane.Event{Kind: plane.KindExec, PID: pid, At: lineage.ActorInstance.Born, Name: "helper"}, lineage)
	newID := got[len(got)-1].InvocationID
	count := len(got)
	tools.observeExit(plane.Event{Kind: plane.KindExit, PID: pid, At: at.Add(3 * time.Second)}, previous)
	if len(got) != count || newID == oldID || losses != 1 {
		t.Fatal("a stale instance affected its PID's replacement")
	}
}

func TestRuntimeObservedToolsRequiresBothPlanes(t *testing.T) {
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name       string
		planes     []string
		countsOnly bool
		want       bool
	}{
		{name: "host only", planes: []string{"c"}},
		{name: "visibility only", planes: []string{"d"}},
		{name: "both", planes: []string{"c", "d"}, want: true},
		{name: "managed", planes: []string{"c", "d"}, countsOnly: true, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := New(Options{
				Config:   config.AIRuntimeConfig{Enabled: true, EnableHostPlane: true, Planes: test.planes},
				Platform: allPlanesAvailable(), Providers: testCatalog(),
				Acquirer: runtimeVisibilityAcquirer{Acquirer: acquire.NewLocal(), now: at},
				Now:      func() time.Time { return at },
				NewPlaneSource: func([]string) plane.Source {
					return newFake(fullCoverage())
				},
				RuntimeLifecycleCountsOnly: test.countsOnly,
			})
			if err != nil {
				t.Fatal(err)
			}
			if enabled := service.hostPlane != nil && service.hostPlane.runtimeTools != nil; enabled != test.want {
				t.Fatalf("host process tool collection enabled = %v, want %v", enabled, test.want)
			}
			if !test.want {
				return
			}
			service.Poll(context.Background())
			service.hostPlane.handle(plane.Event{Kind: plane.KindExec, PID: 318, PPID: 317, At: at, Name: "test-tool"})
			service.hostPlane.handle(plane.Event{Kind: plane.KindExit, PID: 318, At: at.Add(time.Second)})
			lifecycle := service.runtimeLifecycle.snapshot()
			counts := lifecycle.Sources["host_process"]
			if counts.ToolStarted != 1 || counts.ToolFinished != 1 || lifecycle.Dropped != 0 {
				t.Fatalf("unexpected lifecycle counts: %+v", lifecycle)
			}
			wantDetails := !test.countsOnly
			if lifecycle.DetailsAvailable != wantDetails || (len(lifecycle.Events) != 0) != wantDetails {
				t.Fatalf("unexpected detail retention: %+v", lifecycle)
			}
		})
	}
}
