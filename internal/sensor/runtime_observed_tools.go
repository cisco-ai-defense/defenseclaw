// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"fmt"
	"regexp"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const maxRuntimeObservedTools = 1024

type runtimeObservedTool struct {
	start    RuntimeLifecycleEvent
	lastAt   time.Time
	instance uint64
}

// runtimeObservedTools uses the existing host-plane consumer's serial exec and
// exit stream. Completed instances remain in the bounded FIFO to reject replay.
type runtimeObservedTools struct {
	record func(RuntimeLifecycleEvent)
	loss   func()
	tools  map[int]runtimeObservedTool
	order  [maxRuntimeObservedTools]int
	next   int
}

func newRuntimeObservedTools(record func(RuntimeLifecycleEvent), loss func()) *runtimeObservedTools {
	return &runtimeObservedTools{record: record, loss: loss, tools: make(map[int]runtimeObservedTool)}
}

func (h *hostPlane) noteRuntimeToolExec(event plane.Event) {
	if h.runtimeTools == nil || event.At.IsZero() || event.Fork || event.Self || event.Hook == plane.HookVerified {
		return
	}
	lineage, ok := h.tracker.Lineage(event.PID, event.ExecID)
	if !ok || lineage.Depth == 0 || event.PID == lineage.RootPID || lineage.RootStart.IsZero() ||
		event.At.Before(lineage.RootStart) || knownHarness(runtimeBasename(lineage.AgentName)) == "" {
		return
	}
	h.runtimeTools.observeExec(event, lineage)
}

func (h *hostPlane) noteRuntimeToolExit(event plane.Event) {
	if h.runtimeTools == nil || event.At.IsZero() || event.Self || event.Hook == plane.HookVerified {
		return
	}
	h.runtimeTools.observeExit(event, h.tracker.InstanceOfProcess(event.PID, event.ExecID))
}

func (t *runtimeObservedTools) observeExec(event plane.Event, lineage agentchain.Lineage) {
	actor := lineage.ActorInstance
	if event.PID <= 0 || actor.ID == 0 || (!actor.Start.IsZero() && event.At.Before(actor.Start)) ||
		(actor.Start.IsZero() && (actor.Born.IsZero() || event.At.Before(actor.Born))) {
		return
	}
	previous, exists := t.tools[event.PID]
	if exists && !event.At.After(previous.lastAt) {
		return
	}
	if exists && previous.instance == actor.ID {
		// A process that replaces its image is still the same child process.
		// A later exec is the earliest time a subsequent exit can belong to it.
		previous.lastAt = event.At
		t.tools[event.PID] = previous
		return
	}
	executable := event.Exe
	if executable == "" {
		executable = event.Name
	}
	observation := RuntimeLifecycleEvent{
		Kind:             "tool.started",
		Source:           "host_process",
		Evidence:         "observed",
		InvocationID:     fmt.Sprintf("host-%d-%d", actor.ID, event.At.UnixNano()),
		ToolName:         runtimeObservedToolName(executable),
		At:               event.At.UTC(),
		PID:              event.PID,
		HarnessPID:       lineage.RootPID,
		HarnessStartedAt: lineage.RootStart.UTC(),
	}
	if !exists {
		if oldest := t.order[t.next]; oldest != 0 {
			previous = t.tools[oldest]
			delete(t.tools, oldest)
		}
		t.order[t.next] = event.PID
		t.next = (t.next + 1) % len(t.order)
	}
	if previous.start.PID != 0 && t.loss != nil {
		t.loss()
	}
	t.tools[event.PID] = runtimeObservedTool{start: observation, lastAt: event.At, instance: actor.ID}
	t.record(observation)
}

func (t *runtimeObservedTools) observeExit(event plane.Event, actor agentchain.Instance) {
	tracked, ok := t.tools[event.PID]
	if !ok || tracked.start.PID == 0 || tracked.instance != actor.ID || event.At.Before(tracked.lastAt) {
		return
	}
	finished := tracked.start
	finished.Kind, finished.Status, finished.At = "tool.finished", "unknown", event.At.UTC()
	t.tools[event.PID] = runtimeObservedTool{lastAt: event.At, instance: actor.ID}
	t.record(finished)
}

var runtimeObservedToolBasename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func runtimeObservedToolName(executable string) string {
	name := tactics.BaseName(executable)
	if !runtimeObservedToolBasename.MatchString(name) || redaction.AssertNoCredentials(name) != nil {
		return "process"
	}
	return name
}
