// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
)

func newLifecycleService(t *testing.T, opts Options, at time.Time) *Service {
	t.Helper()
	opts.Platform = allPlanesAvailable()
	opts.Providers = testCatalog()
	opts.Acquirer = runtimeVisibilityAcquirer{Acquirer: acquire.NewLocal(), now: at}
	opts.Now = func() time.Time { return at }
	service, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestRuntimeLifecycleRequiresPlaneD(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	for _, opts := range []Options{
		{Config: config.AIRuntimeConfig{Enabled: true}},
		{Config: config.AIRuntimeConfig{Planes: []string{"d"}}},
		{Config: config.AIRuntimeConfig{Enabled: true, Planes: []string{"d"}}, SecureClient: true},
	} {
		service := newLifecycleService(t, opts, at)
		service.RecordRuntimeLifecycle(RuntimeLifecycleEvent{
			Kind: "agent.started", Source: "connector_hook", Evidence: "reported", SessionID: "session", At: at,
		})
		if service.RuntimeLifecycleEnabled() || service.Snapshot().RuntimeVisibility != nil {
			t.Fatal("lifecycle storage or exposure enabled outside Plane D")
		}
	}
}

func TestRuntimeLifecycleKeepsProvenanceAndOmitsPayloads(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	eventAt := now.Add(-time.Second)
	service := newLifecycleService(t, Options{
		Config: config.AIRuntimeConfig{Enabled: true, Planes: []string{"d"}},
	}, now)
	agent := RuntimeLifecycleEvent{
		Kind: "agent.started", Source: "connector_hook", Evidence: "reported", Connector: "claudecode",
		SessionID: "session", AgentID: "worker", ParentAgentID: "root", At: eventAt,
		PID: 999, HarnessPID: 998, HarnessStartedAt: eventAt,
	}
	service.RecordRuntimeLifecycle(agent)
	agent.At = now // repeated delivery is still one transition
	service.RecordRuntimeLifecycle(agent)
	tool := RuntimeLifecycleEvent{
		Kind: "tool.finished", Source: "openclaw_stream", Evidence: "reported",
		RunID: "run", InvocationID: "call", OccurrenceID: "unpublished-occurrence-key",
		ToolName: "/private/arg --value", Status: "completed", At: eventAt,
	}
	service.RecordRuntimeLifecycle(tool)
	fallback := tool
	fallback.Kind = "tool.started"
	fallback.InvocationID = ""
	fallback.OccurrenceID = "private-audit-key"
	service.RecordRuntimeLifecycle(fallback)
	observed := RuntimeLifecycleEvent{
		Kind: "tool.started", Source: "host_process", Evidence: "observed",
		InvocationID: "child", ToolName: "git", PID: 12, HarnessPID: 10,
		HarnessStartedAt: eventAt.Add(-time.Minute), AgentID: "unverified", At: eventAt,
	}
	service.RecordRuntimeLifecycle(observed)
	observed.HarnessStartedAt = now // event predates the claimed root
	service.RecordRuntimeLifecycle(observed)

	first := service.Snapshot().RuntimeVisibility.Lifecycle
	if len(first.Events) != 4 || first.Dropped != 1 || first.HistoryEvicted != 0 {
		t.Fatalf("snapshot = %+v", first)
	}
	if first.Events[0].AgentID != "worker" || first.Events[0].PID != 0 ||
		first.Events[0].HarnessPID != 0 || !first.Events[0].HarnessStartedAt.IsZero() ||
		!first.Events[0].At.Equal(eventAt) || !first.Events[0].ObservedAt.Equal(now) {
		t.Fatalf("reported agent = %+v", first.Events[0])
	}
	if first.Events[1].ToolName != "" || first.Events[1].Status != "completed" ||
		first.Events[1].OccurrenceID != "" || first.Sources["openclaw_stream"].ToolStarted != 1 {
		t.Fatalf("reported tool = %+v", first.Events[1])
	}
	if first.Events[2].AgentID != "" || first.Events[2].HarnessPID != 0 ||
		first.Events[2].ToolName != "" || first.Events[2].InvocationID == "private-audit-key" ||
		!strings.HasPrefix(first.Events[2].InvocationID, "observed-") {
		t.Fatalf("fallback tool = %+v", first.Events[2])
	}
	if first.Events[3].AgentID != "" || first.Events[3].HarnessPID != 10 ||
		first.Events[3].ToolName != "git" || first.Events[3].Evidence != "observed" {
		t.Fatalf("observed tool = %+v", first.Events[3])
	}
	first.Events[0].AgentID = "tampered"
	delete(first.Sources, "connector_hook")
	poll := service.Poll(context.Background())
	if len(poll.Findings) != 0 || poll.RuntimeVisibility.Lifecycle.Events[0].AgentID != "worker" ||
		poll.RuntimeVisibility.Lifecycle.Sources["connector_hook"].AgentStarted != 1 {
		t.Fatalf("poll did not preserve isolated, informational lifecycle state: %+v", poll)
	}
}

func TestRuntimeLifecycleHistoryBoundAndManagedProjection(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	for _, countsOnly := range []bool{false, true} {
		service := newLifecycleService(t, Options{
			Config:                     config.AIRuntimeConfig{Enabled: true, Planes: []string{"d"}},
			RuntimeLifecycleCountsOnly: countsOnly,
		}, at)
		for i := range runtimeLifecycleLimit + 1 {
			service.RecordRuntimeLifecycle(RuntimeLifecycleEvent{
				Kind: "agent.started", Source: "connector_hook", Evidence: "reported",
				SessionID: "private-session-" + strconv.Itoa(i), At: at,
			})
		}
		state := service.Snapshot().RuntimeVisibility.Lifecycle
		if state.Sources["connector_hook"].AgentStarted != runtimeLifecycleLimit+1 ||
			state.DetailsAvailable == countsOnly {
			t.Fatalf("lifecycle counts or detail availability = %+v", state)
		}
		if countsOnly {
			data, err := json.Marshal(state)
			if err != nil || strings.Contains(string(data), "private-session") ||
				len(state.Events) != 0 || len(service.runtimeLifecycle.events) != 0 {
				t.Fatalf("managed history leaked (%v): %s", err, data)
			}
		} else if len(state.Events) != runtimeLifecycleLimit || state.HistoryEvicted != 1 ||
			state.Events[0].SessionID != "private-session-1" {
			t.Fatalf("local history failed to evict its oldest row")
		}
	}
}
