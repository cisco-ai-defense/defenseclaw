// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
)

func TestAIRuntimeHookLifecycleProjection(t *testing.T) {
	t.Parallel()
	at := time.Unix(1_800_000_000, 0).UTC()
	meta := llmEventMeta{
		Source: "codex", SessionID: "session-1", RunID: "run-1", AgentID: "child-1", ParentAgentID: "parent-1",
		LifecycleEvent: "subagent_start", LifecycleDedupe: "lifecycle-child-1", LineageProvenance: "inferred",
	}
	event, ok := runtimeLifecycleForHook(meta, "", at)
	if !ok || event.Kind != "agent.started" || event.Source != "connector_hook" || event.Evidence != "inferred" ||
		event.AgentID != meta.AgentID || event.ParentAgentID != meta.ParentAgentID || event.Status != "" ||
		event.SessionID != meta.SessionID || event.RunID != meta.RunID || event.At != at {
		t.Fatalf("unexpected subagent observation: %+v", event)
	}

	meta.LifecycleEvent = "session_start"
	meta.AgentID, meta.ParentAgentID = agentNodeID("", meta.Source, meta.SessionID, "root"), ""
	event, ok = runtimeLifecycleForHook(meta, "", at)
	if !ok || event.AgentID != "" {
		t.Fatalf("root fallback was projected as a reported logical actor: %+v", event)
	}

	meta.LifecycleEvent = "tool_start"
	meta.ToolName = "Bash"
	if _, ok := runtimeLifecycleForHook(meta, "", at); ok {
		t.Fatal("accepted a tool-start hint without a call ID or accepted occurrence")
	}
	event, ok = runtimeLifecycleForHook(meta, "accepted-occurrence", at)
	if !ok || event.Kind != "tool.started" || event.InvocationID != "" ||
		event.OccurrenceID != "accepted-occurrence" || event.Status != "" {
		t.Fatalf("unexpected accepted request without a native call ID: %+v", event)
	}
	meta.LifecycleEvent, meta.LifecycleOutcome = "tool_end", "denied"
	meta.ToolID = "call-1"
	event, ok = runtimeLifecycleForHook(meta, "", at)
	if !ok || event.Kind != "tool.finished" || event.InvocationID != "call-1" ||
		event.ToolName != "Bash" || event.Status != "denied" {
		t.Fatalf("unexpected denied tool outcome: %+v", event)
	}
	meta.LifecycleEvent = "turn_start"
	if _, ok := runtimeLifecycleForHook(meta, "", at); ok {
		t.Fatal("turn start was promoted to an agent lifecycle observation")
	}
}

func TestAIRuntimeOpenClawRunLifecycleProjection(t *testing.T) {
	t.Parallel()
	base := agentStreamEnvelope{
		RunID: "run-1", Stream: "lifecycle", SessionKey: "agent:root:main",
		SessionID: "session-1", AgentID: "actor-1", Seq: 1, Ts: 1_800_000_000_000,
	}
	started, ok := newAgentRunObservation(base, agentStreamData{Phase: "start"})
	if !ok {
		t.Fatal("valid stream fixture was rejected")
	}
	event := runtimeLifecycleForAgentRun(started)
	if event.Kind != "agent.started" || event.Source != "openclaw_stream" || event.RunID != "run-1" ||
		event.SessionID != "session-1" || event.AgentID != "actor-1" || event.Status != "" ||
		!event.At.Equal(time.UnixMilli(base.Ts)) || event.OccurrenceID == "" {
		t.Fatalf("unexpected OpenClaw start: %+v", event)
	}
	base.Seq++
	base.Ts++
	failed, ok := newAgentRunObservation(base, agentStreamData{Phase: "error", Error: "prompt content"})
	if !ok {
		t.Fatal("valid stream error fixture was rejected")
	}
	finished := runtimeLifecycleForAgentRun(failed)
	if finished.Kind != "agent.finished" || finished.Status != "failed" || finished.OccurrenceID == event.OccurrenceID {
		t.Fatalf("unexpected OpenClaw failure: %+v", finished)
	}
	failed.errorText = observability.Present("different prompt content")
	if got := runtimeLifecycleForAgentRun(failed); !reflect.DeepEqual(got, finished) {
		t.Fatal("runtime projection depends on stream error content")
	}
}

func TestAIRuntimeOpenClawToolLifecycleProjection(t *testing.T) {
	t.Parallel()
	at := time.Unix(1_800_000_000, 0).UTC()
	tool := generatedToolV8Observation{
		meta: llmEventMeta{
			SessionID: "session-1", RunID: "run-1", AgentID: "configured-fallback",
			ToolID: "call-1", ToolIDReported: true,
		},
		tool: "functions.exec", startedAt: at, finishedAt: at.Add(time.Second),
	}
	event, ok := runtimeLifecycleForRouterTool(tool, "accepted-start", false)
	if !ok || event.At != at || event.Kind != "tool.started" || event.Status != "" ||
		event.InvocationID != "call-1" || event.AgentID != "" {
		t.Fatalf("unexpected tool request: %+v", event)
	}
	tool.outcome = observability.OutcomeFailed
	finished, ok := runtimeLifecycleForRouterTool(tool, "accepted-end", true)
	if !ok || finished.At != tool.finishedAt || finished.Kind != "tool.finished" ||
		finished.Status != "failed" || finished.InvocationID != "call-1" {
		t.Fatalf("unexpected tool result: %+v", finished)
	}
	tool.arguments, tool.result = "private argument", "private result"
	if got, ok := runtimeLifecycleForRouterTool(tool, "accepted-end", true); !ok || !reflect.DeepEqual(got, finished) {
		t.Fatal("runtime projection depends on raw tool content")
	}
	tool.meta.ToolIDReported = false
	if _, ok := runtimeLifecycleForRouterTool(tool, "", false); ok {
		t.Fatal("accepted a synthesized or anonymous tool occurrence")
	}
	tool.tool = "relative/path"
	if _, ok := runtimeLifecycleForRouterTool(tool, "accepted-path-shaped", false); ok {
		t.Fatal("accepted path-shaped tool content as a tool name")
	}
}

func TestAIRuntimeHookLifecycleReachesCurrentSensor(t *testing.T) {
	t.Parallel()
	service := newRuntimeLifecycleSensor(t)
	api := &APIServer{}
	api.SetAIRuntimeService(service)
	meta := llmEventMeta{
		Source: "claudecode", SessionID: "session-2", AgentID: "child-2",
		LifecycleEvent: "subagent_start", LifecycleDedupe: "start-child-2",
	}
	api.recordHookLifecycleMetric(context.Background(), meta)
	api.recordHookLifecycleMetric(context.Background(), meta)
	api.SetAIRuntimeService(nil)
	meta.LifecycleEvent, meta.LifecycleDedupe = "subagent_stop", "end-child-2"
	api.recordHookLifecycleMetric(context.Background(), meta)

	got := service.Snapshot().RuntimeVisibility.Lifecycle
	if counts := got.Sources["connector_hook"]; counts.AgentStarted != 1 || counts.AgentFinished != 0 ||
		len(got.Events) != 1 || got.Events[0].AgentID != "child-2" {
		t.Fatalf("unexpected hook lifecycle: %+v", got)
	}
}

func TestAIRuntimeOpenClawLifecycleWithFailedCanonicalEmitter(t *testing.T) {
	service := newRuntimeLifecycleSensor(t)
	store, err := audit.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	router := NewEventRouter(nil, store, nil, false)
	router.bindObservabilityV8Capabilities(fixedHookDecisionEmitter{err: errors.New("canonical emit unavailable")}, nil)
	router.runtimeLifecycleSource = func() *sensor.Service { return service }
	routeEventRouterToolCall(t, router, ToolCallPayload{
		Tool: "runtime_visibility_fixture", ID: "call-2", SessionID: "session-2", RunID: "run-2",
		Args: json.RawMessage(`{"marker":"private-argument"}`),
	})
	exitCode := 1
	routeEventRouterToolResult(t, router, ToolResultPayload{
		Tool: "runtime_visibility_fixture", ID: "call-2", SessionID: "session-2", RunID: "run-2",
		Output: "private-result", ExitCode: &exitCode,
	})
	got := service.Snapshot().RuntimeVisibility.Lifecycle
	if counts := got.Sources["openclaw_stream"]; counts.ToolStarted != 1 || counts.ToolFinished != 1 ||
		len(got.Events) != 2 || got.Events[1].Status != "failed" ||
		got.Events[0].InvocationID != got.Events[1].InvocationID {
		t.Fatalf("unexpected stream tool lifecycle: %+v", got)
	}
	wire, err := json.Marshal(got)
	if err != nil || strings.Contains(string(wire), "private-") {
		t.Fatalf("stream tool projection included content or failed to marshal: %s, %v", wire, err)
	}

	frame := agentStreamEnvelope{
		RunID: "run-2", Stream: "lifecycle", SessionKey: "agent:root:main",
		SessionID: "session-2", AgentID: "actor-2", Seq: 1, Ts: 1_800_000_000_000,
	}
	for _, phase := range []string{"start", "end"} {
		data := agentStreamData{Phase: phase}
		if emission := router.emitAgentRunObservationV8(frame, data); emission != agentRunObservationFailed {
			t.Fatalf("OpenClaw lifecycle %s unexpectedly persisted: %v", phase, emission)
		}
		router.emitAgentRunObservationV8(frame, data)
		frame.Seq++
		frame.Ts++
	}
	got = service.Snapshot().RuntimeVisibility.Lifecycle
	if counts := got.Sources["openclaw_stream"]; counts.AgentStarted != 1 || counts.AgentFinished != 1 ||
		len(got.Events) != 4 || got.Events[3].AgentID != "actor-2" {
		t.Fatalf("unexpected stream run lifecycle: %+v", got)
	}
}

func TestAIRuntimeOpenClawLifecycleWithoutObservabilityBinding(t *testing.T) {
	t.Parallel()
	service := newRuntimeLifecycleSensor(t)
	router := NewEventRouter(nil, nil, nil, false)
	router.runtimeLifecycleSource = func() *sensor.Service { return service }
	frame := agentStreamEnvelope{
		RunID: "run-local", Stream: "lifecycle", SessionKey: "agent:root:main",
		Seq: 1, Ts: 1_800_000_000_000,
	}
	for range 2 {
		router.emitAgentRunObservationV8(frame, agentStreamData{Phase: "start"})
	}
	tool := SessionToolPayload{
		Type: "call", Tool: "runtime_visibility_fixture", CallID: "call-local",
		SessionKey: frame.SessionKey, RunID: frame.RunID,
	}
	router.handleSessionTool(EventFrame{Type: "event", Event: "session.tool", Payload: mustMarshal(tool)})
	tool.Type = "result"
	router.handleSessionTool(EventFrame{Type: "event", Event: "session.tool", Payload: mustMarshal(tool)})

	got := service.Snapshot().RuntimeVisibility.Lifecycle
	if counts := got.Sources["openclaw_stream"]; counts.AgentStarted != 1 || counts.ToolStarted != 1 ||
		counts.ToolFinished != 1 || len(got.Events) != 3 || got.Events[0].AgentID != "" ||
		got.Events[2].Status != "unknown" {
		t.Fatalf("Plane D depends on the observability binding: %+v", got)
	}
}

func TestAIRuntimeOpenClawParentTopologyWithoutEmitter(t *testing.T) {
	t.Parallel()
	service := newRuntimeLifecycleSensor(t)
	router := NewEventRouter(nil, nil, nil, false)
	router.runtimeLifecycleSource = func() *sensor.Service { return service }
	parent := agentStreamEnvelope{
		RunID: "parent-run", Stream: "lifecycle", SessionKey: "agent:parent:main",
		SessionID: "parent-session", AgentID: "parent-agent", Seq: 1, Ts: 1_800_000_000_000,
	}
	child := agentStreamEnvelope{
		RunID: "child-run", Stream: "lifecycle", SessionKey: "agent:child:subagent:child-1",
		SessionID: "child-session", AgentID: "child-agent", Seq: 1, Ts: parent.Ts + 1,
		ParentSessionKey: parent.SessionKey, ParentSessionID: parent.SessionID,
	}
	for _, frame := range []agentStreamEnvelope{parent, child} {
		router.emitAgentRunObservationV8(frame, agentStreamData{Phase: "start"})
	}
	got := service.Snapshot().RuntimeVisibility.Lifecycle
	if got == nil || len(got.Events) != 2 || got.Events[1].AgentID != child.AgentID ||
		got.Events[1].ParentAgentID != parent.AgentID {
		t.Fatalf("local lifecycle did not retain the source-backed parent: %+v", got)
	}
}

func TestAIRuntimeOpenClawToolLifecycleWithFailedCorrelation(t *testing.T) {
	service := newRuntimeLifecycleSensor(t)
	store, err := audit.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	router := NewEventRouter(nil, store, nil, false)
	router.bindObservabilityV8Capabilities(fixedHookDecisionEmitter{}, nil)
	router.runtimeLifecycleSource = func() *sensor.Service { return service }
	at := time.Unix(1_800_000_000, 0).UTC()
	call := ToolCallPayload{Tool: "fixture_tool", ID: "known-call", RunID: "known-run"}
	observation := router.observeEventRouterToolCallV8(call, at, false)
	if !router.rememberEventRouterToolCallV8(observation) {
		t.Fatal("source tool call was not paired")
	}
	exit := 0
	result := router.completeEventRouterToolCallV8(
		ToolResultPayload{Tool: call.Tool, ID: call.ID, RunID: call.RunID, ExitCode: &exit}, at.Add(time.Second),
	)
	router.emitEventRouterToolTerminalV8(result)
	if got := service.Snapshot().RuntimeVisibility.Lifecycle; got == nil || len(got.Events) != 2 {
		t.Fatalf("correlation failure lost a source lifecycle transition: %+v", got)
	}
	// Replaying the same source transitions with a session filled by
	// correlation must preserve the original occurrence count.
	observation.meta.SessionID, result.meta.SessionID = "correlated-session", "correlated-session"
	router.recordAIRuntimeTool(context.Background(), observation, false)
	router.recordAIRuntimeTool(context.Background(), result, true)

	got := service.Snapshot().RuntimeVisibility.Lifecycle
	if got == nil || len(got.Events) != 2 || got.Events[0].Kind != "tool.started" ||
		got.Events[1].Kind != "tool.finished" || got.Events[1].Status != "completed" ||
		got.Events[0].InvocationID != call.ID || got.Events[1].InvocationID != call.ID {
		t.Fatalf("unexpected lifecycle during correlation failure and replay: %+v", got)
	}
}

func newRuntimeLifecycleSensor(t *testing.T) *sensor.Service {
	t.Helper()
	service, err := sensor.New(sensor.Options{
		Config:   config.AIRuntimeConfig{Enabled: true, Planes: []string{"d"}},
		Platform: stubRuntimePlatform{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}
