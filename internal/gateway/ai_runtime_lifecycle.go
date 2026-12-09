// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
)

// recordHookRuntimeLifecycle uses the accepted, normalized hook transition.
// A hook identifies a logical observation. Neither its reported identity nor
// its transport peer identifies an executing harness process.
func (a *APIServer) recordHookRuntimeLifecycle(ctx context.Context, meta llmEventMeta) {
	service, release := a.leaseAIRuntime()
	defer release()
	if service == nil || !service.RuntimeLifecycleEnabled() {
		return
	}
	event, ok := runtimeLifecycleForHook(meta, audit.EnvelopeFromContext(ctx).LogicalEventID, time.Now().UTC())
	if ok {
		service.RecordRuntimeLifecycle(event)
	}
}

func runtimeLifecycleForHook(meta llmEventMeta, occurrenceID string, at time.Time) (sensor.RuntimeLifecycleEvent, bool) {
	event := sensor.RuntimeLifecycleEvent{
		At: at, Source: "connector_hook", Evidence: "reported",
		Connector:     hookModelV8StableToken(meta.Source),
		SessionID:     runtimeLifecycleIdentifier(meta.SessionID),
		RunID:         runtimeLifecycleIdentifier(meta.RunID),
		AgentID:       runtimeLifecycleIdentifier(meta.AgentID),
		ParentAgentID: runtimeLifecycleIdentifier(meta.ParentAgentID),
		OccurrenceID:  runtimeLifecycleIdentifier(meta.LifecycleDedupe),
	}
	if meta.LineageProvenance == "inferred" {
		event.Evidence = "inferred"
	}
	if event.AgentID == agentNodeID(meta.AgentIdentityID, meta.Source, meta.SessionID, "root") {
		event.AgentID = ""
	}
	if event.OccurrenceID == "" {
		event.OccurrenceID = runtimeLifecycleIdentifier(occurrenceID)
	}
	switch meta.LifecycleEvent {
	case "session_start", "subagent_start":
		event.Kind = "agent.started"
	case "session_end", "subagent_stop":
		event.Kind = "agent.finished"
		event.Status = runtimeLifecycleStatus(hookLifecycleV8Outcome(meta))
	case "tool_start", "tool_end":
		event.Kind = "tool.started"
		event.InvocationID = runtimeLifecycleIdentifier(meta.ToolID)
		event.ToolName = runtimeLifecycleIdentifier(meta.ToolName)
		if event.InvocationID == "" {
			// Only the accepted logical occurrence can stand in for an
			// absent call ID. A synthesized lifecycle key cannot pair calls.
			event.OccurrenceID = runtimeLifecycleIdentifier(occurrenceID)
		}
		if meta.LifecycleEvent == "tool_end" {
			event.Kind = "tool.finished"
			event.Status = runtimeLifecycleStatus(hookLifecycleV8Outcome(meta))
		}
		if (event.SessionID == "" && event.RunID == "") || (event.InvocationID == "" && event.OccurrenceID == "") {
			return sensor.RuntimeLifecycleEvent{}, false
		}
	default:
		return sensor.RuntimeLifecycleEvent{}, false
	}
	return event, event.Connector != "" && (event.SessionID != "" || event.RunID != "" || event.AgentID != "")
}

func (r *EventRouter) aiRuntimeLifecycleService() *sensor.Service {
	if r == nil || r.runtimeLifecycleSource == nil {
		return nil
	}
	service := r.runtimeLifecycleSource()
	if !service.RuntimeLifecycleEnabled() {
		return nil
	}
	return service
}

func runtimeLifecycleForAgentRun(observation agentRunObservation) sensor.RuntimeLifecycleEvent {
	event := sensor.RuntimeLifecycleEvent{
		At: observation.observedAt, Kind: "agent.started", Source: "openclaw_stream", Evidence: "reported",
		Connector: agentRunObservationConnector,
		SessionID: firstNonEmpty(runtimeLifecycleIdentifier(observation.topology.conversationID),
			runtimeLifecycleIdentifier(observation.key.sessionKey)),
		RunID:         runtimeLifecycleIdentifier(observation.key.runID),
		AgentID:       runtimeLifecycleIdentifier(observation.topology.agentID),
		ParentAgentID: runtimeLifecycleIdentifier(observation.topology.parentAgentID),
		OccurrenceID: stableLLMEventID("runtime", agentRunObservationConnector,
			observation.key.sessionKey, observation.key.conversationID, observation.key.agentID,
			observation.key.runID, observation.key.event, strconv.FormatInt(observation.key.sequence, 10),
			strconv.FormatInt(observation.key.timestamp, 10)),
	}
	if observation.topology.lineage == "inferred" {
		event.Evidence = "inferred"
	}
	switch observation.key.event {
	case "end":
		event.Kind = "agent.finished"
		event.Status = "completed"
	case "error":
		event.Kind = "agent.finished"
		event.Status = "failed"
	}
	return event
}

func (r *EventRouter) recordAIRuntimeTool(ctx context.Context, observation generatedToolV8Observation, terminal bool) {
	service := r.aiRuntimeLifecycleService()
	if service == nil {
		return
	}
	event, ok := runtimeLifecycleForRouterTool(observation, audit.EnvelopeFromContext(ctx).LogicalEventID, terminal)
	if ok {
		if event.InvocationID != "" {
			// A source call can be replayed after audit correlation recovers.
			// Its source identity is stable even if correlation fills a
			// missing session ID in the projected event.
			event.OccurrenceID = stableLLMEventID(
				"openclaw-tool-lifecycle", runtimeLifecycleIdentifier(observation.sessionID), event.RunID, event.InvocationID,
			)
		}
		service.RecordRuntimeLifecycle(event)
	}
}

// runtimeObservationForRouterTool keeps only the typed source facts needed by
// Plane D when no canonical observability rail is available. It omits the
// tool's arguments and result, and an explicit source call ID is required.
func runtimeObservationForRouterTool(
	tool, id, session, run string, exitCode *int, at time.Time,
) generatedToolV8Observation {
	return generatedToolV8Observation{
		meta: llmEventMeta{
			SessionID: session, RunID: run, ToolID: id, ToolIDReported: id != "",
		},
		tool: tool, sessionID: session, exitCode: exitCode, startedAt: at, finishedAt: at,
	}
}

func runtimeLifecycleForRouterTool(
	observation generatedToolV8Observation, occurrenceID string, terminal bool,
) (sensor.RuntimeLifecycleEvent, bool) {
	event := sensor.RuntimeLifecycleEvent{
		At: observation.startedAt, Kind: "tool.started", Source: "openclaw_stream", Evidence: "reported",
		Connector:    eventRouterToolConnector,
		SessionID:    runtimeLifecycleIdentifier(observation.meta.SessionID),
		RunID:        runtimeLifecycleIdentifier(observation.meta.RunID),
		InvocationID: runtimeLifecycleIdentifier(observation.meta.reportedToolID()),
		ToolName:     runtimeLifecycleIdentifier(observation.tool),
		OccurrenceID: runtimeLifecycleIdentifier(occurrenceID),
	}
	// The stream tool metadata can carry the gateway's fallback agent. Only
	// an explicit actor on this tool observation could establish an agent ID.
	if terminal {
		event.At = observation.finishedAt
		event.Kind = "tool.finished"
		event.Status = "unknown"
		if observation.outcome != "" || observation.exitCode != nil {
			outcome, _, _, _ := generatedToolV8Result(observation)
			event.Status = runtimeLifecycleStatus(outcome)
		}
	}
	return event, event.ToolName != "" && (event.SessionID != "" || event.RunID != "") &&
		(event.InvocationID != "" || event.OccurrenceID != "")
}

func runtimeLifecycleIdentifier(value string) string {
	if normalized, ok := hookV8OptionalIdentifier(value).Get(); ok && !strings.Contains(normalized, "/") {
		return strings.Clone(normalized)
	}
	return ""
}

func runtimeLifecycleStatus(outcome observability.Outcome) string {
	switch outcome {
	case observability.OutcomeCompleted:
		return "completed"
	case observability.OutcomeFailed, observability.OutcomeTimedOut:
		return "failed"
	case observability.OutcomeBlocked, observability.OutcomeDenied, observability.OutcomeRejected:
		return "denied"
	case observability.OutcomeCancelled, observability.OutcomeTerminated:
		return "cancelled"
	default:
		return "unknown"
	}
}
