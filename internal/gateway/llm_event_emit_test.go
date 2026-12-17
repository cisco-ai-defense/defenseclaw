// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	osuser "os/user"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
	oteltrace "go.opentelemetry.io/otel/trace"
)

type hookLLMSpanDirectiveRuntime struct {
	sidecarRuntimeEmitter
	lifecycleV8Runtime
	directives []*bool
}

func (runtime *hookLLMSpanDirectiveRuntime) StartModelTrace(
	ctx context.Context,
	input observability.SpanModelChatInput,
) (context.Context, *observabilityruntime.ModelTrace, error) {
	directive := redactionDecisionFromContext(ctx)
	if directive != nil {
		value := *directive
		directive = &value
	}
	runtime.directives = append(runtime.directives, directive)
	return runtime.lifecycleV8Runtime.StartModelTrace(ctx, input)
}

func TestHookLLMEventMetaLifecycleCorrelation(t *testing.T) {
	gatewaylog.SetProcessRunID("gateway-run-a")
	t.Cleanup(func() { gatewaylog.SetProcessRunID("") })

	root := hookLLMEventMeta(
		t.Context(),
		"codex", "session-stable", "turn-1", "gpt-5", "codex", "", "", "codex",
		map[string]interface{}{
			"hook_event_name": "SessionStart",
			"source":          "resume",
			"user_id":         "user-1",
		},
	)
	if root.AgentID == "" || root.LifecycleID == "" || root.ExecutionID == "" {
		t.Fatalf("root lifecycle identity is incomplete: %+v", root)
	}
	if root.ParentAgentID != "" || root.AgentDepth != 0 || !root.SessionResumed {
		t.Fatalf("root lifecycle hierarchy/resume = %+v", root)
	}
	if root.LifecycleEvent != "session_start" || root.LifecycleState != "active" || root.UserID != "user-1" {
		t.Fatalf("root lifecycle event/state/user = %+v", root)
	}

	child := hookLLMEventMeta(
		t.Context(),
		"codex", "session-stable", "turn-1", "gpt-5", "codex", "child-7", "worker", "explore",
		map[string]interface{}{"hook_event_name": "SubagentStart", "agent_id": "child-7"},
	)
	if child.ParentAgentID != root.AgentID || child.AgentDepth != 1 || child.LifecycleID == root.LifecycleID {
		t.Fatalf("child hierarchy = %+v, root=%+v", child, root)
	}

	gatewaylog.SetProcessRunID("gateway-run-b")
	resumed := hookLLMEventMeta(
		t.Context(),
		"codex", "session-stable", "turn-2", "gpt-5", "codex", "", "", "codex",
		map[string]interface{}{"hook_event_name": "SessionStart", "source": "resume"},
	)
	if resumed.LifecycleID != root.LifecycleID {
		t.Fatalf("lifecycle id changed across gateway restart: %q != %q", resumed.LifecycleID, root.LifecycleID)
	}
	if resumed.ExecutionID == root.ExecutionID {
		t.Fatalf("execution id did not change across gateway restart: %q", resumed.ExecutionID)
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(root): {meta: root},
	}}
	turn := hookLLMEventMeta(
		t.Context(),
		"codex", "session-stable", "turn-3", "gpt-5", "codex", "", "", "codex",
		map[string]interface{}{"hook_event_name": "Stop"},
	)
	turn = api.mergeHookSessionLifecycle(turn)
	if !turn.SessionResumed || turn.SessionSource != "resume" {
		t.Fatalf("turn did not inherit resumed session metadata: %+v", turn)
	}
}

func TestCorrelatedCanonicalLogHelpersReportEmitterFailure(t *testing.T) {
	emitter := &failingHookLifecycleEmitter{}
	meta := llmEventMeta{
		Source: "codex", SessionID: "session-emitter-failure",
		TurnID: "turn-emitter-failure", PromptID: "prompt-emitter-failure",
		ToolID: "tool-emitter-failure", ToolIDReported: true,
	}
	if promptID, persisted, err := emitLLMPromptEventV8WithEmitterStatus(
		t.Context(), emitter, meta, "prompt", nil,
	); promptID != meta.PromptID || persisted || err == nil {
		t.Fatalf("prompt emission id=%q persisted=%t err=%v", promptID, persisted, err)
	}
	if persisted, err := emitHookToolLogV8WithEmitter(
		t.Context(), emitter, meta, "call", "shell", `{}`, "", nil,
	); persisted || err == nil {
		t.Fatalf("tool emission persisted=%t err=%v", persisted, err)
	}
}

func TestHookSessionStateSnapshotExplicitAgentMissDoesNotSelectSibling(t *testing.T) {
	t.Parallel()
	root := llmEventMeta{
		Source: "codex", SessionID: "shared-session", AgentID: "agent-root",
		RootAgentID: "agent-root", RootSessionID: "shared-session",
	}
	sibling := llmEventMeta{
		Source: "codex", SessionID: "shared-session", AgentID: "agent-sibling",
		RootAgentID: "agent-root", ParentAgentID: "agent-root", RootSessionID: "shared-session", AgentDepth: 1,
	}
	rootKey := hookSessionStateKey(root)
	siblingKey := hookSessionStateKey(sibling)
	api := &APIServer{
		hookSessionStates: map[string]hookSessionState{
			rootKey:    {meta: root},
			siblingKey: {meta: sibling},
		},
		hookSessionStateOrder: []string{rootKey, siblingKey},
	}

	if got, ok := api.hookSessionStateSnapshot("codex", "shared-session", "agent-missing"); ok {
		t.Fatalf("explicit agent miss selected unrelated state: %+v", got.meta)
	}
}

func TestHookDecisionMetaReusesLifecycleExecutionAcrossStartTurnResumeAndChild(t *testing.T) {
	api := &APIServer{}
	assertCursor := func(label string, req codexHookRequest) llmEventMeta {
		t.Helper()
		api.emitCodexHookLLMEvent(t.Context(), req, nil, nil)
		snapshot, ok := api.hookLifecycleSnapshot("codex", req.SessionID, req.AgentID)
		if !ok {
			t.Fatalf("%s lifecycle snapshot missing", label)
		}
		decision, _, ok := api.hookDecisionMeta(t.Context(), agentHookRequest{
			ConnectorName: "codex",
			AgentID:       req.AgentID,
			AgentName:     payloadString(req.Payload, "agent_name"),
			AgentType:     req.AgentType,
			HookEventName: req.HookEventName,
			SessionID:     req.SessionID,
			TurnID:        req.TurnID,
			Payload:       req.Payload,
		})
		if !ok {
			t.Fatalf("%s decision meta missing", label)
		}
		if decision.ExecutionID == "" || decision.ExecutionID != snapshot.ExecutionID {
			t.Errorf("%s decision execution=%q want retained lifecycle execution=%q", label, decision.ExecutionID, snapshot.ExecutionID)
		}
		if decision.LifecycleID != snapshot.LifecycleID || decision.OperationID != snapshot.OperationID ||
			decision.Phase != snapshot.Phase || decision.Sequence != snapshot.Sequence {
			t.Errorf("%s decision cursor=%+v want retained lifecycle cursor=%+v", label, decision, snapshot)
		}
		return snapshot
	}

	const (
		rootSession = "019f4ef9-3098-7d63-8bfe-1435139f1cce"
		rootAgent   = "agent-real-shaped-root"
	)
	start := codexHookRequest{
		HookEventName: "SessionStart", SessionID: rootSession, AgentID: rootAgent, AgentType: "codex",
		Payload: map[string]interface{}{
			"root_agent_id": rootAgent, "agent_depth": 0, "source": "startup",
		},
	}
	first := assertCursor("initial session start", start)

	turn := codexHookRequest{
		HookEventName: "UserPromptSubmit", SessionID: rootSession, TurnID: "turn-real-1",
		AgentID: rootAgent, AgentType: "codex", Prompt: "continue the same execution",
		Payload: map[string]interface{}{"root_agent_id": rootAgent, "agent_depth": 0},
	}
	active := assertCursor("following turn", turn)
	if active.ExecutionID != first.ExecutionID {
		t.Fatalf("following turn execution=%q want active start execution=%q", active.ExecutionID, first.ExecutionID)
	}

	resume := start
	resume.Payload = map[string]interface{}{
		"root_agent_id": rootAgent, "agent_depth": 0, "source": "resume",
	}
	second := assertCursor("resumed session start", resume)
	if second.ExecutionID == first.ExecutionID {
		t.Fatalf("resumed session did not rotate execution %q", first.ExecutionID)
	}

	child := codexHookRequest{
		HookEventName: "SubagentStart", SessionID: "019f4ef9-child-session", TurnID: "turn-child-1",
		AgentID: "agent-real-shaped-child", AgentType: "codex",
		Payload: map[string]interface{}{
			"root_agent_id": rootAgent, "parent_agent_id": rootAgent,
			"root_session_id": rootSession, "parent_session_id": rootSession,
			"agent_depth": 1, "task": "verify execution correlation",
		},
	}
	childSnapshot := assertCursor("subagent start", child)
	if childSnapshot.ExecutionID == second.ExecutionID {
		t.Fatalf("child reused parent execution %q", second.ExecutionID)
	}
}

func TestMergeHookSessionLifecyclePreservesStoredInferredLineage(t *testing.T) {
	t.Parallel()
	stored := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "agent-root", ParentAgentID: "agent-root", LineageProvenance: "inferred",
		RootSessionID: "root-session", ParentSessionID: "root-session", AgentDepth: 1,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child",
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(stored): {meta: stored},
	}}
	incoming := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "agent-child", LineageProvenance: "inferred",
		RootSessionID: "child-session", LifecycleEvent: "tool_start",
	}

	merged := api.mergeHookSessionLifecycle(incoming)
	if merged.RootAgentID != "agent-root" || merged.ParentAgentID != "agent-root" || merged.AgentDepth != 1 {
		t.Fatalf("stored child lineage drifted on a later event: %+v", merged)
	}
	if merged.RootSessionID != "root-session" || merged.ParentSessionID != "root-session" {
		t.Fatalf("stored session lineage drifted on a later event: %+v", merged)
	}
}

func TestMergeHookSessionLifecycleTrustsLiveResolvedParentOverSelfRootPlaceholder(t *testing.T) {
	t.Parallel()
	stored := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "agent-child", LineageProvenance: "inferred",
		RootSessionID: "child-session", AgentDepth: 0,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child",
		LifecycleEvent: "tool_end", Sequence: 2,
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(stored): {meta: stored},
	}}
	incoming := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "agent-root", ParentAgentID: "agent-root", ParentAgentReported: true,
		ParentLineageResolved: true,
		LineageProvenance:     "inferred", RootSessionID: "child-session", AgentDepth: 1,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child",
		LifecycleEvent: "subagent_stop", Sequence: 3,
	}

	merged := api.mergeHookSessionLifecycle(incoming)
	if merged.RootAgentID != "agent-root" || merged.ParentAgentID != "agent-root" || merged.AgentDepth != 1 {
		t.Fatalf("live resolved parent did not replace self-root placeholder: %+v", merged)
	}
	if merged.LineageProvenance != "inferred" {
		t.Fatalf("partially inferred lineage was mislabeled reported: %+v", merged)
	}
	if !merged.ParentLineageResolved {
		t.Fatalf("live resolved parent lost its authority marker: %+v", merged)
	}
}

func TestMergeHookSessionLifecycleTrustsFullyReportedNestedLineage(t *testing.T) {
	t.Parallel()
	stored := llmEventMeta{
		Source: "codex", SessionID: "grandchild-session", AgentID: "agent-grandchild",
		RootAgentID: "agent-root-old", ParentAgentID: "agent-parent-old", LineageProvenance: "inferred",
		RootSessionID: "root-session-old", ParentSessionID: "parent-session-old", AgentDepth: 2,
		LifecycleID: "lifecycle-grandchild", ExecutionID: "execution-grandchild",
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(stored): {meta: stored},
	}}
	incoming := llmEventMeta{
		Source: "codex", SessionID: "grandchild-session", AgentID: "agent-grandchild",
		RootAgentID: "agent-root-new", ParentAgentID: "agent-parent-new", ParentAgentReported: true,
		LineageProvenance: "reported", RootSessionID: "root-session-new",
		ParentSessionID: "parent-session-new", AgentDepth: 3,
		LifecycleID: "lifecycle-grandchild", ExecutionID: "execution-grandchild",
	}

	merged := api.mergeHookSessionLifecycle(incoming)
	if merged.RootAgentID != "agent-root-new" || merged.ParentAgentID != "agent-parent-new" || merged.AgentDepth != 3 {
		t.Fatalf("fully reported nested lineage was replaced by snapshot: %+v", merged)
	}
	if merged.RootSessionID != "root-session-new" || merged.ParentSessionID != "parent-session-new" {
		t.Fatalf("fully reported nested sessions were replaced by snapshot: %+v", merged)
	}
}

func TestMergeHookSessionLifecycleTrustsExplicitParentOverUnverifiedDepthOneFallback(t *testing.T) {
	t.Parallel()
	stored := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "fallback-root", ParentAgentID: "fallback-root", LineageProvenance: "inferred",
		RootSessionID: "child-session", ParentSessionID: "child-session", AgentDepth: 1,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child",
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(stored): {meta: stored},
	}}
	incoming := llmEventMeta{
		Source: "codex", SessionID: "child-session", AgentID: "agent-child",
		RootAgentID: "reported-parent", ParentAgentID: "reported-parent", ParentAgentReported: true,
		ParentLineageResolved: true, LineageProvenance: "inferred",
		RootSessionID: "reported-session", ParentSessionID: "reported-session", AgentDepth: 1,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child",
	}

	merged := api.mergeHookSessionLifecycle(incoming)
	if merged.RootAgentID != incoming.RootAgentID || merged.ParentAgentID != incoming.ParentAgentID ||
		merged.RootSessionID != incoming.RootSessionID || merged.ParentSessionID != incoming.ParentSessionID ||
		merged.AgentDepth != incoming.AgentDepth {
		t.Fatalf("unverified fallback outranked explicit parent: %+v", merged)
	}
}

func TestMergeHookSessionLifecyclePreservesNestedRootForUnresolvedParentOnlyEvent(t *testing.T) {
	t.Parallel()
	stored := llmEventMeta{
		Source: "codex", SessionID: "grandchild-session", AgentID: "agent-grandchild",
		RootAgentID: "agent-root", ParentAgentID: "agent-parent-old", LineageProvenance: "inferred",
		ParentLineageResolved: true,
		RootSessionID:         "root-session", ParentSessionID: "parent-session", AgentDepth: 2,
		LifecycleID: "lifecycle-grandchild", ExecutionID: "execution-grandchild",
	}
	api := &APIServer{hookSessionStates: map[string]hookSessionState{
		hookSessionStateKey(stored): {meta: stored},
	}}
	incoming := llmEventMeta{
		Source: "codex", SessionID: "grandchild-session", AgentID: "agent-grandchild",
		RootAgentID: "agent-parent-new", ParentAgentID: "agent-parent-new", ParentAgentReported: true,
		LineageProvenance: "inferred", RootSessionID: "grandchild-session", AgentDepth: 1,
		LifecycleID: "lifecycle-grandchild", ExecutionID: "execution-grandchild",
		LifecycleEvent: "tool_end",
	}

	merged := api.mergeHookSessionLifecycle(incoming)
	if merged.RootAgentID != "agent-root" || merged.AgentDepth != 2 {
		t.Fatalf("unresolved parent-only event replaced canonical root/depth: %+v", merged)
	}
	if merged.ParentAgentID != "agent-parent-new" {
		t.Fatalf("explicit parent was not overlaid on canonical lineage: %+v", merged)
	}
	if merged.RootSessionID != "root-session" || merged.ParentSessionID != "parent-session" {
		t.Fatalf("unresolved parent-only event replaced canonical sessions: %+v", merged)
	}
}

func TestRememberHookSessionStateDoesNotCorruptExistingParentFromChildFallback(t *testing.T) {
	t.Parallel()
	api := &APIServer{}
	root := llmEventMeta{
		Source: "codex", SessionID: "shared-session", AgentID: "agent-root",
		RootAgentID: "agent-root", LineageProvenance: "inferred", RootSessionID: "shared-session",
		LifecycleID: "lifecycle-root", ExecutionID: "execution-root", LifecycleEvent: "session_start",
	}
	api.rememberHookSessionState(context.Background(), root)
	childWithBadFallback := llmEventMeta{
		Source: "codex", SessionID: "shared-session", AgentID: "agent-child",
		RootAgentID: "agent-child", ParentAgentID: "agent-root", LineageProvenance: "inferred",
		RootSessionID: "shared-session", AgentDepth: 1,
		LifecycleID: "lifecycle-child", ExecutionID: "execution-child", LifecycleEvent: "subagent_start",
	}
	api.rememberHookSessionState(context.Background(), childWithBadFallback)

	stored, ok := api.hookSessionStateSnapshot("codex", "shared-session", "agent-root")
	if !ok {
		t.Fatal("root state was lost")
	}
	if stored.meta.RootAgentID != "agent-root" || stored.meta.ParentAgentID != "" || stored.meta.AgentDepth != 0 {
		t.Fatalf("child fallback corrupted the existing root: %+v", stored.meta)
	}
}

func TestNormalizeAgentHookRequestLabelsLifecycleEvents(t *testing.T) {
	for _, tc := range []struct {
		event string
		want  string
	}{
		{event: "SubagentStart", want: "subagent"},
		{event: "SubagentStop", want: "subagent"},
		{event: "session.created", want: "session"},
		{event: "session.updated", want: "session"},
		{event: "session.status", want: "session"},
		{event: "session.idle", want: "session"},
		{event: "session.compacted", want: "session"},
		{event: "session.error", want: "session"},
		{event: "session.deleted", want: "session"},
	} {
		t.Run(tc.event, func(t *testing.T) {
			req := normalizeAgentHookRequest("opencode", map[string]interface{}{
				"hook_event_name": tc.event,
				"session_id":      "session-1",
			})
			if req.ToolName != tc.want {
				t.Fatalf("ToolName=%q want %q", req.ToolName, tc.want)
			}
		})
	}
}

func TestStampEventCorrelationBackfillsStableLifecycleIDsIndependently(t *testing.T) {
	gatewaylog.SetProcessRunID("run-1")
	t.Cleanup(func() { gatewaylog.SetProcessRunID("") })
	first := gatewaylog.Event{SessionID: "session-1", AgentID: "agent-1", Connector: "codex", AgentType: "codex"}
	stampEventCorrelation(&first, context.Background())
	if first.AgentLifecycleID == "" || first.AgentExecutionID == "" {
		t.Fatalf("missing derived IDs: %+v", first)
	}
	second := gatewaylog.Event{
		SessionID: "session-1", AgentID: "agent-1", Connector: "codex", AgentType: "subagent",
		AgentLifecycleID: first.AgentLifecycleID,
	}
	stampEventCorrelation(&second, context.Background())
	if second.AgentLifecycleID != first.AgentLifecycleID || second.AgentExecutionID != first.AgentExecutionID {
		t.Fatalf("inconsistent derived IDs: first=%+v second=%+v", first, second)
	}
}

func TestHookExecutionRotatesWithinGatewayProcess(t *testing.T) {
	gatewaylog.SetProcessRunID("gateway-run-stable")
	t.Cleanup(func() { gatewaylog.SetProcessRunID("") })
	api := &APIServer{}
	base := hookLLMEventMeta(
		t.Context(),
		"codex", "session-resumed", "", "gpt-5", "codex", "", "", "codex",
		map[string]interface{}{"hook_event_name": "SessionStart", "source": "resume"},
	)
	first := api.beginHookExecution(base)
	second := api.beginHookExecution(base)
	if first.LifecycleID != second.LifecycleID {
		t.Fatalf("stable lifecycle changed: %q != %q", first.LifecycleID, second.LifecycleID)
	}
	if first.ExecutionID == second.ExecutionID {
		t.Fatalf("resume attempts reused execution id %q", first.ExecutionID)
	}
}

func TestHookPhaseSequenceIsOrderedAndDirected(t *testing.T) {
	t.Parallel()
	api := &APIServer{}
	base := llmEventMeta{
		Source: "codex", SessionID: "phase-session", AgentID: "phase-agent",
		LifecycleID: "phase-lifecycle", ExecutionID: "phase-execution",
	}
	planning := base
	planning.LifecycleEvent = "turn_start"
	planning.LifecycleState = "active"
	planning.Phase = "planning"
	planning = api.enrichHookPhase(planning)
	// First phase has no predecessor: PreviousPhase must be empty so the
	// gateway-event schema serializes agent_previous_phase as null (the enum
	// rejects the "unknown" sentinel, which would drop the event).
	if planning.Sequence != 1 || planning.PreviousPhase != "" {
		t.Fatalf("first phase = %+v", planning)
	}
	tool := base
	tool.LifecycleEvent = "tool_start"
	tool.LifecycleState = "active"
	tool.Phase = "tool"
	tool = api.enrichHookPhase(tool)
	if tool.Sequence != 2 || tool.PreviousPhase != "planning" || tool.OperationID == "" {
		t.Fatalf("second phase = %+v", tool)
	}
	responding := base
	responding.LifecycleEvent = "turn_end"
	responding.LifecycleState = "completed"
	responding.Phase = "responding"
	responding = api.enrichHookPhase(responding)
	if responding.Sequence != 3 || responding.PreviousPhase != "tool" {
		t.Fatalf("third phase = %+v", responding)
	}
}

func TestHookPhaseSequenceSurvivesCanonicalCachePressure(t *testing.T) {
	api := &APIServer{}
	base := llmEventMeta{
		Source: "codex", SessionID: "long-session", AgentID: "long-agent",
		LifecycleID: "long-lifecycle", ExecutionID: "long-execution",
		LifecycleEvent: "turn_start", LifecycleState: "active", Phase: "planning",
	}
	var last llmEventMeta
	for i := 0; i < hookPromptCacheMaxEntries+2; i++ {
		meta := base
		meta.LifecycleDedupe = "transition-" + strconv.Itoa(i)
		if i%2 == 1 {
			meta.Phase = "model"
		}
		var record bool
		last, record = api.prepareHookLifecycleTransition(meta)
		if !record {
			t.Fatalf("unique transition %d was treated as replay", i)
		}
	}
	if want := int64(hookPromptCacheMaxEntries + 2); last.Sequence != want {
		t.Fatalf("sequence after cache pressure=%d want=%d", last.Sequence, want)
	}
	if len(api.hookPhaseStates) > hookPromptCacheMaxEntries || len(api.hookPhaseStateOrder) > hookPromptCacheMaxEntries {
		t.Fatalf("phase cache exceeded bound: states=%d order=%d", len(api.hookPhaseStates), len(api.hookPhaseStateOrder))
	}
}

func TestHookOperationIDPairsToolStartAndEndWithoutCollapsingTurn(t *testing.T) {
	t.Parallel()
	base := llmEventMeta{
		Source: "codex", SessionID: "operation-session", AgentID: "operation-agent",
		TurnID: "shared-turn", ToolName: "Bash",
	}
	firstStart := base
	firstStart.ToolID = "tool-call-1"
	firstStart = applyHookEventMeta(firstStart, "PreToolUse", map[string]interface{}{})
	firstEnd := base
	firstEnd.ToolID = "tool-call-1"
	firstEnd = applyHookEventMeta(firstEnd, "PostToolUse", map[string]interface{}{})
	secondStart := base
	secondStart.ToolID = "tool-call-2"
	secondStart = applyHookEventMeta(secondStart, "PreToolUse", map[string]interface{}{})
	if firstStart.OperationID == "" || firstStart.OperationID != firstEnd.OperationID {
		t.Fatalf("tool pair operation IDs differ: start=%q end=%q", firstStart.OperationID, firstEnd.OperationID)
	}
	if firstStart.OperationID == secondStart.OperationID {
		t.Fatalf("distinct tool calls in one turn collapsed to %q", firstStart.OperationID)
	}
}

func TestHermesNestedSubagentIdentityNormalizesChildSession(t *testing.T) {
	payload := map[string]interface{}{
		"hook_event_name": "subagent_start",
		"session_id":      "parent-hermes-session",
		"extra": map[string]interface{}{
			"parent_session_id": "parent-hermes-session",
			"child_session_id":  "child-hermes-session",
			"child_subagent_id": "child-hermes-id",
			"child_role":        "leaf",
		},
	}
	req := normalizeAgentHookRequest("hermes", payload)
	if req.SessionID != "child-hermes-session" || req.AgentID != "child-hermes-id" || req.AgentName != "leaf" {
		t.Fatalf("normalized child identity=%+v", req)
	}
	meta := applyHookEventMeta(
		hookLLMEventMeta(t.Context(), "hermes", req.SessionID, req.TurnID, "", "hermes", req.AgentID, req.AgentName, req.AgentType, req.Payload),
		req.HookEventName, req.Payload,
	)
	if meta.ParentSessionID != "parent-hermes-session" || meta.ParentAgentID == "" || meta.AgentDepth != 1 {
		t.Fatalf("normalized child hierarchy=%+v", meta)
	}
}

func TestAllHookConnectorsNormalizeStableLifecycle(t *testing.T) {
	tests := []struct {
		connector string
		start     string
		end       string
		startWant string
		endWant   string
	}{
		{"codex", "SessionStart", "Stop", "session_start", "turn_end"},
		{"claudecode", "SessionStart", "SessionEnd", "session_start", "session_end"},
		{"hermes", "on_session_start", "on_session_end", "session_start", "session_end"},
		{"cursor", "sessionStart", "sessionEnd", "session_start", "session_end"},
		{"copilot", "sessionStart", "sessionEnd", "session_start", "session_end"},
		{"antigravity", "PreInvocation", "Stop", "turn_start", "turn_end"},
		{"opencode", "session.created", "session.deleted", "session_start", "session_end"},
	}
	for _, tt := range tests {
		t.Run(tt.connector, func(t *testing.T) {
			base := llmEventMeta{
				Source: tt.connector, SessionID: "stable-session",
				AgentID: stableLLMEventID("agent", tt.connector, "stable-session", "root"),
			}
			base.LifecycleID = stableLLMEventID("lifecycle", tt.connector, base.SessionID, base.AgentID)
			start := applyHookEventMeta(base, tt.start, map[string]interface{}{})
			end := applyHookEventMeta(base, tt.end, map[string]interface{}{})
			if start.LifecycleEvent != tt.startWant || end.LifecycleEvent != tt.endWant {
				t.Fatalf("events start=%q end=%q", start.LifecycleEvent, end.LifecycleEvent)
			}
			if start.LifecycleID != end.LifecycleID {
				t.Fatalf("lifecycle changed: %q != %q", start.LifecycleID, end.LifecycleID)
			}
		})
	}
}

func TestExplicitSubagentConnectorsKeepStableChildIdentity(t *testing.T) {
	for _, connector := range []string{"codex", "claudecode", "cursor", "copilot", "hermes"} {
		t.Run(connector, func(t *testing.T) {
			startPayload := map[string]interface{}{
				"hook_event_name": "SubagentStart",
				"session_id":      "parent-session",
				"agent_name":      "researcher",
			}
			if connector == "hermes" {
				startPayload["hook_event_name"] = "subagent_start"
				startPayload["extra"] = map[string]interface{}{
					"child_subagent_id": "native-child", "child_role": "researcher",
				}
			} else {
				startPayload["agent_id"] = "native-child"
			}
			startReq := normalizeAgentHookRequest(connector, startPayload)
			start := applyHookEventMeta(
				hookLLMEventMeta(t.Context(), connector, startReq.SessionID, "", "", connector, startReq.AgentID, startReq.AgentName, startReq.AgentType, startReq.Payload),
				startReq.HookEventName, startReq.Payload,
			)
			stopPayload := map[string]interface{}{}
			for key, value := range startPayload {
				stopPayload[key] = value
			}
			if connector == "hermes" {
				stopPayload["hook_event_name"] = "subagent_stop"
			} else {
				stopPayload["hook_event_name"] = "SubagentStop"
			}
			stopReq := normalizeAgentHookRequest(connector, stopPayload)
			stop := applyHookEventMeta(
				hookLLMEventMeta(t.Context(), connector, stopReq.SessionID, "", "", connector, stopReq.AgentID, stopReq.AgentName, stopReq.AgentType, stopReq.Payload),
				stopReq.HookEventName, stopReq.Payload,
			)
			if start.AgentID != stop.AgentID || start.LifecycleID != stop.LifecycleID ||
				start.ParentAgentID == "" || stop.ParentAgentID == "" {
				t.Fatalf("child lifecycle start=%+v stop=%+v", start, stop)
			}
		})
	}
}

// TestHookLLMEventMetaLocalUserFallbackRespectsManagedMode pins the boundary
// that keeps a managed endpoint's telemetry attributable.
//
// Under an unmanaged install the gateway runs as the person using it, so its
// own OS identity is the right answer for a hook that reported none. Under a
// managed install it runs as a service account, and reporting that account
// would attribute every event on a multi-user endpoint to one principal that
// never touched an agent.
func TestHookLLMEventMetaLocalUserFallbackRespectsManagedMode(t *testing.T) {
	current, err := osuser.Current()
	if err != nil || current == nil {
		t.Skipf("os/user current unavailable: %v", err)
	}
	restore := ManagedEnterpriseActive()
	t.Cleanup(func() { SetManagedEnterpriseActive(restore) })

	SetManagedEnterpriseActive(false)
	unmanaged := hookLLMEventMeta(t.Context(), "codex", "sess", "turn", "gpt-5.5", "openai", "", "codex", "ide", map[string]interface{}{})
	if unmanaged.UserID == "" && unmanaged.UserName == "" {
		t.Fatalf("expected local user fallback when unmanaged, got user_id=%q user_name=%q", unmanaged.UserID, unmanaged.UserName)
	}

	SetManagedEnterpriseActive(true)
	m := hookLLMEventMeta(t.Context(), "codex", "sess", "turn", "gpt-5.5", "openai", "", "codex", "ide", map[string]interface{}{})
	if m.UserID != "" || m.UserName != "" {
		t.Fatalf("managed install attributed a hook to the service account: user_id=%q user_name=%q", m.UserID, m.UserName)
	}
}

// TestHookUserEmailRequiresTheCollectionGate pins that the address is opt-in.
//
// It identifies a person across every system they use, unlike the uid or SID
// it rides alongside, and it reaches AI Defense as plaintext. A deployment
// that has not decided to collect it must emit records without it rather than
// rely on nobody looking at the field.
func TestHookUserEmailRequiresTheCollectionGate(t *testing.T) {
	payload := map[string]interface{}{"user_email": "carol@example.com"}

	withUserEmailCollection(t, false)
	if got := hookUserEmail("cursor", payload); got != "" {
		t.Fatalf("email collected with the gate off: %q", got)
	}

	withUserEmailCollection(t, true)
	if got := hookUserEmail("cursor", payload); got != "carol@example.com" {
		t.Fatalf("gate on: hookUserEmail = %q, want carol@example.com", got)
	}
}

// TestHookUserEmailComesOnlyFromTheEvent pins that a hook event cannot cause a
// profile read.
//
// codex and claudecode keep the address in a file under the user's profile,
// and the only profile this path could name is the one derived from the user
// id in the request — a value no local caller is authenticated to claim. So
// these connectors report no address here even with the gate on and even when
// the payload offers one; theirs is attributed by the inventory pass instead.
func TestHookUserEmailComesOnlyFromTheEvent(t *testing.T) {
	withUserEmailCollection(t, true)
	payload := map[string]interface{}{"user_email": "carol@example.com"}

	for _, connector := range []string{"codex", "claudecode"} {
		if got := hookUserEmail(connector, payload); got != "" {
			t.Errorf("%s resolved an address on the hook path: %q", connector, got)
		}
	}
	if got := hookUserEmail("cursor", payload); got != "carol@example.com" {
		t.Errorf("cursor lost its payload-reported address: %q", got)
	}
}

func TestHookUserEmailIsPseudonymized(t *testing.T) {
	userID, userName := userFieldsFromHookPayload(map[string]interface{}{"user_email": "Alice@Example.COM"})
	if userID == "" || strings.Contains(strings.ToLower(userID), "alice@example.com") {
		t.Fatalf("user email was not pseudonymized: %q", userID)
	}
	if strings.Contains(strings.ToLower(userName), "alice@example.com") {
		t.Fatalf("user name leaked email: %q", userName)
	}
}

// TestResolveHookUserIdentityPrefersHookReportedIdentity pins the precedence
// that makes per-user attribution trustworthy: the hook runs as the real user,
// while the payload it forwards is agent-controlled.
func TestResolveHookUserIdentityPrefersHookReportedIdentity(t *testing.T) {
	restore := ManagedEnterpriseActive()
	t.Cleanup(func() { SetManagedEnterpriseActive(restore) })
	SetManagedEnterpriseActive(true)

	ctx := ContextWithAgentIdentity(t.Context(), AgentIdentity{
		UserID: "501", UserIDKind: useridentity.KindPOSIXUID, UserName: "real",
	})
	user := resolveHookUser(ctx, map[string]interface{}{"user_id": "S-1-5-21-1-2-3-1001", "user_name": "claimed"})
	if user.ID != "501" || user.Name != "real" {
		t.Fatalf("payload overrode the hook-reported identity: %+v", user)
	}
	if user.IDKind != useridentity.KindPOSIXUID {
		t.Fatalf("uid was not classified as a posix uid: %q", user.IDKind)
	}

	// An identifier the gateway cannot place must not be labelled, or a
	// consumer would join an arbitrary string as though it were a uid.
	opaque := resolveHookUser(t.Context(), map[string]interface{}{"user_id": "alice"})
	if opaque.IDKind != "" {
		t.Fatalf("opaque identifier was labelled %q", opaque.IDKind)
	}

	// Numeric application identifiers remain unclassified: shape alone cannot
	// distinguish tenant "1001" from endpoint uid 1001.
	untrustedNumeric := resolveHookUser(t.Context(), map[string]interface{}{"user_id": "1001"})
	if untrustedNumeric.IDKind != "" {
		t.Fatalf("untrusted numeric identifier was labelled %q", untrustedNumeric.IDKind)
	}
}

func TestResolveHTTPUserIdentityKeepsSourcesPairedAndClassifiesOnlyTransportIdentity(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/chat/completions", nil)
	req.Header.Set("X-User-Id", "1001")
	user := resolveHTTPUserIdentity(req, []byte(`{"user_name":"body-user"}`))
	if user.ID != "1001" || user.Name != "" || user.IDKind != "" {
		t.Fatalf("generic header identity was mixed or classified: %+v", user)
	}

	req = httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/codex/notify", nil)
	req.Header.Set(llmEventUserIDHeader, "501")
	req.Header.Set(llmEventUserNameHeader, "operator")
	user = resolveHTTPUserIdentity(req, nil)
	if user.ID != "501" || user.Name != "operator" || user.IDKind != useridentity.KindPOSIXUID {
		t.Fatalf("trusted transport identity was not preserved: %+v", user)
	}
}

func TestHookToolDestinationApp(t *testing.T) {
	cases := []struct {
		name       string
		serverName string
		toolName   string
		want       string
	}{
		{name: "explicit server", serverName: "github", toolName: "Bash", want: "mcp:github"},
		{name: "mcp tool name", toolName: "mcp__filesystem__read_file", want: "mcp:filesystem"},
		{name: "builtin tool", toolName: "apply_patch", want: "builtin"},
		{name: "empty tool", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hookToolDestinationApp(tc.serverName, tc.toolName); got != tc.want {
				t.Fatalf("hookToolDestinationApp(%q, %q) = %q, want %q", tc.serverName, tc.toolName, got, tc.want)
			}
		})
	}
}

func TestHookLifecycleTransitionDedupeCollapsesEquivalentTurnAndToolEvents(t *testing.T) {
	api := &APIServer{}

	turn := llmEventMeta{
		Source: "codex", SessionID: "session-1", TurnID: "turn-1", AgentID: "Agent/One",
		LifecycleID: "lifecycle-1", LifecycleEvent: "turn_end",
	}
	turn.LifecycleDedupe = hookLifecycleDedupeKey(turn, map[string]interface{}{"response_id": "response-1"})
	if !api.shouldRecordHookLifecycleTransition(turn) {
		t.Fatal("first turn_end transition was dropped")
	}
	afterModel := turn
	afterModel.LifecycleDedupe = hookLifecycleDedupeKey(afterModel, map[string]interface{}{"response_id": "response-1"})
	if api.shouldRecordHookLifecycleTransition(afterModel) {
		t.Fatal("duplicate model/stop transition was counted twice")
	}

	tool := llmEventMeta{
		Source: "codex", SessionID: "session-1", AgentID: "Agent/One",
		LifecycleID: "lifecycle-1", LifecycleEvent: "tool_start",
	}
	tool.LifecycleDedupe = hookLifecycleDedupeKey(tool, map[string]interface{}{"tool_call_id": "call-1"})
	if !api.shouldRecordHookLifecycleTransition(tool) {
		t.Fatal("first tool_start transition was dropped")
	}
	permission := tool
	permission.LifecycleDedupe = hookLifecycleDedupeKey(permission, map[string]interface{}{"tool_call_id": "call-1"})
	if api.shouldRecordHookLifecycleTransition(permission) {
		t.Fatal("duplicate permission/pre-tool transition was counted twice")
	}
}

func TestNormalizeHookReportedCostAccumulatesIncrementalPerCallCost(t *testing.T) {
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "codex", SessionID: "session-1", AgentID: "agent-1", LifecycleID: "lifecycle-1",
		ReportedCost: true, ReportedCostUSD: 0.25,
	}
	first := api.normalizeHookReportedCost(meta)
	if first.ReportedCostUSD != 0.25 || !first.ReportedCostSum {
		t.Fatalf("first incremental cost = %+v, want cumulative 0.25", first)
	}
	meta.ReportedCostUSD = 0.50
	second := api.normalizeHookReportedCost(meta)
	if second.ReportedCostUSD != 0.75 || !second.ReportedCostSum {
		t.Fatalf("second incremental cost = %+v, want cumulative 0.75", second)
	}
	cumulative := meta
	cumulative.ReportedCostUSD = 1.25
	cumulative.ReportedCostSum = true
	if got := api.normalizeHookReportedCost(cumulative); got.ReportedCostUSD != 1.25 {
		t.Fatalf("cumulative reported cost changed: %+v", got)
	}
}

func TestHookLLMSpanPromptCacheIsBoundedAndCorrelatesOverlappingTurns(t *testing.T) {
	api := &APIServer{}
	for i := 0; i < hookPromptCacheMaxEntries+10; i++ {
		api.rememberHookLLMSpanPrompt(t.Context(), llmEventMeta{
			Source: "codex", SessionID: "session-" + strconv.Itoa(i), TurnID: "turn",
			PromptID: "prompt-" + strconv.Itoa(i),
		}, "prompt")
	}
	if got := len(api.hookLLMSpanPrompts); got > hookPromptCacheMaxEntries {
		t.Fatalf("prompt cache size=%d exceeds %d", got, hookPromptCacheMaxEntries)
	}
	if got := len(api.hookLLMSpanPromptOrder); got > hookPromptCacheMaxEntries {
		t.Fatalf("prompt cache order size=%d exceeds %d", got, hookPromptCacheMaxEntries)
	}

	overlap := &APIServer{}
	turn1 := llmEventMeta{Source: "codex", SessionID: "shared", TurnID: "1", PromptID: "p1"}
	turn2 := llmEventMeta{Source: "codex", SessionID: "shared", TurnID: "2", PromptID: "p2"}
	overlap.rememberHookLLMSpanPrompt(t.Context(), turn1, "first")
	overlap.rememberHookLLMSpanPrompt(t.Context(), turn2, "second")
	first := overlap.takeHookLLMSpanPrompt(t.Context(), turn1)
	if first.content != "first" {
		t.Fatalf("first turn snapshot=%+v", first)
	}
	second := overlap.takeHookLLMSpanPrompt(t.Context(), turn2)
	if second.content != "second" {
		t.Fatalf("second turn snapshot=%+v", second)
	}
}

func TestHookLLMSpanPromptFallbackDoesNotConsumeDifferentKnownTurn(t *testing.T) {
	api := &APIServer{}
	turn2 := llmEventMeta{Source: "codex", SessionID: "shared", TurnID: "2", PromptID: "p2"}
	api.rememberHookLLMSpanPrompt(t.Context(), turn2, "second")

	turn1 := llmEventMeta{Source: "codex", SessionID: "shared", TurnID: "1", PromptID: "p1"}
	if snapshot := api.takeHookLLMSpanPrompt(t.Context(), turn1); snapshot.content != "" {
		t.Fatalf("different-turn fallback snapshot=%+v, want empty snapshot", snapshot)
	}
	if snapshot := api.takeHookLLMSpanPrompt(t.Context(), turn2); snapshot.content != "second" {
		t.Fatalf("matching turn snapshot=%+v, want retained prompt", snapshot)
	}
}

func TestHookLLMSpanPromptMatchingEvidence(t *testing.T) {
	t.Run("request identity disambiguates the same turn", func(t *testing.T) {
		api := &APIServer{}
		first := llmEventMeta{Source: "cursor", SessionID: "s", TurnID: "turn", PromptModelRequestID: "model-1"}
		second := first
		second.PromptModelRequestID = "model-2"
		api.rememberHookLLMSpanPrompt(t.Context(), first, "first")
		api.rememberHookLLMSpanPrompt(t.Context(), second, "second")
		ambiguous := first
		ambiguous.PromptModelRequestID = ""
		if got := api.takeHookLLMSpanPrompt(t.Context(), ambiguous).content; got != "" {
			t.Fatalf("turn alone must not select one of two prompts: %q", got)
		}
		if got := api.takeHookLLMSpanPrompt(t.Context(), second).content; got != "second" {
			t.Fatalf("second model request matched %q", got)
		}
		if got := api.takeHookLLMSpanPrompt(t.Context(), first).content; got != "first" {
			t.Fatalf("first model request matched %q", got)
		}
	})
	t.Run("reused HTTP request ID does not override the turn", func(t *testing.T) {
		api := &APIServer{}
		first := llmEventMeta{Source: "codex", SessionID: "s", RequestID: "reused", TurnID: "turn-1"}
		second := first
		second.TurnID = "turn-2"
		api.rememberHookLLMSpanPrompt(t.Context(), first, "first")
		api.rememberHookLLMSpanPrompt(t.Context(), second, "second")
		if got := api.takeHookLLMSpanPrompt(t.Context(), second).content; got != "second" {
			t.Fatalf("second turn matched %q", got)
		}
		if got := api.takeHookLLMSpanPrompt(t.Context(), first).content; got != "first" {
			t.Fatalf("first turn matched %q", got)
		}
	})
	t.Run("block matches its own hook delivery", func(t *testing.T) {
		api := &APIServer{}
		blocked := llmEventMeta{
			Source: "claudecode", SessionID: "s", RequestID: "reused", PromptID: "repeated-prompt",
			TraceEventID: "blocked-delivery",
		}
		queued := blocked
		queued.TraceEventID = "queued-delivery"
		api.rememberHookLLMSpanPrompt(t.Context(), queued, "queued")
		api.rememberHookLLMSpanPrompt(t.Context(), blocked, "blocked")
		if got := api.takeHookLLMSpanPrompt(t.Context(), blocked).content; got != "blocked" {
			t.Fatalf("local block matched %q", got)
		}
		if got := api.takeHookLLMSpanPrompt(t.Context(), queued).content; got != "queued" {
			t.Fatalf("queue lost the separate input: %q", got)
		}
	})
	t.Run("overflow cannot create a false singleton", func(t *testing.T) {
		api := &APIServer{}
		meta := llmEventMeta{Source: "claudecode", SessionID: "s"}
		api.rememberHookLLMSpanPrompt(t.Context(), meta, strings.Repeat("a", hookLLMSpanMaxContentBytes))
		api.rememberHookLLMSpanPrompt(t.Context(), meta, "input omitted from cache because of its byte budget")
		if got := api.takeHookLLMSpanPrompt(t.Context(), meta).content; got != "" {
			t.Fatalf("overflowed queue chose an unproven match (%d bytes)", len(got))
		}
		if got := api.takeHookLLMSpanPrompt(t.Context(), meta).content; got != "" {
			t.Fatalf("delayed completion after overflow chose %q", got)
		}
		api.rememberHookLLMSpanPrompt(t.Context(), meta, "next")
		if got := api.takeHookLLMSpanPrompt(t.Context(), meta).content; got != "next" {
			t.Fatalf("overflowed window prevented the next sequential match: %q", got)
		}
	})
	t.Run("reported turns retire discarded completion debt", func(t *testing.T) {
		api := &APIServer{}
		retained := llmEventMeta{Source: "codex", SessionID: "s", TurnID: "retained"}
		omitted := llmEventMeta{Source: "codex", SessionID: "s", TurnID: "omitted"}
		api.rememberHookLLMSpanPrompt(t.Context(), retained, strings.Repeat("a", hookLLMSpanMaxContentBytes))
		api.rememberHookLLMSpanPrompt(t.Context(), omitted, "omitted by byte budget")

		if got := api.takeHookLLMSpanPrompt(t.Context(), omitted).content; got != "" {
			t.Fatalf("omitted turn matched %q", got)
		}
		unrelated := llmEventMeta{Source: "codex", SessionID: "s", TurnID: "unrelated"}
		api.takeHookLLMSpanPrompt(t.Context(), unrelated)
		scope := hookLLMPromptScope(t.Context(), retained)
		if debt := api.hookLLMSpanPrompts[scope].unmatchedStops; debt != 1 {
			t.Fatalf("unrelated delayed Stop changed completion debt to %d", debt)
		}
		api.takeHookLLMSpanPrompt(t.Context(), retained)

		next := llmEventMeta{Source: "codex", SessionID: "s"}
		api.rememberHookLLMSpanPrompt(t.Context(), next, "recovered singleton")
		if got := api.takeHookLLMSpanPrompt(t.Context(), next).content; got != "recovered singleton" {
			t.Fatalf("reported turns did not restore singleton fallback: %q", got)
		}
	})
	t.Run("verified callers with the same session remain isolated", func(t *testing.T) {
		api := &APIServer{}
		meta := llmEventMeta{Source: "claudecode", SessionID: "s"}
		first := context.WithValue(t.Context(), managedHookPeerContextKey{}, managedHookPeer{UID: 1001})
		second := context.WithValue(t.Context(), managedHookPeerContextKey{}, managedHookPeer{UID: 1002})
		api.rememberHookLLMSpanPrompt(first, meta, "first caller")
		api.rememberHookLLMSpanPrompt(second, meta, "second caller")
		if got := api.takeHookLLMSpanPrompt(second, meta).content; got != "second caller" {
			t.Fatalf("second caller matched %q", got)
		}
		if got := api.takeHookLLMSpanPrompt(first, meta).content; got != "first caller" {
			t.Fatalf("first caller matched %q", got)
		}
	})
}

func TestClaudePromptExpansionSharesOnePendingCompletion(t *testing.T) {
	api := &APIServer{}
	meta := llmEventMeta{Source: "claudecode", SessionID: "slash-command"}
	api.rememberHookLLMSpanPromptEvent(t.Context(), meta, "/review", "UserPromptSubmit")
	api.rememberHookLLMSpanPromptEvent(t.Context(), meta, "expanded review instructions", "UserPromptExpansion")
	if got := api.takeHookLLMSpanPrompt(t.Context(), meta).content; got != "/review" {
		t.Fatalf("slash-command completion matched %q, want the submitted prompt", got)
	}

	api.rememberHookLLMSpanPromptEvent(t.Context(), meta, "same text", "UserPromptSubmit")
	api.rememberHookLLMSpanPromptEvent(t.Context(), meta, "same text", "UserPromptSubmit")
	if got := api.takeHookLLMSpanPrompt(t.Context(), meta).content; got != "" {
		t.Fatalf("independent identical prompts were collapsed into %q", got)
	}
}

func TestClaudePromptExpansionDeliveryIdentityAliasesLogicalPrompt(t *testing.T) {
	api := &APIServer{}
	ctx := t.Context()
	first := llmEventMeta{
		Source: "claudecode", SessionID: "overlapping-slash-commands",
		TraceEventID: "delivery-first", PromptID: "prompt-first",
	}
	second := llmEventMeta{
		Source: "claudecode", SessionID: "overlapping-slash-commands",
		TraceEventID: "delivery-second", PromptID: "prompt-second",
	}
	expansion := llmEventMeta{
		Source: "claudecode", SessionID: "overlapping-slash-commands",
		TraceEventID: "delivery-expansion", PromptID: "prompt-expansion",
	}

	api.rememberHookLLMSpanPromptEvent(ctx, first, "/first", "UserPromptSubmit")
	api.rememberHookLLMSpanPromptEvent(ctx, second, "/second", "UserPromptSubmit")
	api.rememberHookLLMSpanPromptEvent(ctx, expansion, "expanded second prompt", "UserPromptExpansion")

	if got := api.takeHookLLMSpanPrompt(ctx, expansion).content; got != "/second" {
		t.Fatalf("expansion delivery matched %q, want its submitted logical prompt", got)
	}
	if got := api.takeHookLLMSpanPrompt(ctx, first).content; got != "/first" {
		t.Fatalf("first delivery matched %q after expansion, want its independent prompt", got)
	}
}

func TestClaudePromptExpansionDoesNotAliasOmittedSubmission(t *testing.T) {
	tests := []struct {
		name          string
		retainedCount int
		fill          func(*APIServer, context.Context, llmEventMeta)
	}{
		{
			name:          "byte budget",
			retainedCount: 1,
			fill: func(api *APIServer, ctx context.Context, meta llmEventMeta) {
				api.rememberHookLLMSpanPromptEvent(ctx, meta, strings.Repeat("a", hookLLMSpanMaxContentBytes), "UserPromptSubmit")
			},
		},
		{
			name:          "prompt count",
			retainedCount: maxPendingHookPrompts,
			fill: func(api *APIServer, ctx context.Context, meta llmEventMeta) {
				for i := 0; i < maxPendingHookPrompts; i++ {
					retained := meta
					retained.TraceEventID = "retained-delivery-" + strconv.Itoa(i)
					retained.PromptID = "retained-prompt-" + strconv.Itoa(i)
					api.rememberHookLLMSpanPromptEvent(ctx, retained, "retained", "UserPromptSubmit")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &APIServer{}
			ctx := t.Context()
			base := llmEventMeta{Source: "claudecode", SessionID: "omitted-slash-command"}
			tt.fill(api, ctx, base)

			omitted := base
			omitted.TraceEventID = "omitted-delivery"
			omitted.PromptID = "omitted-prompt"
			api.rememberHookLLMSpanPromptEvent(ctx, omitted, "/omitted", "UserPromptSubmit")

			expansion := base
			expansion.TraceEventID = "omitted-expansion-delivery"
			expansion.PromptID = "omitted-expansion-prompt"
			api.rememberHookLLMSpanPromptEvent(ctx, expansion, "expanded omitted prompt", "UserPromptExpansion")

			if got := api.takeHookLLMSpanPrompt(ctx, expansion).content; got != "" {
				t.Fatalf("omitted expansion matched the previous retained prompt: %q", got)
			}
			for i := 0; i < tt.retainedCount; i++ {
				if got := api.takeHookLLMSpanPrompt(ctx, base).content; got != "" {
					t.Fatalf("completion %d after overflow matched a retained prompt: %q", i, got)
				}
			}

			next := base
			next.TraceEventID = "next-delivery"
			next.PromptID = "next-prompt"
			api.rememberHookLLMSpanPromptEvent(ctx, next, "next", "UserPromptSubmit")
			if got := api.takeHookLLMSpanPrompt(ctx, next).content; got != "next" {
				t.Fatalf("matching did not recover after actual completions drained: %q", got)
			}
		})
	}
}

func TestCodexNotifyUsesNativeHookPromptIdentityScope(t *testing.T) {
	const (
		identityID = "agt-notify-prompt"
		sessionID  = "thread-notify-prompt"
		turnID     = "turn-notify-prompt"
	)
	sharedRegMu.Lock()
	previous := sharedReg
	sharedReg = NewAgentRegistry("", "")
	registry := sharedReg
	sharedRegMu.Unlock()
	t.Cleanup(func() {
		sharedRegMu.Lock()
		sharedReg = previous
		sharedRegMu.Unlock()
	})

	registry.ResolveForAgentIdentity(t.Context(), identityID, sessionID, "")
	hookCtx := ContextWithAgentIdentity(t.Context(), AgentIdentity{
		IdentityID: identityID, IdentityVerified: true,
	})
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "codex", SessionID: sessionID, TurnID: turnID,
		AgentID: agentNodeID(identityID, "codex", sessionID, "root"),
	}
	api.rememberHookLLMSpanPrompt(hookCtx, meta, "prompt from native hook")

	notifyCtx := ContextWithSessionID(t.Context(), sessionID)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/codex/notify", nil).WithContext(notifyCtx)
	api.emitCodexNotifyTurnCompleteLLMEvents(notifyCtx, request, codexNotifyPayload{
		Type: "agent-turn-complete", ThreadID: sessionID, TurnID: turnID,
	}, map[string]any{"last-assistant-message": "response from notify"})

	if got := api.takeHookLLMSpanPrompt(hookCtx, meta).content; got != "" {
		t.Fatalf("response-only notify left the native hook prompt unmatched: %q", got)
	}
}

func TestCodexNotifyWithPromptDoesNotConsumeNativeSingletonFallback(t *testing.T) {
	const (
		identityID = "agt-notify-self-contained"
		sessionID  = "thread-notify-self-contained"
		turnID     = "native-turn"
	)
	sharedRegMu.Lock()
	previous := sharedReg
	sharedReg = NewAgentRegistry("", "")
	registry := sharedReg
	sharedRegMu.Unlock()
	t.Cleanup(func() {
		sharedRegMu.Lock()
		sharedReg = previous
		sharedRegMu.Unlock()
	})

	registry.ResolveForAgentIdentity(t.Context(), identityID, sessionID, "")
	hookCtx := ContextWithAgentIdentity(t.Context(), AgentIdentity{
		IdentityID: identityID, IdentityVerified: true,
	})
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "codex", SessionID: sessionID, TurnID: turnID,
		AgentID: agentNodeID(identityID, "codex", sessionID, "root"),
	}
	api.rememberHookLLMSpanPrompt(hookCtx, meta, "native prompt A")

	notifyCtx := ContextWithSessionID(t.Context(), sessionID)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/codex/notify", nil).WithContext(notifyCtx)
	api.emitCodexNotifyTurnCompleteLLMEvents(notifyCtx, request, codexNotifyPayload{
		Type: "agent-turn-complete", ThreadID: sessionID,
	}, map[string]any{
		"input-messages":         []any{"notify prompt B"},
		"last-assistant-message": "notify response B",
	})

	if got := api.takeHookLLMSpanPrompt(hookCtx, meta).content; got != "native prompt A" {
		t.Fatalf("self-contained notify consumed native prompt fallback: %q", got)
	}
}

func TestHookPromptKeepsCurrentDeliveryModelRequest(t *testing.T) {
	tests := []struct {
		name string
		emit func(*APIServer, context.Context, agentHookRequest)
	}{
		{name: "Codex", emit: func(api *APIServer, ctx context.Context, req agentHookRequest) {
			api.emitCodexHookLLMEvent(ctx, codexHookRequest{
				SessionID: req.SessionID, TurnID: req.TurnID, Model: "gpt-5",
				HookEventName: req.HookEventName, Prompt: req.Content,
			}, &req, nil)
		}},
		{name: "Claude Code", emit: func(api *APIServer, ctx context.Context, req agentHookRequest) {
			api.emitClaudeCodeHookLLMEvent(ctx, claudeCodeHookRequest{
				SessionID: req.SessionID, TurnID: req.TurnID, Model: "claude-haiku-4-5",
				HookEventName: req.HookEventName, Prompt: req.Content,
			}, &req, nil)
		}},
		{name: "generic connector", emit: func(api *APIServer, ctx context.Context, req agentHookRequest) {
			req.ConnectorName = "copilot"
			api.emitAgentHookLLMEvent(ctx, req, nil)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := &APIServer{}
			ctx := ContextWithRequestID(t.Context(), "reused")
			req := agentHookRequest{
				SessionID: "session", TurnID: "turn", HookEventName: "UserPromptSubmit",
				CorrelationOrigins: map[connector.CorrelationTarget]connector.CorrelationOrigin{
					connector.CorrelationTargetTurn:         connector.CorrelationOriginReported,
					connector.CorrelationTargetModelRequest: connector.CorrelationOriginReported,
				},
			}
			first, second, unkeyed := &hookToolCallCapture{}, &hookToolCallCapture{}, &hookToolCallCapture{}
			req.ModelRequestID, req.Content = "model-1", "first"
			tc.emit(api, withHookToolCallCapture(ctx, first), req)
			req.ModelRequestID, req.Content = "model-2", "second"
			tc.emit(api, withHookToolCallCapture(ctx, second), req)
			req.ModelRequestID, req.Content = "", "unkeyed"
			delete(req.CorrelationOrigins, connector.CorrelationTargetModelRequest)
			tc.emit(api, withHookToolCallCapture(ctx, unkeyed), req)

			if first.promptMeta.LifecycleDedupe == "" ||
				first.promptMeta.LifecycleDedupe != second.promptMeta.LifecycleDedupe ||
				first.promptMeta.TraceEventID == second.promptMeta.TraceEventID {
				t.Fatal("expected separate deliveries of the same lifecycle transition")
			}
			if got := unkeyed.promptMeta.PromptModelRequestID; got != "" {
				t.Fatalf("unkeyed delivery inherited model request ID %q", got)
			}
			stop := second.promptMeta
			stop.PromptID, stop.TraceEventID, stop.PromptModelRequestID = "", "stop-delivery", "model-2"
			if got := api.takeHookLLMSpanPrompt(ctx, stop).content; got != "second" {
				t.Fatalf("second model request matched %q", got)
			}
			stop.TraceEventID, stop.PromptModelRequestID = "earlier-stop-delivery", "model-1"
			if got := api.takeHookLLMSpanPrompt(ctx, stop).content; got != "first" {
				t.Fatalf("first model request matched %q", got)
			}
		})
	}
}

func TestHookLLMSpanPromptCacheIsExecutionScoped(t *testing.T) {
	api := &APIServer{}
	executionA := llmEventMeta{
		Source: "codex", SessionID: "shared", AgentID: "agent", TurnID: "turn",
		PromptID: "prompt", ExecutionID: "execution-a",
	}
	executionB := executionA
	executionB.ExecutionID = "execution-b"

	api.rememberHookLLMSpanPrompt(t.Context(), executionA, "prompt from execution A")
	api.rememberHookLLMSpanPrompt(t.Context(), executionB, "prompt from execution B")

	first := api.takeHookLLMSpanPrompt(t.Context(), executionA)
	if first.content != "prompt from execution A" {
		t.Fatalf("execution A snapshot=%+v", first)
	}
	second := api.takeHookLLMSpanPrompt(t.Context(), executionB)
	if second.content != "prompt from execution B" {
		t.Fatalf("execution B snapshot=%+v", second)
	}
}

func TestStricterHookRedactionDirective(t *testing.T) {
	trueValue, falseValue := true, false
	for _, test := range []struct {
		name          string
		first, second *bool
		want          *bool
	}{
		{name: "both raw", first: &falseValue, second: &falseValue, want: &falseValue},
		{name: "prompt redact", first: &trueValue, second: &falseValue, want: &trueValue},
		{name: "completion redact", first: &falseValue, second: &trueValue, want: &trueValue},
		{name: "missing fails closed", first: nil, second: &falseValue, want: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := stricterHookRedactionDirective(test.first, test.second)
			if got == nil || test.want == nil {
				if got != nil || test.want != nil {
					t.Fatalf("directive = %v, want %v", got, test.want)
				}
				return
			}
			if *got != *test.want {
				t.Fatalf("directive = %t, want %t", *got, *test.want)
			}
		})
	}
}

func TestEmitHookLLMSpanReturnsCompletionScopedDirective(t *testing.T) {
	trueValue, falseValue := true, false
	meta := llmEventMeta{
		Source: "claudecode", Provider: "anthropic", Model: "claude-sonnet-4-5",
		SessionID: "session", TurnID: "turn", PromptID: "prompt",
	}

	t.Run("cache miss preserves explicit completion directive", func(t *testing.T) {
		api, _ := bindHookModelV8Runtime(t, []string{"traces"})
		runtime := &hookLLMSpanDirectiveRuntime{
			sidecarRuntimeEmitter: api.observabilityV8RuntimeEmitter(),
			lifecycleV8Runtime:    api.observabilityV8LifecycleRuntime(),
		}
		api.bindObservabilityV8Runtimes(runtime, nil, nil, runtime)
		completionCtx := withRedactionDecision(t.Context(), &falseValue)
		returned := api.emitHookLLMSpan(completionCtx, meta, "response")
		if len(runtime.directives) != 1 || runtime.directives[0] == nil || *runtime.directives[0] {
			t.Fatalf("runtime directives = %v, want one explicit false", runtime.directives)
		}
		if got := redactionDecisionFromContext(returned); got == nil || *got {
			t.Fatalf("returned directive = %v, want explicit false", got)
		}
		if span := oteltrace.SpanContextFromContext(returned); !span.IsValid() {
			t.Fatalf("returned span correlation = %v, want valid", span)
		}
	})

	t.Run("cached prompt does not replace standalone response directive", func(t *testing.T) {
		api, _ := bindHookModelV8Runtime(t, []string{"traces"})
		runtime := &hookLLMSpanDirectiveRuntime{
			sidecarRuntimeEmitter: api.observabilityV8RuntimeEmitter(),
			lifecycleV8Runtime:    api.observabilityV8LifecycleRuntime(),
		}
		api.bindObservabilityV8Runtimes(runtime, nil, nil, runtime)
		promptCtx := withRedactionDecision(t.Context(), &trueValue)
		api.rememberHookLLMSpanPrompt(promptCtx, meta, "prompt")
		completionCtx := withRedactionDecision(t.Context(), &falseValue)
		returned := api.emitHookLLMSpan(completionCtx, meta, "response")
		if len(runtime.directives) != 1 || runtime.directives[0] == nil || !*runtime.directives[0] {
			t.Fatalf("runtime directives = %v, want one explicit true", runtime.directives)
		}
		if got := redactionDecisionFromContext(returned); got == nil || *got {
			t.Fatalf("returned directive = %v, want completion's explicit false", got)
		}
		if span := oteltrace.SpanContextFromContext(returned); !span.IsValid() {
			t.Fatalf("returned span correlation = %v, want valid", span)
		}
	})
}

func TestHookLLMSpanUsageCacheIsExecutionScoped(t *testing.T) {
	api := &APIServer{}
	executionA := llmEventMeta{
		Source: "codex", SessionID: "shared", AgentID: "agent", TurnID: "turn",
		ExecutionID: "execution-a",
	}
	executionB := executionA
	executionB.ExecutionID = "execution-b"

	api.rememberHookLLMSpanUsage(executionA, hookTokenUsage{PromptTokens: 11, CompletionTokens: 12})
	api.rememberHookLLMSpanUsage(executionB, hookTokenUsage{PromptTokens: 21, CompletionTokens: 22})

	usageA := api.takeHookLLMSpanUsage(executionA)
	usageB := api.takeHookLLMSpanUsage(executionB)
	if usageA.promptTokens != 11 || usageA.completionTokens != 12 {
		t.Fatalf("execution A usage=%+v", usageA)
	}
	if usageB.promptTokens != 21 || usageB.completionTokens != 22 {
		t.Fatalf("execution B usage=%+v", usageB)
	}
}

func TestBoundedHookLLMSpanContent(t *testing.T) {
	content := strings.Repeat("x", hookLLMSpanMaxContentBytes+100)
	if got := len(boundedHookLLMSpanContent(content)); got != hookLLMSpanMaxContentBytes {
		t.Fatalf("bounded content length=%d want %d", got, hookLLMSpanMaxContentBytes)
	}
}

func TestBeforeToolSelectionHasBoundedToolLifecycle(t *testing.T) {
	if got := canonicalHookLifecycleEvent("BeforeToolSelection"); got != "tool_start" {
		t.Fatalf("lifecycle=%q want tool_start", got)
	}
	if got := hookLifecyclePhase("BeforeToolSelection", "tool_start", "active"); got != "tool" {
		t.Fatalf("phase=%q want tool", got)
	}
}

func TestHookDecisionMetaKeepsExplicitUnknownParentAgent(t *testing.T) {
	root := llmEventMeta{
		Source: "copilot", SessionID: "parent-session", AgentID: "retained-root",
		RootAgentID: "retained-root", RootSessionID: "parent-session",
		LifecycleID: "root-lifecycle", ExecutionID: "root-execution", AgentDepth: 0,
	}
	rootKey := hookSessionStateKey(root)
	api := &APIServer{
		hookSessionStates:     map[string]hookSessionState{rootKey: {meta: root}},
		hookSessionStateOrder: []string{rootKey},
	}
	req := agentHookRequest{
		ConnectorName: "copilot", HookEventName: "BeforeTool", SessionID: "child-session",
		TurnID: "child-turn", AgentID: "child-agent", AgentName: "child", AgentType: "subagent",
		ToolName: "Bash",
		Payload: map[string]any{
			"root_agent_id": "reported-root", "parent_agent_id": "explicit-unknown",
			"parent_session_id": "parent-session", "agent_depth": 2,
			"tool_call_id": "child-call",
		},
	}

	meta, _, ok := api.hookDecisionMeta(t.Context(), req)
	if !ok {
		t.Fatal("hook decision meta was not produced")
	}
	if meta.ParentAgentID != "explicit-unknown" {
		t.Fatalf("explicit unknown parent was replaced: %+v", meta)
	}
	if meta.RootAgentID != "reported-root" {
		t.Fatalf("explicit lineage root was replaced by conversation fallback: %+v", meta)
	}
}

func TestHookDecisionMetaResolvesParentSessionWhenParentAgentIsNotReported(t *testing.T) {
	root := llmEventMeta{
		Source: "copilot", SessionID: "parent-session", AgentID: "retained-root",
		RootAgentID: "retained-root", RootSessionID: "parent-session",
		LifecycleID: "root-lifecycle", ExecutionID: "root-execution", AgentDepth: 0,
	}
	rootKey := hookSessionStateKey(root)
	api := &APIServer{
		hookSessionStates:     map[string]hookSessionState{rootKey: {meta: root}},
		hookSessionStateOrder: []string{rootKey},
	}
	req := agentHookRequest{
		ConnectorName: "copilot", HookEventName: "BeforeTool", SessionID: "child-session",
		TurnID: "child-turn", AgentID: "child-agent", AgentName: "child", AgentType: "subagent",
		ToolName: "Bash",
		Payload: map[string]any{
			"parent_session_id": "parent-session", "agent_depth": 1,
			"tool_call_id": "child-call",
		},
	}

	meta, _, ok := api.hookDecisionMeta(t.Context(), req)
	if !ok {
		t.Fatal("hook decision meta was not produced")
	}
	if meta.ParentAgentID != root.AgentID || meta.RootAgentID != root.RootAgentID {
		t.Fatalf("parent-session-only lineage was not reconciled: %+v", meta)
	}
}

func TestHookToolCompletionIdentityUsesNativeIDOrPendingInvocation(t *testing.T) {
	t.Run("native ID", func(t *testing.T) {
		api := &APIServer{}
		meta := llmEventMeta{
			Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
			ExecutionID: "execution", ToolID: "tool-call",
		}
		if _, ok := api.takeHookToolInvocation(meta, "Bash", ""); !ok {
			t.Fatal("first native tool completion was suppressed")
		}
		if _, ok := api.takeHookToolInvocation(meta, "Bash", ""); !ok {
			t.Fatal("native tool completion without an exact receipt was suppressed")
		}
		api.rememberHookToolInvocation(meta, "Bash", `{"command":"late replay"}`)
		if got := len(api.hookToolInvocations[hookToolInvocationKey(meta, "Bash")]); got != 1 {
			t.Fatalf("new native tool start after completion queued %d pending invocations want=1", got)
		}
	})

	t.Run("no ID repeated calls", func(t *testing.T) {
		api := &APIServer{}
		meta := llmEventMeta{
			Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
			ExecutionID: "execution",
		}
		api.rememberHookToolInvocation(meta, "Bash", `{"command":"first"}`)
		api.rememberHookToolInvocation(meta, "Bash", `{"command":"second"}`)
		first, firstOK := api.takeHookToolInvocation(meta, "Bash", "")
		second, secondOK := api.takeHookToolInvocation(meta, "Bash", "")
		if !firstOK || !secondOK || first.id == "" || second.id == "" || first.id == second.id {
			t.Fatalf("no-ID repeated completions first=%+v/%v second=%+v/%v", first, firstOK, second, secondOK)
		}
	})
}

func TestHookToolInvocationCacheIsExecutionScopedAndCompletionIsNotContentDeduped(t *testing.T) {
	executionA := llmEventMeta{
		Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
		ExecutionID: "execution-a",
	}
	executionB := executionA
	executionB.ExecutionID = "execution-b"

	t.Run("invocation cache", func(t *testing.T) {
		api := &APIServer{}
		api.rememberHookToolInvocation(executionA, "Bash", `{"command":"execution-a"}`)
		api.rememberHookToolInvocation(executionB, "Bash", `{"command":"execution-b"}`)

		second, ok := api.takeHookToolInvocation(executionB, "Bash", "")
		if !ok || second.arguments != `{"command":"execution-b"}` {
			t.Fatalf("execution B invocation=%+v emit=%v", second, ok)
		}
		first, ok := api.takeHookToolInvocation(executionA, "Bash", "")
		if !ok || first.arguments != `{"command":"execution-a"}` {
			t.Fatalf("execution A invocation=%+v emit=%v", first, ok)
		}
	})

	t.Run("completion observations", func(t *testing.T) {
		api := &APIServer{}
		if _, ok := api.takeHookToolInvocation(executionA, "Bash", ""); !ok {
			t.Fatal("first execution completion was suppressed")
		}
		if _, ok := api.takeHookToolInvocation(executionA, "Bash", ""); !ok {
			t.Fatal("same-content completion without an exact receipt was suppressed")
		}
		if _, ok := api.takeHookToolInvocation(executionB, "Bash", ""); !ok {
			t.Fatal("second execution completion was suppressed by the first")
		}
	})
}

func TestHookToolInvocationExactIDDoesNotQueueTwiceButDoesNotSuppressCompletion(t *testing.T) {
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
		ExecutionID: "execution", ToolID: "tool-call",
	}
	arguments := `{"command":"printf ok"}`
	api.rememberHookToolInvocation(meta, "Bash", arguments)
	api.rememberHookToolInvocation(meta, "Bash", arguments)

	if _, ok := api.takeHookToolInvocation(meta, "Bash", ""); !ok {
		t.Fatal("first completion was suppressed")
	}
	if snapshot, ok := api.takeHookToolInvocation(meta, "Bash", ""); !ok || snapshot.id != "" {
		t.Fatalf("second completion should remain an independent observation without queued state: %+v ok=%v", snapshot, ok)
	}
	if len(api.hookToolInvocations) != 0 || len(api.hookToolInvocationOrder) != 0 {
		t.Fatalf("duplicate delivery left queued state: %#v %#v", api.hookToolInvocations, api.hookToolInvocationOrder)
	}
}

func TestHookToolInvocationNativeIDReplacesPendingArguments(t *testing.T) {
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
		ExecutionID: "execution", ToolID: "tool-call",
	}
	api.rememberHookToolInvocation(meta, "Bash", `{"command":"printf old"}`)
	api.rememberHookToolInvocation(meta, "Bash", `{"command": "printf new"}`)

	if got := len(api.hookToolInvocations[hookToolInvocationKey(meta, "Bash")]); got != 1 {
		t.Fatalf("native tool ID queued %d pending invocations want=1", got)
	}
	if got := len(api.hookToolInvocationOrder); got != 1 {
		t.Fatalf("native tool ID queue order entries=%d want=1", got)
	}
	snapshot, ok := api.takeHookToolInvocation(meta, "Bash", "")
	if !ok || snapshot.arguments != `{"command": "printf new"}` {
		t.Fatalf("native tool ID completion snapshot=%+v emit=%v", snapshot, ok)
	}
	if snapshot, ok := api.takeHookToolInvocation(meta, "Bash", ""); !ok || snapshot.id != "" {
		t.Fatalf("native tool completion without an exact receipt was suppressed: %+v ok=%v", snapshot, ok)
	}
}

func TestHookToolInvocationQueuePreservesRepeatedSameToolCalls(t *testing.T) {
	api := &APIServer{}
	meta := llmEventMeta{
		Source: "copilot", SessionID: "session", AgentID: "agent", TurnID: "turn",
	}
	api.rememberHookToolInvocation(meta, "Bash", `{"command":"first"}`)
	secondID := api.rememberHookToolInvocation(meta, "Bash", `{"command":"second"}`)

	// A decision on the second call (a block) ends that call's span, not the
	// older pending one's, though no tool-call ID tells them apart (#1036).
	second, ok := api.takeHookToolInvocation(meta, "Bash", secondID)
	if !ok || second.arguments != `{"command":"second"}` {
		t.Fatalf("named invocation=%+v ok=%v", second, ok)
	}
	first, ok := api.takeHookToolInvocation(meta, "Bash", "")
	if !ok || first.arguments != `{"command":"first"}` {
		t.Fatalf("oldest queued invocation=%+v ok=%v", first, ok)
	}
	if len(api.hookToolInvocations) != 0 || len(api.hookToolInvocationOrder) != 0 {
		t.Fatalf("tool queue not drained: %#v %#v", api.hookToolInvocations, api.hookToolInvocationOrder)
	}
}
