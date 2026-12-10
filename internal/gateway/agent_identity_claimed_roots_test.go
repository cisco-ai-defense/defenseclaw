// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
)

func TestAgentIdentityClaimedRootsKeepSameIDAndProfile(t *testing.T) {
	agentIdentityTestSetup(t)
	prev := sharedAgentIdentities
	sharedAgentIdentities = newAgentIdentityRecorder()
	t.Cleanup(func() { sharedAgentIdentities = prev })

	home := t.TempDir()
	peer := withManagedHookPeer(context.Background(), managedHookPeer{UID: 5151, Name: "alice", Home: home})
	defaultReq := agentHookRequest{
		ConnectorName: "codex",
		SessionID:     "sess-default",
		HookEventName: "PreToolUse",
		Payload: map[string]interface{}{
			"codex_home": filepath.Join(home, ".codex"),
		},
	}
	altRoot := filepath.Join(home, "codex-work")
	altReq := agentHookRequest{
		ConnectorName: "codex",
		SessionID:     "sess-work",
		HookEventName: "PreToolUse",
		Payload: map[string]interface{}{
			"codex_home": altRoot,
		},
	}

	defIdentity := agentIdentityForGenericHook(peer, defaultReq)
	altIdentity := agentIdentityForGenericHook(peer, altReq)
	if defIdentity.IdentityID == "" || defIdentity.IdentityID != altIdentity.IdentityID {
		t.Fatalf("agt- changed across config roots: default=%q alt=%q", defIdentity.IdentityID, altIdentity.IdentityID)
	}
	if !defIdentity.IdentityVerified || !altIdentity.IdentityVerified {
		t.Fatalf("expected both hooks verified: def=%v alt=%v", defIdentity.IdentityVerified, altIdentity.IdentityVerified)
	}
	if defIdentity.ClaimedRoot != "" {
		t.Fatalf("default root must not carry ClaimedRoot, got %q", defIdentity.ClaimedRoot)
	}
	if altIdentity.ClaimedRoot != altRoot {
		t.Fatalf("alt ClaimedRoot = %q, want %q", altIdentity.ClaimedRoot, altRoot)
	}
	if defIdentity.InstallRoot != filepath.Join(home, ".codex") || altIdentity.InstallRoot != defIdentity.InstallRoot {
		t.Fatalf("InstallRoot mismatch: def=%q alt=%q", defIdentity.InstallRoot, altIdentity.InstallRoot)
	}

	// Pin guardrail profile selection: both roots resolve to the SAME match.agents profile.
	cfg := config.DefaultConfig()
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"codex-strict": {Mode: "action", BlockAt: "LOW"},
		"fallback":     {Mode: "observe"},
	}
	cfg.Guardrail.DefaultProfile = "fallback"
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{
		{
			Profile: "codex-strict",
			Match:   config.ProfileMatch{Agents: []string{defIdentity.IdentityID}},
		},
	}
	set, err := newGuardrailProfileSet(cfg, nil, false)
	if err != nil {
		t.Fatalf("compile profiles: %v", err)
	}
	ctxDef := ContextWithAgentIdentity(peer, defIdentity)
	ctxAlt := ContextWithAgentIdentity(peer, altIdentity)
	resDef := resolveGuardrailProfileFor(ctxDef, set)
	resAlt := resolveGuardrailProfileFor(ctxAlt, set)
	if resDef == nil || resDef.decision.Name != "codex-strict" || resDef.decision.Match != "agent" {
		t.Fatalf("default root profile = %+v, want codex-strict/agent", resDef)
	}
	if resAlt == nil || resAlt.decision.Name != resDef.decision.Name || resAlt.decision.Match != resDef.decision.Match {
		t.Fatalf("alt root profile = %+v, want same as default %+v", resAlt, resDef)
	}
}

func TestAgentIdentityClaimedRootPathFormsAndSandboxTrustedExclusions(t *testing.T) {
	agentIdentityTestSetup(t)
	cases := []struct {
		name      string
		installFP string
		payload   map[string]interface{}
		wantHint  string
	}{
		{
			name:      "linux alternate codex_home",
			installFP: "/home/alice/.codex",
			payload:   map[string]interface{}{"codex_home": "/home/alice/codex-work"},
			wantHint:  "/home/alice/codex-work",
		},
		{
			name:      "macos alternate transcript_path",
			installFP: "/Users/alice/.codex",
			payload:   map[string]interface{}{"transcript_path": "/Users/alice/codex-work/sessions/2026/rollout.jsonl"},
			wantHint:  "/Users/alice/codex-work",
		},
		{
			name:      "windows alternate keeps backslashes",
			installFP: `C:\Users\alice\.codex`,
			payload:   map[string]interface{}{"transcript_path": `C:\Users\alice\codex-work\sessions\rollout.jsonl`},
			wantHint:  `C:\Users\alice\codex-work`,
		},
		{
			name:      "windows default root case-folded no hint",
			installFP: `C:\Users\Alice\.codex`,
			payload:   map[string]interface{}{"codex_home": `c:\users\alice\.codex\`},
			wantHint:  "",
		},
		{
			name:      "sandbox root never splits on claimed root",
			installFP: "openshell-sandbox:sbx-01",
			payload:   map[string]interface{}{"codex_home": "/sandbox/codex-work"},
			wantHint:  "",
		},
		{
			name:      "trusted-connector root never splits on claimed root",
			installFP: "trusted-connector:gas:2001",
			payload:   map[string]interface{}{"codex_home": "/srv/work/.codex"},
			wantHint:  "",
		},
		{
			name:      "over 512 bytes dropped",
			installFP: "/home/alice/.codex",
			payload:   map[string]interface{}{"codex_home": "/home/alice/" + strings.Repeat("a", 520)},
			wantHint:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := agentIdentityFacts{InstallFP: tc.installFP}.withInstallHint(tc.payload)
			if facts.InstallHint != tc.wantHint {
				t.Fatalf("InstallHint = %q, want %q", facts.InstallHint, tc.wantHint)
			}
		})
	}

	// Verify sandbox context produces openshell-sandbox:<id> install.root and empty ClaimedRoot.
	sbxCtx := sandboxauth.WithRequest(context.Background(), sandboxauth.Binding{
		ID: "sbx-bind-1", SandboxID: "sbx-42", HostUser: sandboxauth.HostUser{UID: "1001", Name: "alice"}, Connector: "codex",
	}, nil)
	sbxFacts := resolveHookAgentIdentity(sbxCtx, agentHookRequest{
		ConnectorName: "codex",
		Payload:       map[string]interface{}{"codex_home": "/sandbox/alt"},
	})
	if sbxFacts.InstallFP != "openshell-sandbox:sbx-42" || sbxFacts.InstallHint != "" {
		t.Fatalf("sandbox facts = %+v, want openshell-sandbox:sbx-42 and empty InstallHint", sbxFacts)
	}
}

func TestAgentIdentityClaimedRootsPerRowListingCapAndSubagentInheritance(t *testing.T) {
	agentIdentityTestSetup(t)
	store, err := inventory.NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	prev := sharedAgentIdentities
	sharedAgentIdentities = newAgentIdentityRecorder()
	sharedAgentIdentities.setStoreSource(func() *inventory.InventoryStore { return store }, nil, nil)
	t.Cleanup(func() { sharedAgentIdentities = prev })
	InstallSharedAgentRegistry("", "")

	home := t.TempDir()
	peer := withManagedHookPeer(context.Background(), managedHookPeer{UID: 5252, Name: "bob", Home: home})

	defReq := agentHookRequest{
		ConnectorName: "codex",
		SessionID:     "sess-default",
		HookEventName: "PreToolUse",
		Payload:       map[string]interface{}{},
	}
	defID := agentIdentityForGenericHook(peer, defReq)

	workRoot := filepath.Join(home, "codex-work")
	workReq := agentHookRequest{
		ConnectorName: "codex",
		SessionID:     "sess-work",
		HookEventName: "PreToolUse",
		Payload:       map[string]interface{}{"codex_home": workRoot},
	}
	workID := agentIdentityForGenericHook(peer, workReq)
	if workID.IdentityID != defID.IdentityID {
		t.Fatalf("different agt-: %q vs %q", workID.IdentityID, defID.IdentityID)
	}
	subReq := agentHookRequest{
		ConnectorName: "codex",
		SessionID:     "sess-work",
		AgentID:       "sub-1",
		HookEventName: "PreToolUse",
		Payload:       map[string]interface{}{"agent_id": "sub-1"},
	}
	subID := agentIdentityForGenericHook(peer, subReq)
	if subID.ClaimedRoot != workRoot {
		t.Fatalf("sub-agent did not inherit parent session claimed root: got %q want %q", subID.ClaimedRoot, workRoot)
	}

	queryRows := func() []map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		(&APIServer{}).handleAgentIdentities(rec, httptest.NewRequest(http.MethodGet, "/api/v1/agents/identities", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Identities []map[string]any `json:"identities"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Identities
	}

	rows := queryRows()
	if len(rows) != 2 {
		t.Fatalf("want 2 rows (default + work), got %d: %+v", len(rows), rows)
	}
	byHint := map[string]map[string]any{}
	for _, r := range rows {
		if r["agent_id"] != defID.IdentityID {
			t.Fatalf("unexpected agent_id %v", r["agent_id"])
		}
		hint, _ := r["install_hint"].(string)
		byHint[hint] = r
	}
	if byHint[""] == nil || byHint[workRoot] == nil {
		t.Fatalf("missing expected rows: %+v", byHint)
	}
	if byHint[""]["sessions_seen"] != float64(1) || byHint[""]["subagents_seen"] != float64(0) {
		t.Fatalf("default row counts wrong: %+v", byHint[""])
	}
	if byHint[workRoot]["sessions_seen"] != float64(1) || byHint[workRoot]["subagents_seen"] != float64(1) {
		t.Fatalf("work row counts wrong (sub-agent should belong to work root): %+v", byHint[workRoot])
	}

	// Send 9 more distinct claimed roots (total 10 claimed roots) -> capped at 8 + default = 9 rows, dropped_roots == 2.
	for i := 1; i <= 9; i++ {
		time.Sleep(2 * time.Millisecond)
		extraRoot := filepath.Join(home, fmt.Sprintf("codex-extra-%02d", i))
		agentIdentityForGenericHook(peer, agentHookRequest{
			ConnectorName: "codex",
			SessionID:     fmt.Sprintf("sess-extra-%02d", i),
			HookEventName: "PreToolUse",
			Payload:       map[string]interface{}{"codex_home": extraRoot},
		})
	}
	rows = queryRows()
	if len(rows) != 9 {
		t.Fatalf("after 10 claimed roots + default: got %d rows, want 9 (1 default + 8 claimed)", len(rows))
	}
	foundDefault := false
	for _, r := range rows {
		if r["dropped_roots"] != float64(2) {
			t.Fatalf("dropped_roots = %v, want 2 on row %+v", r["dropped_roots"], r)
		}
		if hint, _ := r["install_hint"].(string); hint == "" {
			foundDefault = true
		} else if hint == workRoot || hint == filepath.Join(home, "codex-extra-01") {
			t.Fatalf("oldest claimed root %q was not evicted", hint)
		}
	}
	if !foundDefault {
		t.Fatal("default root row was evicted by claimed roots")
	}
}

func TestAgentIdentityOTelAttributesAndSecureClientInvariance(t *testing.T) {
	agentIdentityTestSetup(t)
	home := t.TempDir()
	workRoot := filepath.Join(home, "codex-work")
	peer := withManagedHookPeer(context.Background(), managedHookPeer{UID: 5353, Name: "carol", Home: home})

	defID := agentIdentityForGenericHook(peer, agentHookRequest{
		ConnectorName: "codex", SessionID: "s-def", HookEventName: "PreToolUse", Payload: map[string]interface{}{},
	})
	workID := agentIdentityForGenericHook(peer, agentHookRequest{
		ConnectorName: "codex", SessionID: "s-work", HookEventName: "PreToolUse",
		Payload: map[string]interface{}{"codex_home": workRoot},
	})
	machineHash, _ := agentidentity.HostMachineHash()

	// 1. Check OTel span enrichment (enrichAgentHookSpan) for default vs claimed root.
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tracer := tp.Tracer("test")

	for _, tc := range []struct {
		name     string
		identity AgentIdentity
	}{
		{"default root", defID},
		{"claimed root", workID},
	} {
		ctx, span := tracer.Start(ContextWithAgentIdentity(peer, tc.identity), tc.name)
		enrichAgentHookSpan(ctx, agentHookRequest{ConnectorName: "codex", SessionID: "s", HookEventName: "PreToolUse"}, agentHookResponse{Action: "allow"}, time.Millisecond)
		span.End()
	}
	ended := recorder.Ended()
	if len(ended) != 2 {
		t.Fatalf("ended spans = %d, want 2", len(ended))
	}
	spanAttrs := func(idx int) map[string]any {
		out := map[string]any{}
		for _, kv := range ended[idx].Attributes() {
			out[string(kv.Key)] = kv.Value.AsInterface()
		}
		return out
	}
	defAttrs, workAttrs := spanAttrs(0), spanAttrs(1)
	if defAttrs["defenseclaw.agent.identity.id"] != defID.IdentityID ||
		defAttrs["defenseclaw.agent.identity.verified"] != true ||
		defAttrs["defenseclaw.agent.install.root"] != filepath.Join(home, ".codex") ||
		defAttrs["host.id"] != machineHash {
		t.Fatalf("default span attrs = %+v", defAttrs)
	}
	if _, present := defAttrs["defenseclaw.agent.install.claimed_root"]; present {
		t.Fatalf("default span must omit claimed_root, got %+v", defAttrs)
	}
	if workAttrs["defenseclaw.agent.identity.id"] != defID.IdentityID ||
		workAttrs["defenseclaw.agent.identity.verified"] != true ||
		workAttrs["defenseclaw.agent.install.root"] != filepath.Join(home, ".codex") ||
		workAttrs["defenseclaw.agent.install.claimed_root"] != workRoot ||
		workAttrs["host.id"] != machineHash {
		t.Fatalf("work span attrs = %+v", workAttrs)
	}

	// 2. Check v8 LogCompatHookDecisionInput carries all 4 attributes on claimed root, omits claimed_root on default.
	var hookLog observability.LogCompatHookDecisionInput
	agentIdentityV8FactsFromContext(ContextWithAgentIdentity(peer, workID)).applyTo(&hookLog)
	if gotID, _ := hookLog.DefenseClawAgentIdentityID.Get(); gotID != workID.IdentityID {
		t.Fatalf("hook log identity.id = %q", gotID)
	}
	if gotVer, ok := hookLog.DefenseClawAgentIdentityVerified.Get(); !ok || !gotVer {
		t.Fatalf("hook log identity.verified = %v (ok=%v)", gotVer, ok)
	}
	if gotRoot, _ := hookLog.DefenseClawAgentInstallRoot.Get(); gotRoot != filepath.Join(home, ".codex") {
		t.Fatalf("hook log install.root = %q", gotRoot)
	}
	if gotClaimed, _ := hookLog.DefenseClawAgentInstallClaimedRoot.Get(); gotClaimed != workRoot {
		t.Fatalf("hook log install.claimed_root = %q", gotClaimed)
	}
	if gotHost, _ := hookLog.HostID.Get(); gotHost != machineHash {
		t.Fatalf("hook log host.id = %q, want %q", gotHost, machineHash)
	}

	// 3. Verify Secure Client emits NONE of the 4 attributes (byte-for-byte invariance).
	prevME := managedEnterpriseActive.Swap(true)
	t.Cleanup(func() { managedEnterpriseActive.Store(prevME) })
	scID := agentIdentityForGenericHook(peer, agentHookRequest{
		ConnectorName: "codex", SessionID: "s-sc", HookEventName: "PreToolUse",
		Payload: map[string]interface{}{"codex_home": workRoot},
	})
	if scID.IdentityID != "" || scID.InstallRoot != "" || scID.ClaimedRoot != "" {
		t.Fatalf("Secure Client must produce zero agent identity facts, got %+v", scID)
	}
	var scLog observability.LogCompatHookDecisionInput
	agentIdentityV8FactsFromContext(ContextWithAgentIdentity(peer, scID)).applyTo(&scLog)
	if scLog.DefenseClawAgentIdentityID.IsPresent() || scLog.DefenseClawAgentIdentityVerified.IsPresent() ||
		scLog.DefenseClawAgentInstallRoot.IsPresent() || scLog.DefenseClawAgentInstallClaimedRoot.IsPresent() ||
		scLog.HostID.IsPresent() {
		t.Fatalf("Secure Client hook log must omit all agent identity attributes: %+v", scLog)
	}
}

// Review of #1555: a round-robin over more roots than the stored bound must not
// count a drop per hook, and a root past the window buffer counts once.
func TestAgentIdentityClaimedRootBufferCountsEachDropOnce(t *testing.T) {
	store, err := inventory.NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	r := newAgentIdentityRecorder()
	facts := agentIdentityFacts{ID: "agt-00000000000000d1", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	root := func(i int) agentIdentityFacts {
		f := facts
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	for round := 0; round < 5; round++ {
		for i := 1; i <= inventory.MaxClaimedRootsPerAgent+1; i++ {
			r.observe(root(i), fmt.Sprintf("s-%02d", i), round == 0)
		}
	}
	pending, dropped, _ := r.snapshot()
	if len(pending) != inventory.MaxClaimedRootsPerAgent+1 || dropped[facts.ID] != 0 {
		t.Fatalf("round-robin over %d roots: %d buffered, %d dropped; want all buffered, none dropped yet",
			inventory.MaxClaimedRootsPerAgent+1, len(pending), dropped[facts.ID])
	}
	for round := 0; round < 3; round++ {
		for i := inventory.MaxClaimedRootsPerAgent + 2; i <= agentIdentityRecorderMaxRootsPerAgent+3; i++ {
			r.observe(root(i), "", false)
		}
	}
	pending, dropped, _ = r.snapshot()
	if len(pending) != agentIdentityRecorderMaxRootsPerAgent || dropped[facts.ID] != 3 {
		t.Fatalf("past the buffer: %d buffered, %d dropped; want %d buffered and each of the 3 extra roots counted once",
			len(pending), dropped[facts.ID], agentIdentityRecorderMaxRootsPerAgent)
	}
	if err := r.flush(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	rows, total, err := store.ListAgentIdentities(context.Background(), inventory.AgentIdentityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	want := int64(3 + agentIdentityRecorderMaxRootsPerAgent - inventory.MaxClaimedRootsPerAgent)
	if total != inventory.MaxClaimedRootsPerAgent || rows[0].DroppedRoots != want {
		t.Fatalf("stored %d rows, dropped_roots %d; want the %d newest roots and %d dropped", total, rows[0].DroppedRoots,
			inventory.MaxClaimedRootsPerAgent, want)
	}
}

// Review of #1555: LLM-proxy traffic names no config root. It joins its
// session's claimed root and adds no default-root row next to claimed roots.
func TestAgentIdentityProxyTrafficAddsNoDefaultRootNextToClaimedRoots(t *testing.T) {
	r := newAgentIdentityRecorder()
	facts := agentIdentityFacts{ID: "agt-00000000000000d2", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	claimed := facts
	claimed.InstallHint = "/home/a/codex-work"
	r.observe(claimed, "s-work", true)
	r.observeTraffic(facts)
	pending, _, _ := r.snapshot()
	if row, listed := pending[inventory.AgentIdentityKey{AgentID: facts.ID}]; listed {
		t.Fatalf("proxy traffic added a default-root row %+v next to the claimed root", row)
	}
	if got := r.withSessionRoot(facts, "s-work", ""); got.InstallHint != claimed.InstallHint {
		t.Fatalf("traffic of session s-work joined root %q, want %q", got.InstallHint, claimed.InstallHint)
	}
	if got := r.withSessionRoot(facts, "", "s-work"); got.InstallHint != claimed.InstallHint {
		t.Fatalf("a child of s-work joined root %q, want %q", got.InstallHint, claimed.InstallHint)
	}
	sandbox := facts
	sandbox.InstallFP = "openshell-sandbox:sbx-1"
	if got := r.withSessionRoot(sandbox, "s-work", ""); got.InstallHint != "" {
		t.Fatalf("a sandbox root took the claimed root %q", got.InstallHint)
	}
	proxyOnly := facts
	proxyOnly.ID = "agt-00000000000000d3"
	r.observeTraffic(proxyOnly)
	pending, _, _ = r.snapshot()
	if _, listed := pending[inventory.AgentIdentityKey{AgentID: proxyOnly.ID}]; !listed {
		t.Fatal("an agent seen only through the proxy has no default-root row")
	}
}

// Review of #1555: the proxy agent and model spans carry the identity of the
// request (the draft passed a pointer to the input pointer, so nothing was set).
func TestProxySpansCarryTheAgentIdentityFacts(t *testing.T) {
	const id = "agt-00000000000000f1"
	facts := proxyV8Facts{agentIdentity: id, agentFacts: agentIdentityV8FactsFromIdentity(id, AgentIdentity{
		IdentityID: id, IdentityVerified: true, InstallRoot: "/home/a/.codex", ClaimedRoot: "/home/a/codex-work",
	})}
	var agent observability.SpanAgentInvokeInput
	applyProxyV8FactsToAgent(&agent, facts, "")
	var model observability.SpanModelChatInput
	applyProxyV8FactsToModel(&model, facts)
	for name, got := range map[string][3]string{
		"agent": {optionalText(agent.DefenseClawAgentIdentityID), optionalText(agent.DefenseClawAgentInstallRoot), optionalText(agent.DefenseClawAgentInstallClaimedRoot)},
		"model": {optionalText(model.DefenseClawAgentIdentityID), optionalText(model.DefenseClawAgentInstallRoot), optionalText(model.DefenseClawAgentInstallClaimedRoot)},
	} {
		if got != [3]string{id, "/home/a/.codex", "/home/a/codex-work"} {
			t.Fatalf("%s span identity = %v", name, got)
		}
	}
	if verified, ok := agent.DefenseClawAgentIdentityVerified.Get(); !ok || !verified {
		t.Fatalf("agent span identity.verified = %v (%v)", verified, ok)
	}
}

func optionalText(o observability.Optional[string]) string {
	v, _ := o.Get()
	return v
}

// Review of #1555: an OTLP sender cannot supply the verified identity
// attributes; host.id is removed from the leaf like user.id.
func TestOTLPImportRefusesSenderIdentityAttributes(t *testing.T) {
	for _, key := range []string{
		"defenseclaw.agent.identity.verified", "defenseclaw.agent.install.root", "defenseclaw.agent.install.claimed_root",
	} {
		index := newOTLPTypedAttributeIndex([]*commonpb.KeyValue{{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "x"}}}})
		if !unverifiedOTLPIdentityClaimV8(index) {
			t.Fatalf("a sender-supplied %s is accepted", key)
		}
	}
	record := &logspb.LogRecord{Attributes: []*commonpb.KeyValue{
		{Key: "host.id", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: strings.Repeat("a", 64)}}},
		{Key: "event.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "codex.user_prompt"}}},
	}}
	leaf := otlpDecodedLeaf{signal: otelSignalLogs, logRecord: record, leafAttributes: newOTLPTypedAttributeIndex(record.Attributes)}
	leaf = withoutSenderUserIDV8(leaf)
	if _, state := leaf.attributes().lookup("host.id"); state != otlpTypedAttributeAbsent || len(leaf.logRecord.Attributes) != 1 {
		t.Fatalf("host.id kept on the imported leaf: %v", leaf.logRecord.Attributes)
	}
	// A native projected body maps no sender host.id or user.id either.
	if !senderStrippedOTLPKeyV8("host.id") || !senderStrippedOTLPKeyV8("user.id") || senderStrippedOTLPKeyV8("defenseclaw.agent.identity.id") {
		t.Fatal("the native body mapper keeps a sender host.id or drops another field")
	}
}

// Review of #1555, round 3: the recorder state that outlives a flush window.
func TestAgentIdentityClaimedRootStateAcrossFlushes(t *testing.T) {
	store, err := inventory.NewInventoryStore(filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	facts := agentIdentityFacts{ID: "agt-00000000000000e1", UserID: "1001", Connector: "codex", InstallFP: "/home/a/.codex", MachineHash: "m"}
	claimed := facts
	claimed.InstallHint = "/home/a/codex-work"

	// Proxy traffic after the claimed root was written adds no default root.
	r := newAgentIdentityRecorder()
	r.observe(claimed, "s-work", true)
	if err := r.flush(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	r.observeTraffic(facts)
	if pending, _, _ := r.snapshot(); len(pending) != 0 {
		t.Fatalf("proxy traffic after a flush added %+v", pending)
	}

	// A session the root counted in an earlier window is not counted again.
	r.observe(claimed, "s-work", false)
	pending, _, _ := r.snapshot()
	if row := pending[inventory.AgentIdentityKey{AgentID: facts.ID, ClaimedRootKey: "/home/a/codex-work"}]; row.SessionsSeen != 0 {
		t.Fatalf("a written session counted again on its root: %+v", row)
	}
	r.observe(claimed, "s-next", false)
	pending, _, _ = r.snapshot()
	if row := pending[inventory.AgentIdentityKey{AgentID: facts.ID, ClaimedRootKey: "/home/a/codex-work"}]; row.SessionsSeen != 1 {
		t.Fatalf("a new session of the root is not counted: %+v", row)
	}

	// A session whose root overflowed the buffer was not counted, so it
	// counts once its root is buffered in a later window.
	full := newAgentIdentityRecorder()
	rootOf := func(i int) agentIdentityFacts {
		f := facts
		f.ID = "agt-00000000000000e3"
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	for i := 1; i <= agentIdentityRecorderMaxRootsPerAgent; i++ {
		full.observe(rootOf(i), "", false)
	}
	late := rootOf(agentIdentityRecorderMaxRootsPerAgent + 1)
	full.observe(late, "s-late", true)
	full.take()
	full.observe(late, "s-late", false)
	pending, _, _ = full.snapshot()
	if row := pending[inventory.AgentIdentityKey{AgentID: late.ID, ClaimedRootKey: agentidentity.NormalizeInstallFP(late.InstallHint)}]; row.SessionsSeen != 1 {
		t.Fatalf("a session first seen past the buffer bound is not counted on its root: %+v", row)
	}

	// Proxy traffic first, then only claimed-root hooks: the proxy's default
	// row is not refreshed again after the window.
	p := newAgentIdentityRecorder()
	proxyFirst := facts
	proxyFirst.ID = "agt-00000000000000e4"
	p.observeTraffic(proxyFirst)
	viaHook := claimed
	viaHook.ID = proxyFirst.ID
	p.observe(viaHook, "s-hook", true)
	p.take()
	p.observeTraffic(proxyFirst)
	if pending, _, _ := p.snapshot(); len(pending) != 0 {
		t.Fatalf("proxy traffic marked a default root the hooks never ran: %+v", pending)
	}

	// A root that overflowed the in-flight window is no drop once the failed
	// write puts it back.
	f := newAgentIdentityRecorder()
	rootF := func(prefix string, i int) agentIdentityFacts {
		x := facts
		x.ID = "agt-00000000000000e5"
		x.InstallHint = fmt.Sprintf("/home/a/%s-%02d", prefix, i)
		return x
	}
	for i := 1; i <= agentIdentityRecorderMaxRootsPerAgent; i++ {
		f.observe(rootF("a", i), "", false)
	}
	fb, fe, fs, fd, fo := f.take()
	for i := 1; i <= agentIdentityRecorderMaxRootsPerAgent; i++ {
		f.observe(rootF("b", i), "", false)
	}
	f.observe(rootF("a", 1), "", false)
	if _, got, _ := f.snapshot(); got["agt-00000000000000e5"] != 1 {
		t.Fatalf("in-flight overflow counted %d, want 1", got["agt-00000000000000e5"])
	}
	f.restore(fb, fe, fs, fd, fo)
	if _, got, _ := f.snapshot(); got["agt-00000000000000e5"] != 0 {
		t.Fatalf("a root the failed write put back still counts as dropped: %d", got["agt-00000000000000e5"])
	}

	// A failed write keeps the overflow root counted once.
	o := newAgentIdentityRecorder()
	root := func(i int) agentIdentityFacts {
		f := facts
		f.ID = "agt-00000000000000e2"
		f.InstallHint = fmt.Sprintf("/home/a/codex-%02d", i)
		return f
	}
	for i := 1; i <= agentIdentityRecorderMaxRootsPerAgent+1; i++ {
		o.observe(root(i), "", false)
	}
	batch, excluded, subagents, dropped, overflow := o.take()
	o.restore(batch, excluded, subagents, dropped, overflow)
	o.observe(root(agentIdentityRecorderMaxRootsPerAgent+1), "", false)
	if _, got, _ := o.snapshot(); got["agt-00000000000000e2"] != 1 {
		t.Fatalf("overflow root after a failed write counted %d times, want 1", got["agt-00000000000000e2"])
	}
}
