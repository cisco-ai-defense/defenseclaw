// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/otlp"
	"github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	collectortracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

const aoFixtureEmail = "fixture.person@example.com"

func TestAOActivityAndControlSendSameSurface(t *testing.T) {
	for _, project := range []string{"openai.codex", "github.copilot"} {
		t.Run(project, func(t *testing.T) {
			testAOActivityAndControlSendSameSurface(t, project, http.StatusServiceUnavailable)
		})
	}
}

func TestAORemintsDistinctRejectedCMIDs(t *testing.T) {
	testAOActivityAndControlSendSameSurface(t, "openai.codex", http.StatusUnauthorized)
}

func testAOActivityAndControlSendSameSurface(t *testing.T, project string, initialStatus int) {
	t.Helper()
	const destination = "managed-ao-test"
	surface := "urn:cisco:defenseclaw:v1:cmid:Device-A:product:" + project
	const expired = "fixture-cmid"
	const refreshed = "fixture-cmid-refreshed"
	const refreshedAgain = "fixture-cmid-refreshed-again"
	rotate := initialStatus == http.StatusUnauthorized
	wantRequests, wantInvalidations := 5, 0
	if rotate {
		wantRequests, wantInvalidations = 6, 2
	}
	provider := &testProvider{token: expired, fresh: refreshed}
	requests := make(chan *collectortracepb.ExportTraceServiceRequest, wantRequests)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		index := len(requests)
		expectedToken := expired
		if rotate && index > 0 {
			expectedToken = refreshed
			if index >= 3 {
				expectedToken = refreshedAgain
			}
		}
		if request.Method != http.MethodPost || request.URL.Path != "/v1/traces" ||
			request.Header.Get("Authorization") != "Bearer "+expectedToken ||
			request.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("AO request did not use the CMID-authenticated OTLP traces contract")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		message := new(collectortracepb.ExportTraceServiceRequest)
		if err != nil || proto.Unmarshal(body, message) != nil {
			t.Error("AO request did not contain an OTLP export")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if bytes.Contains(body, []byte(aoFixtureEmail)) {
			t.Error("AO export contains a raw email from the prompt")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requests <- message:
		default:
			t.Error("unexpected extra AO export")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if index == 0 {
			w.WriteHeader(initialStatus)
			return
		}
		if rotate && index == 2 {
			provider.mu.Lock()
			provider.fresh = refreshedAgain
			provider.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	resolver := &testResolver{provider: provider}
	if adapter, err := NewAOTraceAdapter(t.Context(), cfg.AIDefense2(), nil, resolver, nil); adapter != nil || err != nil {
		t.Fatalf("AID 1.0 should not prepare an AO adapter: %v, %v", adapter, err)
	}
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	cfg, err := cfg.DeepCopy()
	if err != nil {
		t.Fatal(err)
	}
	factory, err := otlp.Prepare(t.Context(), otlp.Config{
		Destination: destination, Protocol: otlp.ProtocolHTTPProtobuf, Endpoint: server.URL,
		Selected: []observability.Signal{observability.SignalTraces}, Timeout: 5 * time.Second,
		TLS:           otlp.TLSConfig{CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})},
		NetworkSafety: otlp.NetworkSafety{AllowPrivateNetworks: true},
		Batch: otlp.BatchConfig{
			MaxQueueSize: 4, MaxQueueBytes: 1 << 20, MaxExportBatchSize: 1,
			MaxExportBatchBytes: 1 << 20, ScheduledDelay: time.Millisecond,
		},
	}, otlp.Dependencies{})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewAOTraceAdapter(t.Context(), cfg.AIDefense2(), factory, resolver, nil)
	if err != nil || adapter == nil {
		t.Fatalf("prepare AO adapter: %v", err)
	}
	dispatcher, err := delivery.NewDispatcher(delivery.Config{
		Destination: destination, Enabled: true,
		MaxQueueItems: 5, MaxQueueBytes: 1 << 20, MaxBatchItems: 1, MaxBatchBytes: 1 << 20,
		ScheduledDelay: time.Millisecond, AttemptTimeout: 5 * time.Second,
		Retry: delivery.RetryPolicy{MaxAttempts: 2, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
	}, adapter)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.Activate()
	for _, record := range aoTestSpans(t, surface, project) {
		payload := aoTestPayload(t, record)
		if result := dispatcher.Enqueue(payload); !result.Accepted() {
			t.Fatalf("enqueue AO span: %+v", result)
		}
	}
	// Conflicting catalog attribution must stop before attaching the bearer.
	mismatchedProject := aoTestSpans(t, surface, "anysphere.cursor")[0]
	if result := dispatcher.Enqueue(aoTestPayload(t, mismatchedProject)); !result.Accepted() {
		t.Fatalf("enqueue mismatched fixture: %+v", result)
	}
	if err := dispatcher.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantRetried, wantFailed := uint64(1), uint64(2)
	if rotate {
		// Credential reminting happens inside the adapter, so only the
		// deliberately rejected projection increments the dispatcher failure.
		wantRetried, wantFailed = 0, 1
	}
	if counters := dispatcher.Counters(); counters.Accepted != 5 || counters.Delivered != 4 ||
		counters.Retried != wantRetried || counters.Dropped != 0 ||
		counters.Rejected != 1 || counters.Failed != wantFailed {
		t.Fatalf("AO delivery counters = %+v, want accepted=5 delivered=4 retried=%d rejected=1 failed=%d",
			counters, wantRetried, wantFailed)
	}
	if err := dispatcher.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if attempts := resolver.calls.Load(); attempts != int64(wantRequests) || len(requests) != wantRequests {
		t.Fatalf("CMID resolutions = %d, proxy requests = %d, want %d", attempts, len(requests), wantRequests)
	}
	if _, invalidations := provider.snapshot(); invalidations != wantInvalidations {
		t.Fatalf("CMID invalidations = %d, want %d", invalidations, wantInvalidations)
	}
	firstActivity := <-requests
	activity := <-requests
	control := <-requests
	if rotate && !proto.Equal(control, <-requests) {
		t.Fatal("the credential retry changed the control span or its destination")
	}
	if !proto.Equal(firstActivity, activity) {
		t.Fatal("retry changed the activity span or its destination")
	}
	for _, item := range []struct {
		request *collectortracepb.ExportTraceServiceRequest
		idKey   string
		content map[string]string
	}{
		{activity, "agent_surface_id", map[string]string{
			"gen_ai.input.messages": "List the local files", "gen_ai.output.messages": "One file found",
		}},
		{control, "agent_control.agent_surface_id", nil},
		{<-requests, "agent_surface_id", map[string]string{
			"gen_ai.tool.call.arguments": "test.txt", "gen_ai.tool.call.result": "one line",
			"input.value": "test.txt", "output.value": "one line",
		}},
		{<-requests, "agent_surface_id", map[string]string{
			"gen_ai.tool.call.arguments": "test.txt", "gen_ai.tool.call.result": "",
			"input.value": "test.txt", "output.value": "",
		}},
	} {
		resources := item.request.GetResourceSpans()
		if len(resources) != 1 || len(resources[0].GetScopeSpans()) != 1 || len(resources[0].GetScopeSpans()[0].GetSpans()) != 1 {
			t.Fatal("expected exactly one projected span per request")
		}
		resource := resources[0]
		if got := aoFixtureAttribute(resource.GetResource().GetAttributes(), "splunk_ao.project.name"); got != project {
			t.Fatalf("AO project = %q, want %q", got, project)
		}
		if got := aoFixtureAttribute(resource.GetResource().GetAttributes(), "splunk_ao.logstream.name"); got != "default" {
			t.Fatalf("AO stream = %q, want default", got)
		}
		span := resource.GetScopeSpans()[0].GetSpans()[0]
		assertAODiagnosticPrefixes(t, resource, span)
		if got := aoFixtureAttribute(span.GetAttributes(), item.idKey); got != surface {
			t.Fatalf("%s = %q, want %q", item.idKey, got, surface)
		}
		if got := aoFixtureAttribute(span.GetAttributes(), "splunk_ao.project.name"); got != "" {
			t.Fatal("AO routing leaked into span attributes")
		}
		if item.idKey == "agent_control.agent_surface_id" {
			assertAOControlPayload(t, span, surface)
		} else {
			if got := aoFixtureAttribute(span.GetAttributes(), "agent_control.outcome"); got != "completed" {
				t.Errorf("AO activity outcome = %q, want completed", got)
			}
			if aoFixtureAttribute(span.GetAttributes(), "galileo.span.kind") == "control" {
				t.Error("renamed fields must preserve the activity span type")
			}
		}
		if item.request == activity {
			events, links := span.GetEvents(), span.GetLinks()
			if len(events) != 1 || events[0].GetName() != "guardrail.decision" ||
				aoFixtureAttribute(events[0].GetAttributes(), "agent_control.guardrail.decision") != "allow" ||
				len(links) != 1 || aoFixtureAttribute(links[0].GetAttributes(), "agent_control.link.relation") != "caused_by" {
				t.Error("AO activity export must retain the event and link with renamed attributes")
			}
		}
		for key, want := range item.content {
			got := aoFixtureValue(span.GetAttributes(), key)
			if want == "" {
				if got != nil {
					t.Errorf("AO output includes %s when no tool result was observed", key)
				}
				continue
			}
			if got == nil || !strings.Contains(got.String(), want) {
				t.Errorf("AO export missing captured %s, got %v, want content %q", key, got, want)
			}
		}
	}
}

func assertAODiagnosticPrefixes(t *testing.T, resource *tracepb.ResourceSpans, span *tracepb.Span) {
	t.Helper()
	resourceAttrs := resource.GetResource().GetAttributes()
	scopeAttrs := resource.GetScopeSpans()[0].GetScope().GetAttributes()
	if aoFixtureValue(resourceAttrs, "agent_control.instance.id") == nil ||
		aoFixtureValue(scopeAttrs, "agent_control.trace.schema_version") == nil {
		t.Error("AO export must retain renamed resource and scope attributes")
	}
	attributeSets := [][]*commonpb.KeyValue{
		span.GetAttributes(), resourceAttrs, scopeAttrs,
	}
	for _, event := range span.GetEvents() {
		if strings.HasPrefix(event.GetName(), "defenseclaw.") {
			t.Errorf("AO export carries local event %s", event.GetName())
		}
		attributeSets = append(attributeSets, event.GetAttributes())
	}
	for _, link := range span.GetLinks() {
		attributeSets = append(attributeSets, link.GetAttributes())
	}
	for _, attributes := range attributeSets {
		seen := make(map[string]bool, len(attributes))
		for _, attribute := range attributes {
			key := attribute.GetKey()
			if strings.HasPrefix(key, "defenseclaw.") || seen[key] {
				t.Errorf("AO export carries a local or duplicate key %s", key)
			}
			seen[key] = true
		}
	}
}

func assertAOControlPayload(t *testing.T, span *tracepb.Span, surface string) {
	t.Helper()
	wantStrings := map[string]string{
		"galileo.span.kind":                        "control",
		"gen_ai.conversation.id":                   "session-1",
		"agent_control.agent_name":                 "fixture-agent",
		"agent_control.agent_surface_id":           surface,
		"agent_control.enforcement_point.name":     "endpoint_agent",
		"agent_control.control_name":               "inspection",
		"agent_control.action":                     "deny",
		"agent_control.outcome":                    "BLOCK",
		"agent_control.check_stage":                "pre",
		"agent_control.selector_path":              "input",
		"agent_control.applies_to":                 "tool_call",
		"agent_control.destination_tool.name":      "read_file",
		"agent_control.guardrail.action":           "block",
		"agent_control.guardrail.decision":         "block",
		"agent_control.guardrail.direction":        "tool",
		"agent_control.guardrail.effective_action": "block",
		"agent_control.guardrail.mode":             "enforce",
		"agent_control.guardrail.name":             "inspection",
		"agent_control.guardrail.phase":            "finalize",
		"agent_control.guardrail.raw_action":       "block",
		"agent_control.guardrail.reason":           "fixture diagnostic reason",
		"agent_control.guardrail.rule_id":          "fixture-rule",
		"agent_control.guardrail.severity":         "HIGH",
		"agent_control.guardrail.stage":            "finalize",
		"agent_control.guardrail.target_type":      "tool_call",
	}
	attributes := span.GetAttributes()
	for key, want := range wantStrings {
		if got := aoFixtureAttribute(attributes, key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if !aoFixtureValue(attributes, "agent_control.matched").GetBoolValue() {
		t.Error("AO control span did not report its matched rule")
	}
	if duration := aoFixtureValue(attributes, "agent_control.execution_duration_ms"); duration.GetDoubleValue() != 12.5 {
		t.Errorf("unexpected AO control duration: %v", duration)
	}
	if confidence := aoFixtureValue(attributes, "agent_control.confidence"); confidence.GetDoubleValue() != 0.75 {
		t.Errorf("unexpected AO control confidence: %v", confidence)
	}
	if duration := aoFixtureValue(attributes, "agent_control.guardrail.latency_ms"); duration.GetDoubleValue() != 12.5 {
		t.Errorf("unexpected renamed control latency: %v", duration)
	}
	if count, ok := aoFixtureValue(attributes, "agent_control.guardrail.finding_count").GetValue().(*commonpb.AnyValue_IntValue); !ok || count.IntValue != 0 {
		t.Error("AO control export must preserve its integer finding count")
	}
	if wouldBlock, ok := aoFixtureValue(attributes, "agent_control.guardrail.would_block").GetValue().(*commonpb.AnyValue_BoolValue); !ok || wouldBlock.BoolValue {
		t.Error("AO control export must preserve its false would-block flag")
	}
	if rules := aoFixtureValue(attributes, "agent_control.guardrail.rule_ids").GetArrayValue().GetValues(); len(rules) != 1 || rules[0].GetStringValue() != "fixture-rule" {
		t.Errorf("unexpected renamed rule IDs: %v", rules)
	}
	if events := span.GetEvents(); len(events) != 1 || events[0].GetName() != "agent_control.guardrail.block" ||
		aoFixtureAttribute(events[0].GetAttributes(), "agent_control.guardrail.severity") != "HIGH" {
		t.Error("AO control export must preserve its renamed block event")
	}
	if span.GetStatus().GetMessage() != "" ||
		span.GetStatus().GetCode() != tracepb.Status_STATUS_CODE_ERROR {
		t.Error("AO control must retain its status code without exporting the status description")
	}
}

func aoTestPayload(t *testing.T, record observability.Record) delivery.Payload {
	t.Helper()
	engine, err := redaction.NewEngine(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := redaction.BuiltInProfile(redaction.ProfileSensitive)
	projection, _, err := engine.Project(record, profile)
	if err != nil {
		t.Fatal(err)
	}
	body, err := projection.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := delivery.NewPayload(body, delivery.RoutingIdentity{
		RecordID: record.RecordID(), Bucket: string(record.Bucket()), Signal: string(record.Signal()),
		EventName: string(record.EventName()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func aoTestSpans(t *testing.T, surface, project string) []observability.Record {
	t.Helper()
	builder, err := observability.NewFamilyBuilder(observability.ClockFunc(time.Now), observability.TimeOrderedOccurrenceIDs)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(spanID string) observability.FamilyEnvelopeInput {
		return observability.FamilyEnvelopeInput{
			Source:      observability.SourceGateway,
			Correlation: observability.Correlation{TraceID: strings.Repeat("a", 32), SpanID: spanID},
			Provenance: observability.FamilyProvenanceInput{
				Producer: "gateway.test", BinaryVersion: "8.0.0", ConfigGeneration: 1, ConfigDigest: strings.Repeat("a", 64),
			},
		}
	}
	const start = 1_783_278_000_000_000_000
	const end = start + 1_000_000
	textParts := func(content string) observability.TelemetryStructuredGenAIMessageParts {
		return observability.TelemetryStructuredGenAIMessageParts{Items: []observability.TelemetryStructuredGenAIMessagePart{
			observability.TelemetryStructuredArmGenAIMessagePartText{Value: observability.TelemetryStructuredGenAITextPart{Content: content}},
		}}
	}
	activityEvent, err := observability.NewSpanModelChatGuardrailDecisionEvent(observability.SpanModelChatGuardrailDecisionEventInput{
		TimeUnixNano: end, DefenseClawGuardrailDecision: observability.Present("allow"),
	})
	if err != nil {
		t.Fatalf("build activity event: %v", err)
	}
	activityLink, err := observability.NewSpanModelChatCausedByLink(observability.SpanModelChatCausedByLinkInput{
		TraceID: strings.Repeat("b", 32), SpanID: strings.Repeat("b", 16),
	})
	if err != nil {
		t.Fatalf("build activity link: %v", err)
	}
	activity, err := builder.BuildSpanModelChat(observability.SpanModelChatInput{
		Envelope: envelope(strings.Repeat("1", 16)), Kind: "CLIENT", Outcome: observability.OutcomeCompleted,
		StartTimeUnixNano: start, EndTimeUnixNano: end, Status: observability.NewTraceStatusOK(),
		Events: []observability.TraceEventInput{activityEvent}, Links: []observability.TraceLinkInput{activityLink},
		Resource:            observability.TraceResourceInput{SchemaURL: "https://opentelemetry.io/schemas/1.42.0"},
		ResourceServiceName: "defenseclaw", ResourceServiceNamespace: "cisco.ai-defense",
		ResourceServiceInstanceID: "instance-1", ResourceDefenseClawInstanceID: "instance-1",
		ResourceDeploymentEnvironmentName: "test", AgentSurfaceID: observability.Present(surface),
		ProjectName: observability.Present(project), GenAIOperationName: observability.Present("chat"),
		GenAIProviderName: observability.Present("openai"), GenAIRequestModel: "gpt-test",
		DefenseClawTelemetryInputReported: true, DefenseClawContentInputState: "preserved",
		DefenseClawTelemetryOutputReported: true, DefenseClawContentOutputState: "preserved",
		GenAIInputMessages: observability.Present(observability.TelemetryStructuredGenAIInputMessages{
			Items: []observability.TelemetryStructuredGenAIChatMessage{{Role: "user", Parts: textParts("List the local files for " + aoFixtureEmail)}},
		}),
		GenAIOutputMessages: observability.Present(observability.TelemetryStructuredGenAIOutputMessages{
			Items: []observability.TelemetryStructuredGenAIOutputMessage{{Role: "assistant", Parts: textParts("One file found")}},
		}),
		ConditionOperationTerminal: true,
	})
	if err != nil {
		t.Fatalf("build activity fixture: %v", err)
	}
	diagnosticEvent, err := observability.NewSpanGuardrailApplyDefenseClawGuardrailBlockEvent(
		observability.SpanGuardrailApplyDefenseClawGuardrailBlockEventInput{
			TimeUnixNano: end, DefenseClawGuardrailRuleID: observability.Present("fixture-rule"),
			DefenseClawGuardrailSeverity: observability.Present("HIGH"),
		},
	)
	if err != nil {
		t.Fatalf("build local diagnostic event: %v", err)
	}
	control, err := builder.BuildSpanGuardrailApply(observability.SpanGuardrailApplyInput{
		Envelope: envelope(strings.Repeat("2", 16)), Kind: "INTERNAL", Outcome: observability.OutcomeBlocked,
		StartTimeUnixNano: start, EndTimeUnixNano: end,
		Status:              observability.NewTraceStatusError(observability.Present("fixture diagnostic reason")),
		Events:              []observability.TraceEventInput{diagnosticEvent},
		Resource:            observability.TraceResourceInput{SchemaURL: "https://opentelemetry.io/schemas/1.42.0"},
		ResourceServiceName: "defenseclaw", ResourceServiceNamespace: "cisco.ai-defense",
		ResourceServiceInstanceID: "instance-1", ResourceDefenseClawInstanceID: "instance-1",
		ResourceDeploymentEnvironmentName: "test", AgentSurfaceID: observability.Present(surface),
		ProjectName: observability.Present(project), DefenseClawGuardrailName: "inspection",
		GenAIConversationID: observability.Present("session-1"), GenAIAgentName: observability.Present("fixture-agent"),
		GenAIToolName:                  observability.Present("read_file"),
		DefenseClawGuardrailTargetType: "tool_call", DefenseClawGuardrailEffectiveAction: observability.Present("block"),
		DefenseClawGuardrailAction:       observability.Present("block"),
		DefenseClawGuardrailDecision:     observability.Present("block"),
		DefenseClawGuardrailDirection:    observability.Present("tool"),
		DefenseClawGuardrailRawAction:    observability.Present("block"),
		DefenseClawGuardrailMode:         observability.Present("enforce"),
		DefenseClawGuardrailPhase:        observability.Present("finalize"),
		DefenseClawGuardrailStage:        observability.Present("finalize"),
		DefenseClawGuardrailRuleID:       observability.Present("fixture-rule"),
		DefenseClawGuardrailSeverity:     observability.Present("HIGH"),
		DefenseClawGuardrailReason:       observability.Present("fixture diagnostic reason"),
		DefenseClawGuardrailLatencyMs:    observability.Present(12.5),
		DefenseClawGuardrailConfidence:   observability.Present(0.75),
		DefenseClawGuardrailRuleIds:      observability.Present([]string{"fixture-rule"}),
		DefenseClawGuardrailFindingCount: observability.Present(int64(0)),
		DefenseClawGuardrailWouldBlock:   observability.Present(false),
		ConditionOperationTerminal:       true,
	})
	if err != nil {
		t.Fatalf("build control fixture: %v", err)
	}
	tool := observability.SpanToolExecuteInput{
		Envelope: envelope(strings.Repeat("3", 16)), Kind: "INTERNAL", Outcome: observability.OutcomeCompleted,
		StartTimeUnixNano: start, EndTimeUnixNano: end, Status: observability.NewTraceStatusOK(),
		Resource:            observability.TraceResourceInput{SchemaURL: "https://opentelemetry.io/schemas/1.42.0"},
		ResourceServiceName: "defenseclaw", ResourceServiceNamespace: "cisco.ai-defense",
		ResourceServiceInstanceID: "instance-1", ResourceDefenseClawInstanceID: "instance-1",
		ResourceDeploymentEnvironmentName: "test", AgentSurfaceID: observability.Present(surface),
		ProjectName: observability.Present(project), GenAIOperationName: observability.Present("execute_tool"),
		GenAIToolName: "read_file", GenAIToolCallID: observability.Present("tool-1"),
		DefenseClawToolStatus: observability.Present("completed"), DefenseClawToolProvider: observability.Present("hook"),
		DefenseClawTelemetryInputReported: true, DefenseClawContentInputState: "preserved",
		GenAIToolCallArguments: observability.Present(observability.TelemetryStructuredGenAIToolCallArguments{
			Entries: []observability.GenAIToolCallArgumentsEntryMemberInput{{
				Name: "file", Value: observability.TelemetryStructuredArmGenAICanonicalJSONString{Value: "test.txt"},
			}},
		}),
		DefenseClawTelemetryOutputReported: true, DefenseClawContentOutputState: "preserved",
		GenAIToolCallResult: observability.Present(observability.TelemetryStructuredGenAIToolCallResult{
			Entries: []observability.GenAIToolCallResultEntryMemberInput{{
				Name: "text", Value: observability.TelemetryStructuredArmGenAICanonicalJSONString{Value: "one line"},
			}},
		}),
		ConditionOperationTerminal: true,
	}
	withResult, err := builder.BuildSpanToolExecute(tool)
	if err != nil {
		t.Fatalf("build tool fixture with result: %v", err)
	}
	tool.Envelope = envelope(strings.Repeat("4", 16))
	tool.GenAIToolCallID = observability.Present("tool-2")
	tool.DefenseClawTelemetryOutputReported = false
	tool.DefenseClawContentOutputState = "not_reported"
	tool.GenAIToolCallResult = observability.Absent[observability.TelemetryStructuredGenAIToolCallResult]()
	withoutResult, err := builder.BuildSpanToolExecute(tool)
	if err != nil {
		t.Fatalf("build tool fixture without result: %v", err)
	}
	return []observability.Record{activity, control, withResult, withoutResult}
}

func aoFixtureAttribute(attributes []*commonpb.KeyValue, key string) string {
	return aoFixtureValue(attributes, key).GetStringValue()
}

func aoFixtureValue(attributes []*commonpb.KeyValue, key string) *commonpb.AnyValue {
	for _, attribute := range attributes {
		if attribute.GetKey() == key {
			return attribute.GetValue()
		}
	}
	return nil
}
