// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/pipeline"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	"github.com/defenseclaw/defenseclaw/internal/version"
	"go.opentelemetry.io/otel/trace"
)

const hookDecisionMetricsV8Producer = "gateway.hook.decision.metrics"

// hookDecisionLogResult is what became of one hook_decision record. Only a
// failed attempt can turn out differently on a retry, so a pending managed
// hook occurrence (agent_hook_pending.go) waits for its record only then.
type hookDecisionLogResult uint8

const (
	// hookDecisionLogFailed: the record could be kept and was not (the
	// runtime is not bound yet, the local write failed).
	hookDecisionLogFailed hookDecisionLogResult = iota
	// hookDecisionLogPersisted: the record is in the local store.
	hookDecisionLogPersisted
	// hookDecisionLogNotCollected: the collection policy for
	// guardrail.evaluation logs drops the record.
	hookDecisionLogNotCollected
	// hookDecisionLogUnbuildable: these facts never make a valid record.
	hookDecisionLogUnbuildable
)

// settled reports whether a retry cannot change the result.
func (result hookDecisionLogResult) settled() bool { return result != hookDecisionLogFailed }

func (a *APIServer) emitHookDecisionObservabilityV8(
	ctx context.Context,
	req agentHookRequest,
	resp agentHookResponse,
	env HookAuditEnvelope,
	panicked bool,
) hookDecisionLogResult {
	if a == nil || ctx == nil {
		return hookDecisionLogFailed
	}
	meta, connectorName, ok := a.hookDecisionMeta(ctx, req)
	if !ok {
		return hookDecisionLogUnbuildable
	}
	if req.pendingProvenance != nil {
		meta = req.pendingProvenance.decisionMeta(meta)
	}
	result := a.emitHookDecisionLogV8(ctx, req, resp, env, panicked, meta, connectorName)
	if !req.pendingRecovery {
		// The live call counted itself; recovery writes its record only.
		a.recordHookDecisionMetricsV8(ctx, req, resp, env, panicked, meta, connectorName)
	}
	return result
}

func (a *APIServer) emitHookDecisionLogV8(
	ctx context.Context,
	req agentHookRequest,
	resp agentHookResponse,
	env HookAuditEnvelope,
	panicked bool,
	meta llmEventMeta,
	connectorName string,
) hookDecisionLogResult {
	emitter := a.observabilityV8RuntimeEmitter()
	if emitter == nil {
		return hookDecisionLogFailed
	}
	connectorName = hookDecisionMetricConnector(connectorName)
	severity := observability.NormalizeSeverity(firstNonEmpty(resp.Severity, "NONE"))
	if !severity.Valid || !severity.Present {
		return hookDecisionLogUnbuildable
	}
	// A clean or INFO decision logs at INFO. A finding severity (LOW..CRITICAL)
	// has no log level, so the record's severity_text follows the security
	// severity, as scan findings do; forcing INFO hid MEDIUM alerts and
	// CRITICAL blocks behind severity_text INFO in Loki (GAP-1774).
	var logLevel observability.Optional[observability.LogLevel]
	switch {
	case severity.LogLevel != "":
		logLevel = observability.Present(severity.LogLevel)
	case severity.Severity == observability.SeverityInfo:
		logLevel = observability.Present(observability.LogLevelInfo)
	}
	result := hookDecisionResult(env, panicked)
	effectiveAction := normalizeHookActionLabel(resp.Action)
	auditEnvelope := audit.EnvelopeFromContext(ctx)
	sandboxID, sandboxName := hookV8Sandbox(auditEnvelope)
	classification := observability.ClassificationContext{
		Bucket: observability.BucketGuardrailEvaluation, EventName: observability.EventName(observability.TelemetryEventHookDecision),
		RawSeverity: string(severity.Severity), Enforced: env.Enforced,
		MandatoryFacts: observability.MandatoryFacts{EnforcedOutcome: env.Enforced},
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey(gatewaylog.EventHookDecision),
		classification,
		observability.SourceConnector,
		connectorName,
		observability.ProducerKey(gatewaylog.EventHookDecision),
	)
	if err != nil {
		return hookDecisionLogUnbuildable
	}
	outcome, emitErr := emitter.Emit(ctx, metadata, func(
		snapshot observabilityruntime.EmitContext,
		admission router.Admission,
	) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		inputMessages := observability.Absent[observability.TelemetryStructuredGenAIInputMessages]()
		if resp.InspectedContentPresent {
			inspectedContent := resp.InspectedContent
			if resp.RedactionEnabled == nil || *resp.RedactionEnabled {
				inspectedContent = redactInspectedTelemetryCredentials(inspectedContent)
			}
			messages, _, reported, _, contentOK := hookModelV8InputMessages(
				inspectedContent,
				int64(len(inspectedContent)),
				false,
			)
			if reported && contentOK {
				inputMessages = observability.Present(messages)
			}
		}
		// A pending occurrence's decision record has the ID recovery checks;
		// every other record takes the train's time-ordered IDs.
		ids := observability.TimeOrderedOccurrenceIDs
		if req.pendingOccurrenceID != "" {
			id := req.pendingOccurrenceID + "-decision"
			ids = observability.OccurrenceIDGeneratorFunc(func() (string, error) { return id, nil })
		}
		builder, buildErr := observability.NewFamilyBuilder(
			observability.ClockFunc(func() time.Time { return time.Now().UTC() }),
			ids,
		)
		if buildErr != nil {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		correlation := observability.Correlation{
			RunID: meta.RunID, RequestID: meta.RequestID, SessionID: meta.SessionID,
			TurnID: meta.TurnID, AgentID: meta.AgentID, PolicyID: meta.PolicyID,
			ToolInvocationID: meta.ToolID, ConnectorID: connectorName,
		}
		if spanContext := trace.SpanContextFromContext(ctx); spanContext.IsValid() {
			correlation.TraceID = spanContext.TraceID().String()
			correlation.SpanID = spanContext.SpanID().String()
		}
		envelope := observability.FamilyEnvelopeInput{
			Source: observability.SourceConnector, Connector: connectorName,
			Action: string(gatewaylog.EventHookDecision), Phase: meta.Phase,
			Correlation: correlation,
			Provenance: observability.FamilyProvenanceInput{
				Producer: "defenseclaw", BinaryVersion: version.Current().BinaryVersion,
				ConfigGeneration: int64(snapshot.Generation()), ConfigDigest: snapshot.Digest(),
			},
		}
		// A journaled call names the policy it was evaluated under, also
		// when a later gateway process writes its record.
		policy := req.pendingProvenance.decisionPolicyOr(ctx)
		managed := policy.sandbox
		var agentInstanceID observability.Optional[string]
		if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
			agentInstanceID = hookV8OptionalIdentifier(auditEnvelope.AgentInstanceID)
		}
		identityInput := observability.LogCompatHookDecisionInput{
			DefenseClawGuardrailProfileName: policy.profile.Name, DefenseClawGuardrailProfileDigest: policy.profile.Digest,
			DefenseClawPolicyEffectiveDigest: policy.digest, DefenseClawPolicyGeneration: policy.generation,
			DefenseClawGuardrailProfileMatch: policy.profile.Match, DefenseClawGuardrailProfileMatchedGroup: policy.profile.MatchedGroup, DefenseClawGuardrailProfileSelection: policy.profile.Selection,
			DefenseClawUserEnrollment: policy.enrollment,
			DefenseClawAgentSurface:   coworkSurfaceV8(ctx),
			Envelope:                  envelope, Severity: observability.Present(severity.Severity),
			LogLevel: logLevel, Outcome: hookDecisionV8Outcome(effectiveAction, result),
			DefenseClawRequestID:                hookV8OptionalIdentifier(meta.RequestID),
			DefenseClawTurnID:                   hookV8OptionalIdentifier(meta.TurnID),
			DefenseClawOperationID:              hookV8OptionalIdentifier(meta.OperationID),
			DefenseClawRunID:                    hookV8OptionalIdentifier(meta.RunID),
			UserID:                              hookV8OptionalIdentifier(meta.UserID),
			DefenseClawUserIDKind:               v8UserIDKind(meta.UserIDKind),
			DefenseClawUserName:                 v8UserName(meta.UserName, hookV8OptionalIdentifier),
			DefenseClawUserEmail:                v8UserEmail(meta.UserEmail),
			DefenseClawAgentInstanceID:          agentInstanceID,
			DefenseClawPolicyID:                 hookV8OptionalIdentifier(meta.PolicyID),
			DefenseClawDestinationApp:           hookV8OptionalIdentifier(meta.DestinationApp),
			GenAIConversationID:                 hookV8OptionalIdentifier(meta.SessionID),
			GenAIAgentID:                        hookV8OptionalIdentifier(meta.AgentID),
			GenAIAgentName:                      hookV8OptionalIdentifier(meta.AgentName),
			DefenseClawAgentType:                hookV8OptionalText(meta.AgentType, 4096),
			DefenseClawAgentRootID:              hookV8OptionalIdentifier(meta.RootAgentID),
			DefenseClawAgentParentID:            hookV8OptionalIdentifier(meta.ParentAgentID),
			DefenseClawAgentLineageProvenance:   hookV8OptionalLineageProvenance(meta.LineageProvenance),
			DefenseClawSessionRootID:            hookV8OptionalIdentifier(meta.RootSessionID),
			DefenseClawSessionParentID:          hookV8OptionalIdentifier(meta.ParentSessionID),
			DefenseClawAgentLifecycleID:         hookV8OptionalIdentifier(meta.LifecycleID),
			DefenseClawAgentExecutionID:         hookV8OptionalIdentifier(meta.ExecutionID),
			DefenseClawAgentDepth:               hookDecisionV8Depth(meta.AgentDepth),
			DefenseClawAgentLifecycleEvent:      hookV8OptionalText(meta.LifecycleEvent, 4096),
			DefenseClawAgentLifecycleState:      hookV8OptionalText(meta.LifecycleState, 4096),
			DefenseClawAgentPhase:               hookV8OptionalPhase(meta.Phase),
			DefenseClawAgentPhasePrevious:       hookV8OptionalPhase(meta.PreviousPhase),
			DefenseClawAgentPhaseCode:           hookV8OptionalPhaseCode(meta.Phase),
			DefenseClawAgentSequence:            hookV8OptionalPositiveInt64(meta.Sequence),
			DefenseClawSessionSource:            hookV8OptionalSessionSource(meta.SessionSource),
			DefenseClawSessionResumed:           hookV8OptionalSessionResumed(meta),
			DefenseClawEvaluationID:             hookV8OptionalIdentifier(resp.EvaluationID),
			DefenseClawHookEvent:                hookDecisionV8RequiredText(req.HookEventName, normalizeHookEventLabel(req.HookEventName)),
			DefenseClawHookResult:               result,
			DefenseClawGuardrailEffectiveAction: effectiveAction,
			DefenseClawGuardrailRawAction:       hookDecisionV8RequiredText(resp.RawAction, effectiveAction),
			DefenseClawSecuritySeverity:         string(severity.Severity),
			DefenseClawGuardrailMode:            hookDecisionV8Mode(resp.Mode),
			DefenseClawGuardrailWouldBlock:      resp.WouldBlock,
			DefenseClawGuardrailEnforced:        env.Enforced,
			DefenseClawConnectorStepIdx:         hookV8OptionalPositiveInt64(int64(env.StepIdx)),
			DefenseClawGuardrailLatencyMs:       observability.Present(max(float64(env.ElapsedMs), 0)),
			DefenseClawGuardrailReason:          hookV8OptionalText(hookSourceReasonForSink(ctx, resp), hookDecisionReasonMaxBytes),
			DefenseClawGuardrailRuleIds:         hookDecisionV8RuleIDs(resp.RuleIDs),
			DefenseClawGuardrailRuleNames:       hookDecisionV8RuleNames(resp.RuleNames),
			GenAIInputMessages:                  inputMessages,
			DefenseClawGuardrailJudgeFallback:   hookDecisionV8JudgeFallback(env),
			// The connector-hook facts local readers need, now that a benign
			// per-user allow keeps only this row (#1384, registry v4).
			DefenseClawHookRulePackDir:          hookV8OptionalText(env.RulePackDir, 8192),
			DefenseClawHookRawOrigin:            hookDecisionV8RawOrigin(env.RawOrigin),
			DefenseClawHookRawEventIds:          hookDecisionV8RuleIDs(env.RawEventIDs),
			DefenseClawHookSteeringIds:          hookDecisionV8RuleIDs(env.SteeringIDs),
			DefenseClawHookBodyBytes:            observability.Present(max(env.BodyBytes, 0)),
			DefenseClawHookBoundedPrefixReview:  hookDecisionV8BoundedPrefixReview(env),
			DefenseClawSandboxID:                sandboxID,
			DefenseClawSandboxName:              sandboxName,
			DefenseClawSandboxDriver:            managed.Driver,
			DefenseClawSandboxRegistrationID:    managed.RegistrationID,
			DefenseClawSandboxPolicyDigest:      managed.PolicyDigest,
			DefenseClawSandboxPolicyGeneration:  managed.PolicyGeneration,
			DefenseClawSandboxPolicyProvisional: managed.Provisional,
			DefenseClawOpenshellVersion:         managed.OpenShellVersion,
			DefenseClawOpenshellInstallMode:     managed.InstallMode,
			DefenseClawSubjectKey:               managed.SubjectKey,
		}
		agentIdentityV8FactsFromContext(ctx).applyTo(&identityInput)
		if sub := hookV8Substrate(ctx); sub.ActorUID.IsPresent() {
			identityInput.DefenseClawSandboxRuntime = sub.Runtime
			if sub.Driver.IsPresent() {
				identityInput.DefenseClawSandboxDriver = sub.Driver
			}
			identityInput.DefenseClawSandboxSubstrateAtespace = sub.Atespace
			identityInput.DefenseClawSandboxSubstrateActor = sub.Actor
			identityInput.DefenseClawSandboxSubstrateActorUid = sub.ActorUID
			identityInput.DefenseClawSandboxSubstrateTemplate = sub.Template
			identityInput.DefenseClawSandboxSubstrateBatchID = sub.BatchID
			identityInput.DefenseClawSandboxSubstrateKitVersion = sub.KitVersion
			identityInput.DefenseClawSandboxSubstrateParentUid = sub.ParentUID
			identityInput.DefenseClawSandboxSubstrateRunMode = sub.RunMode
			identityInput.AteActorUid = sub.ActorUID
		}
		meta.Identity.applyTo(&identityInput)
		meta.AvcAgent.applyTo(&identityInput)
		if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
			// Secure Client records keep the shape of main (#1092): its
			// connector-hook row stays local and holds these facts.
			identityInput.DefenseClawHookRulePackDir = observability.Absent[string]()
			identityInput.DefenseClawHookRawOrigin = observability.Absent[string]()
			identityInput.DefenseClawHookRawEventIds = observability.Absent[[]string]()
			identityInput.DefenseClawHookSteeringIds = observability.Absent[[]string]()
			identityInput.DefenseClawHookBodyBytes = observability.Absent[int64]()
			identityInput.DefenseClawHookBoundedPrefixReview = observability.Absent[bool]()
		}
		return builder.BuildLogCompatHookDecision(identityInput)
	})
	var pipelineErr *pipeline.Error
	switch {
	case emitErr == nil && outcome.LocalPersisted():
		return hookDecisionLogPersisted
	case emitErr == nil && outcome.Admission() == router.AdmissionDrop:
		// Collection is off for this record (a managed-only projection
		// included): no retry keeps it locally.
		return hookDecisionLogNotCollected
	case errors.As(emitErr, &pipelineErr) && pipelineErr.Code() == pipeline.ErrorRecordBuild:
		return hookDecisionLogUnbuildable
	}
	return hookDecisionLogFailed
}

func hookDecisionV8RawOrigin(origin string) observability.Optional[string] {
	if origin != "hook" {
		return observability.Absent[string]()
	}
	return observability.Present(origin)
}

func hookDecisionV8BoundedPrefixReview(env HookAuditEnvelope) observability.Optional[bool] {
	if env.Extra["bounded_prefix_review"] != "true" {
		return observability.Absent[bool]()
	}
	return observability.Present(true)
}

// hookDecisionResult is the result every sink of a hook decision carries:
// panic when the evaluator panicked or the decision's audit envelope
// recorded a panic recovered elsewhere on the call (finalizeAgentHookAnswer),
// else ok. The hook_decision log and the hook invocation and latency metrics
// read it, so they agree with the audit row and the span.
func hookDecisionResult(env HookAuditEnvelope, panicked bool) string {
	if panicked || env.Result == "panic" {
		return "panic"
	}
	return "ok"
}

func (a *APIServer) recordHookDecisionMetricsV8(
	ctx context.Context,
	req agentHookRequest,
	resp agentHookResponse,
	env HookAuditEnvelope,
	panicked bool,
	meta llmEventMeta,
	connectorName string,
) {
	emitter := a.observabilityV8RuntimeEmitter()
	runtime, ok := emitter.(hookLifecycleMetricV8Runtime)
	if !ok || runtime == nil {
		return
	}
	connectorName = hookDecisionMetricConnector(connectorName)
	meta.Source = connectorName
	// Preserve the compatibility projection previously applied inside the
	// legacy Provider. The generated builder owns validation, but the source
	// event still needs the same bounded dashboard label vocabulary.
	eventLabel := telemetry.NormalizeHookEventTypeLabel(normalizeHookEventLabel(req.HookEventName))
	decisionLabel := normalizeHookActionLabel(resp.Action)
	result := hookDecisionResult(env, panicked)
	reason := normalizeHookReasonLabel(resp.Action, resp.WouldBlock)
	if result == "panic" {
		reason = "panic"
	}
	severity := observability.NormalizeSeverity(firstNonEmpty(resp.Severity, "NONE"))
	if !severity.Valid || !severity.Present {
		return
	}
	observedAt := time.Now().UTC()
	latencyMillis := float64(env.ElapsedMs)
	if latencyMillis < 0 {
		latencyMillis = 0
	}
	toolLabel := hookMetricToolLabel(connectorName, req.HookEventName)
	items := []observabilityruntime.GeneratedMetricBatchItem{
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookInvocations,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookInvocations(
					observability.MetricDefenseClawConnectorHookInvocationsInput{
						Envelope: envelope, Value: 1,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricEventType: observability.Present(eventLabel),
						DefenseClawMetricReason:    observability.Present(reason),
						DefenseClawMetricResult:    observability.Present(result),
					},
				)
			}),
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookLatency,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookLatency(
					observability.MetricDefenseClawConnectorHookLatencyInput{
						Envelope: envelope, Value: latencyMillis,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricEventType: observability.Present(eventLabel),
						DefenseClawMetricReason:    observability.Present(reason),
						DefenseClawMetricResult:    observability.Present(result),
					},
				)
			}),
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawInspectEvaluations,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawInspectEvaluations(
					observability.MetricDefenseClawInspectEvaluationsInput{
						Envelope: envelope, Value: 1,
						DefenseClawMetricAction:     observability.Present(decisionLabel),
						DefenseClawConnectorSource:  observability.Present(connectorName),
						DefenseClawSecuritySeverity: observability.Present(string(severity.Severity)),
						DefenseClawMetricTool:       observability.Present(toolLabel),
					},
				)
			}),
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawInspectLatency,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawInspectLatency(
					observability.MetricDefenseClawInspectLatencyInput{
						Envelope: envelope, Value: latencyMillis,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricTool:      observability.Present(toolLabel),
					},
				)
			}),
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookOutcome,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookOutcome(
					observability.MetricDefenseClawConnectorHookOutcomeInput{
						Envelope: envelope, Value: 1,
						DefenseClawMetricAction:     observability.Present(decisionLabel),
						DefenseClawConnectorSource:  observability.Present(connectorName),
						DefenseClawMetricEventType:  observability.Present(eventLabel),
						DefenseClawSecuritySeverity: observability.Present(string(severity.Severity)),
						DefenseClawMetricWouldBlock: observability.Present(resp.WouldBlock),
					},
				)
			}),
	}
	usage := extractHookPayloadTokenUsage(req.Payload)
	model := telemetry.NormalizeModelLabel(usage.Model)
	for _, token := range []struct {
		kind  string
		value int64
	}{{"prompt", usage.PromptTokens}, {"completion", usage.CompletionTokens}, {"total", usage.TotalTokens}} {
		if token.value <= 0 {
			continue
		}
		kind, value := token.kind, token.value
		items = append(items, hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookTokens,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookTokens(
					observability.MetricDefenseClawConnectorHookTokensInput{
						Envelope: envelope, Value: value,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricKind:      observability.Present(kind),
						GenAIRequestModel:          observability.Present(model),
					},
				)
			},
		))
	}
	_, _ = runtime.RecordGeneratedMetricBatch(ctx, items)
}

func (a *APIServer) recordHookRejectionMetricsV8(
	ctx context.Context,
	connectorName string,
	eventType string,
	reason string,
) {
	if a == nil || ctx == nil {
		return
	}
	emitter := a.observabilityV8RuntimeEmitter()
	runtime, ok := emitter.(hookLifecycleMetricV8Runtime)
	if !ok || runtime == nil {
		return
	}
	connectorName = hookDecisionMetricConnector(connectorName)
	eventType = telemetry.NormalizeHookEventTypeLabel(normalizeHookEventLabel(eventType))
	reason = normalizeHookActionLabel(reason)
	observedAt := time.Now().UTC()
	meta := hookDecisionMetricMeta(ctx, connectorName)
	items := []observabilityruntime.GeneratedMetricBatchItem{
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookInvocations,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookInvocations(
					observability.MetricDefenseClawConnectorHookInvocationsInput{
						Envelope: envelope, Value: 1,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricEventType: observability.Present(eventType),
						DefenseClawMetricReason:    observability.Present(reason),
						DefenseClawMetricResult:    observability.Present("rejected"),
					},
				)
			}),
		hookDecisionMetricItem(ctx, observedAt, meta,
			observability.TelemetryInstrumentDefenseClawConnectorHookLatency,
			func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
				return builder.BuildMetricDefenseClawConnectorHookLatency(
					observability.MetricDefenseClawConnectorHookLatencyInput{
						Envelope: envelope, Value: 0,
						DefenseClawConnectorSource: observability.Present(connectorName),
						DefenseClawMetricEventType: observability.Present(eventType),
						DefenseClawMetricReason:    observability.Present(reason),
						DefenseClawMetricResult:    observability.Present("rejected"),
					},
				)
			}),
	}
	_, _ = runtime.RecordGeneratedMetricBatch(ctx, items)
}

func (a *APIServer) recordUnifiedHookDispatchMetricV8(ctx context.Context, connectorName string) {
	if a == nil || ctx == nil {
		return
	}
	emitter := a.observabilityV8RuntimeEmitter()
	runtime, ok := emitter.(hookLifecycleMetricV8Runtime)
	if !ok || runtime == nil {
		return
	}
	connectorName = hookDecisionMetricConnector(connectorName)
	meta := hookDecisionMetricMeta(ctx, connectorName)
	item := hookDecisionMetricItem(ctx, time.Now().UTC(), meta,
		observability.TelemetryInstrumentDefenseClawConnectorHookUnifiedDispatch,
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			return builder.BuildMetricDefenseClawConnectorHookUnifiedDispatch(
				observability.MetricDefenseClawConnectorHookUnifiedDispatchInput{
					Envelope: envelope, Value: 1,
					DefenseClawConnectorSource: observability.Present(connectorName),
				},
			)
		})
	_, _ = runtime.RecordGeneratedMetricBatch(ctx, []observabilityruntime.GeneratedMetricBatchItem{item})
}

func hookDecisionMetricItem(
	ctx context.Context,
	observedAt time.Time,
	meta llmEventMeta,
	family string,
	build hookV8MetricRecordBuilder,
) observabilityruntime.GeneratedMetricBatchItem {
	return newHookV8MetricBatchItemForProducer(
		ctx, observedAt, meta, hookDecisionMetricsV8Producer,
		observability.EventName(family), build,
	)
}

func hookDecisionMetricConnector(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if !observability.IsStableToken(value) {
		return "unknown"
	}
	return value
}

func hookDecisionMetricMeta(ctx context.Context, connectorName string) llmEventMeta {
	envelope := audit.EnvelopeFromContext(ctx)
	identity := AgentIdentityFromContext(ctx)
	return llmEventMeta{
		Source: connectorName, RunID: envelope.RunID, RequestID: envelope.RequestID,
		SessionID: envelope.SessionID, TurnID: envelope.TurnID,
		AgentID:   firstNonEmpty(identity.AgentID, envelope.AgentID),
		AgentName: firstNonEmpty(identity.AgentName, envelope.AgentName),
		AgentType: identity.AgentType, PolicyID: envelope.PolicyID,
		DestinationApp: envelope.DestinationApp, ToolName: envelope.ToolName, ToolID: envelope.ToolID,
	}
}

// maxHookV8SandboxName is the registered max_utf8_bytes override of
// defenseclaw.sandbox.name.
const maxHookV8SandboxName = 128

// hookV8Sandbox projects the sandbox binding that authenticated the hook,
// stamped on the audit envelope, onto the correlation.sandbox id and name of
// the hook decision, model and agent lifecycle records. A value that does not
// fit the registered identifier shape is omitted rather than rewritten, so the
// record itself is never lost. The hook decision metrics never read these:
// sandbox identities are not labels.
func hookV8Sandbox(envelope audit.CorrelationEnvelope) (observability.Optional[string], observability.Optional[string]) {
	id := hookV8OptionalIdentifier(envelope.SandboxID)
	name := hookV8OptionalIdentifier(envelope.SandboxName)
	if value, ok := name.Get(); ok && len(value) > maxHookV8SandboxName {
		name = observability.Absent[string]()
	}
	return id, name
}

func hookDecisionV8Outcome(action, result string) observability.Outcome {
	if result == "panic" {
		return observability.OutcomePartial
	}
	switch action {
	case "allow":
		return observability.OutcomeAllowed
	case "block":
		return observability.OutcomeBlocked
	case "confirm", hookActionUnconfirmed:
		return observability.OutcomePartial
	default:
		return observability.OutcomeCompleted
	}
}

func hookDecisionV8Mode(value string) string {
	if config.NormalizeHookMode(value) == "action" {
		return "enforce"
	}
	return "observe"
}

func hookDecisionV8RequiredText(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) {
		return fallback
	}
	return value
}

func hookDecisionV8Depth(value int) observability.Optional[int64] {
	if value < 0 || value > 64 {
		return observability.Absent[int64]()
	}
	return observability.Present(int64(value))
}

func hookDecisionV8RuleIDs(values []string) observability.Optional[[]string] {
	if len(values) == 0 {
		return observability.Absent[[]string]()
	}
	if len(values) > 8 {
		values = values[:8]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if hookV8OptionalIdentifier(value).IsPresent() {
			result = append(result, value)
		}
	}
	if len(result) == 0 {
		return observability.Absent[[]string]()
	}
	return observability.Present(result)
}

func hookDecisionV8RuleNames(values []string) observability.Optional[[]string] {
	if len(values) == 0 {
		return observability.Absent[[]string]()
	}
	if len(values) > 8 {
		values = values[:8]
	}
	result := make([]string, 0, len(values))
	total := 0
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 256 || !utf8.ValidString(value) || total+len(value) > 2048 {
			return observability.Absent[[]string]()
		}
		total += len(value)
		result = append(result, value)
	}
	return observability.Present(result)
}

// hookJudgeFallbackExtraKey is the audit-row extra that says why the rules
// decided a check the LLM judge was asked to review (#1395).
const hookJudgeFallbackExtraKey = "judge_fallback"

// hookDecisionV8JudgeFallback is the decision's judge fallback, when it had
// one.
func hookDecisionV8JudgeFallback(env HookAuditEnvelope) observability.Optional[string] {
	switch reason := env.Extra[hookJudgeFallbackExtraKey]; reason {
	case judgeFallbackTimeout, judgeFallbackError, judgeFallbackLate, judgeFallbackBusy, judgeFallbackBudget:
		return observability.Present(reason)
	}
	return observability.Absent[string]()
}
