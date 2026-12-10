// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"
)

const correlationReceiptTTL = 7 * 24 * time.Hour

// correlationSettledReceiptTTL is how long the receipt of a PreToolUse
// still suppresses a replay of it once its PostToolUse settled the call
// (audit SettleReceipt). A replay suppressed in that time is not a second
// decision of the call: no second pending operation or chain pending action,
// audit row or chain step. The hour is twice the longest tool chain window
// (guardrail.ToolChainMaxHorizon), so a replay that comes later can no
// longer join the steps of the call it repeats; it is recorded again, as
// one past correlationReceiptTTL always was (S8 R5).
const correlationSettledReceiptTTL = time.Hour

// correlateHookOccurrence is the hook-side occurrence transaction boundary.
// Policy evaluation still runs for an exact transport replay, but the replay
// receipt suppresses duplicate telemetry/audit emission after incrementing its
// durable delivery count.
//
// The correlation state is written optimistically: an attempt reads the
// session cursor (and resolves the connector instance) before its
// transaction, and a write another hook of the same session committed in
// between makes it stale (audit.ErrCorrelationStale). Concurrent hooks of
// one session are routine (a SubagentStart next to a SessionStart), so a
// stale attempt starts over from the request as it arrived, up to
// hookCorrelationAttempts times.
func (a *APIServer) correlateHookOccurrence(
	ctx context.Context,
	profile connector.HookProfile,
	req agentHookRequest,
	rawBody []byte,
) (context.Context, agentHookRequest, error) {
	// The correlation ledger reads and writes audit.db on the store's one
	// connection. Waiting for it (cold index pages after a start, another
	// writer's commit) uses no gateway CPU, so it must not hold the caller's
	// run slot: with one slot a caller's next hooks queued behind this
	// call's store wait and passed their answer budget (GAP-1790).
	resume := waitWithoutHookRunSlot(ctx)
	defer resume()
	runCtx := ctx
	if end, ok := a.observeHookCorrelationEnd(ctx, req.ConnectorName); ok {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithDeadline(ctx, end)
		defer cancel()
	}
	for attempt := 1; ; attempt++ {
		outCtx, out, err := a.correlateHookOccurrenceOnce(runCtx, profile, cloneHookCorrelationState(req), rawBody)
		if runCtx != ctx {
			// The ledger's deadline bounds the ledger only: the call goes on
			// with the request's own context and the values the ledger added.
			outCtx = hookCallContextWithValuesOf(ctx, outCtx)
		}
		if err != nil && ctx.Err() == nil && runCtx.Err() != nil {
			return ctx, req, fmt.Errorf("%w: %w", errHookCorrelationLate, err)
		}
		if err == nil || attempt >= hookCorrelationAttempts || ctx.Err() != nil {
			return outCtx, out, err
		}
		if errors.Is(err, audit.ErrCorrelationStale) {
			continue
		}
		if !audit.IsSQLiteBusy(err) {
			return outCtx, out, err
		}
		// A read transaction cannot upgrade after another writer commits:
		// SQLITE_BUSY_SNAPSHOT must restart from the connector resolution,
		// cursor and receipt, not just repeat its failed INSERT. Give the
		// competing writer a bounded chance to finish without extending the
		// hook's answer deadline.
		hookCorrelationBusyWait(attempt)
		wait := min(10*time.Millisecond<<uint(attempt-1), 80*time.Millisecond)
		select {
		case <-ctx.Done():
			return outCtx, out, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// hookCorrelationAttempts bounds the attempts of one hook's correlation.
const hookCorrelationAttempts = 8

// errHookCorrelationLate is the correlation error of an observe-mode call
// whose ledger work did not finish inside its share of the hook's answer
// window (observeHookCorrelationEnd).
var errHookCorrelationLate = errors.New("correlation ledger late for the hook's answer window (observe mode)")

// hookCorrelationAnswerReserve is kept from a bounded call's answer window
// for the rest of its decision, its audit commit and the answer's way back
// once the correlation ledger has had its share.
var hookCorrelationAnswerReserve = 1400 * time.Millisecond

// observeHookCorrelationEnd is the latest time the correlation ledger may
// hold an observe-mode call whose hook bounds its wait for the answer
// (hookJudgeAnswerEnd, or for a per-user shell tool gate the end
// hookCorrelationBoundContext put on ctx), and false for every other call. The ledger reads and
// writes audit.db on the store's one connection; in a burst of concurrent
// hooks (32 on a 2-vCPU host) the calls queued there past the hook's 4 s and
// the hook denied benign calls as "the gateway is running but did not
// answer", in observe mode too (rel-1-0-6 GAP-0152). Observe never enforces
// a policy verdict, and a call whose ledger work fails already goes on
// without its cross-call join IDs (CorrelationUnavailable), so a late ledger
// takes that path instead of costing the answer. Action mode, sandboxed
// calls in action and unbounded callers (Secure Client, session events,
// in-process callers) keep waiting for the ledger as before.
func (a *APIServer) observeHookCorrelationEnd(ctx context.Context, connectorName string) (time.Time, bool) {
	end, bounded := hookJudgeAnswerEnd(ctx)
	if !bounded {
		end, bounded = ctx.Value(hookCorrelationAnswerEndKey{}).(time.Time)
		bounded = bounded && !end.IsZero()
	}
	if !bounded || a == nil {
		return time.Time{}, false
	}
	if sandboxHookMode(ctx, connectorName, a.agentHookMode(ctx, connectorName)) == "action" {
		return time.Time{}, false
	}
	return end.Add(-hookCorrelationAnswerReserve), true
}

// hookCallValues is ctx for its deadline, cancellation and error, with the
// values of values (a context derived from ctx).
type hookCallValues struct {
	context.Context
	values context.Context
}

func (c hookCallValues) Value(key any) any { return c.values.Value(key) }

// hookCallContextWithValuesOf is the call's context ctx carrying the values
// the correlation ledger added on its bounded child context (values).
func hookCallContextWithValuesOf(ctx, values context.Context) context.Context {
	if values == nil || values == ctx {
		return ctx
	}
	return hookCallValues{Context: ctx, values: values}
}

// hookCorrelationBusyWait runs when attempt failed on a competing SQLite
// writer, before the wait for it. Tests replace it to let the writer commit
// at that point instead of after a wall-clock delay.
var hookCorrelationBusyWait = func(attempt int) {}

// cloneHookCorrelationState copies the correlation maps and slices an
// attempt adds to, so a stale attempt leaves the request as it arrived.
func cloneHookCorrelationState(req agentHookRequest) agentHookRequest {
	req.CorrelationValues = maps.Clone(req.CorrelationValues)
	req.CorrelationOrigins = maps.Clone(req.CorrelationOrigins)
	req.CorrelationIdentifiers = slices.Clone(req.CorrelationIdentifiers)
	return req
}

func (a *APIServer) correlateHookOccurrenceOnce(
	ctx context.Context,
	profile connector.HookProfile,
	req agentHookRequest,
	rawBody []byte,
) (context.Context, agentHookRequest, error) {
	if a == nil || a.store == nil {
		return ctx, req, nil
	}
	// One attempt of a session at a time, from the read of its cursor to the
	// commit that moves it (hookCorrelationSerial). The wait ends with ctx.
	release, waitErr := a.hookCorrelationTurns.acquire(ctx, req.ConnectorName+"\x00"+req.SessionID)
	if waitErr != nil {
		return ctx, req, waitErr
	}
	defer release()
	repo, err := a.store.CorrelationRepository()
	if err != nil {
		return ctx, req, err
	}
	spec := profile.Correlation
	if spec.Connector == "" || len(spec.HookBindings) == 0 {
		spec = connector.ExplicitCanonicalCorrelationSpec(req.ConnectorName)
	}
	// Reject contradictory aliases before resolving an instance, reading a
	// cursor, minting IDs, or writing any correlation state. Values of distinct
	// typed kinds remain valid independent evidence.
	if err := connector.ValidateCorrelationValues(req.CorrelationIdentifiers); err != nil {
		return ctx, req, err
	}
	custody := audit.ConnectorCustodyHookOnly
	nativePerUserHookOnly := false
	if spec.NativeTelemetry.Stability != connector.NativeTelemetryNone {
		// On managed hosts, authenticated native ingestion promotes this to
		// defenseclaw; hook traffic alone records external custody.
		custody = audit.ConnectorCustodyExternal
		// Per-user Codex and Claude Code no longer install a native exporter:
		// it cannot prove the account behind a loopback port. A previous
		// release's native custody is historical after this upgrade.
		_, sandboxed := sandboxauth.FromContext(ctx)
		if cfg := a.runtimeConfigSnapshot(); !sandboxed && cfg != nil && cfg.EnterpriseProfile() == "" &&
			(req.ConnectorName == "codex" || req.ConnectorName == "claudecode") {
			custody = audit.ConnectorCustodyHookOnly
			nativePerUserHookOnly = true
		}
	}
	instance, err := resolveConnectorInstanceForRequest(ctx, repo, req.ConnectorName, string(spec.ProfileVersion), custody)
	if err != nil {
		return ctx, req, err
	}
	if nativePerUserHookOnly && instance.ExportCustody != custody {
		// Resolve never downgrades an authenticated native stream from an older
		// release. The verified per-user profile transition explicitly does.
		instance.ExportCustody = custody
		instance.ManagedConfigDigest = ""
		instance.UpdatedAt = time.Now().UTC()
		instance, err = repo.UpsertConnectorInstance(ctx, instance)
		if err != nil {
			return ctx, req, err
		}
	}

	now := time.Now().UTC()
	lifecycle, hasLifecycle := spec.LifecycleForEvent(req.HookEventName)
	cursor, hasCursor := correlationCursorForHook(ctx, repo, instance.ConnectorInstanceID, req, spec, a.managedAIDOnly())
	// A replica of a Substrate gateway sees only the hook calls that land on
	// it: the turn it would mint or keep in its cursor for an actor session
	// is not the other replicas' (substrate-1 GAP-0444, as GAP-0270 for the
	// step index). An actor's hook calls carry the turn ID the agent sends,
	// never a minted one.
	_, actorCall := substrateActorFrom(ctx)
	if hasCursor {
		if req.AgentID == "" {
			req.AgentID = cursor.AgentID
			appendHookCorrelationValue(&req, connector.CorrelationTargetAgent, req.AgentID, connector.CorrelationOriginMinted)
		}
		if req.TurnID == "" && lifecycle != connector.CorrelationLifecycleTurnStart && !actorCall {
			req.TurnID = cursor.ActiveTurnID
			appendHookCorrelationValue(&req, connector.CorrelationTargetTurn, req.TurnID, connector.CorrelationOriginMinted)
		}
		if req.ExecutionID == "" {
			req.ExecutionID = cursor.ExecutionID
		}
	}

	// Mint only on a reviewed lifecycle boundary. UUIDv7 IDs are persisted in
	// the same transaction as the occurrence so restart never falls back to a
	// process-local "latest turn" map.
	// The minted agent is the session's root agent, with the ID the hook
	// model and lifecycle records derive for it (hookLLMEventMeta), so every
	// row of one session carries the same agent_id. Secure Client keeps the
	// UUIDv7 agent of main (issue #1092).
	if req.SessionID != "" && req.AgentID == "" &&
		(lifecycle == connector.CorrelationLifecycleSessionStart || lifecycle == connector.CorrelationLifecycleTurnStart) {
		req.AgentID = agentNodeID(req.AgentIdentityID, req.ConnectorName, req.SessionID, "root")
		if a.managedAIDOnly() {
			id, idErr := audit.NewSemanticEventID()
			if idErr != nil {
				return ctx, req, idErr
			}
			req.AgentID = string(id)
		}
		appendHookCorrelationValue(&req, connector.CorrelationTargetAgent, req.AgentID, connector.CorrelationOriginMinted)
	}
	if req.TurnID == "" && lifecycle == connector.CorrelationLifecycleTurnStart && !actorCall &&
		spec.Allows(connector.CorrelationInferencePromptBoundaryTurn) {
		id, idErr := audit.NewSemanticEventID()
		if idErr != nil {
			return ctx, req, idErr
		}
		req.TurnID = string(id)
		appendHookCorrelationValue(&req, connector.CorrelationTargetTurn, req.TurnID, connector.CorrelationOriginMinted)
	}

	if req.ToolInvocationID == "" && lifecycle == connector.CorrelationLifecycleToolStart &&
		spec.Allows(connector.CorrelationInferenceUniquePendingTool) {
		id, idErr := audit.NewSemanticEventID()
		if idErr != nil {
			return ctx, req, idErr
		}
		req.ToolInvocationID = string(id)
		appendHookCorrelationValue(&req, connector.CorrelationTargetTool, req.ToolInvocationID, connector.CorrelationOriginMinted)
	}
	if req.ModelRequestID == "" && lifecycle == connector.CorrelationLifecycleModelStart &&
		spec.Allows(connector.CorrelationInferenceModelBoundary) {
		id, idErr := audit.NewSemanticEventID()
		if idErr != nil {
			return ctx, req, idErr
		}
		req.ModelRequestID = string(id)
		appendHookCorrelationValue(&req, connector.CorrelationTargetModelRequest, req.ModelRequestID, connector.CorrelationOriginMinted)
	}

	var pending *audit.CorrelationPendingMatch
	var pendingLocator *audit.CorrelationPendingLocator
	// settledStart is the start event of the tool call this end settles.
	var settledStart audit.SemanticEventID
	if lifecycle == connector.CorrelationLifecycleToolEnd && spec.Allows(connector.CorrelationInferenceUniquePendingTool) {
		operation, identity, found, findErr := findHookPendingOperation(
			ctx, repo, instance.ConnectorInstanceID, req, spec,
			connector.CorrelationTargetTool, audit.CorrelationOperationTool,
			req.ToolInvocationID, req.ToolName,
		)
		if findErr != nil && !errors.Is(findErr, audit.ErrCorrelationNotFound) &&
			!errors.Is(findErr, audit.ErrCorrelationConflict) {
			return ctx, req, findErr
		}
		if found {
			if req.ToolInvocationID == "" {
				req.ToolInvocationID = operation.OperationID
				appendHookCorrelationValue(&req, connector.CorrelationTargetTool, req.ToolInvocationID, connector.CorrelationOriginDerived)
			}
			restoreHookOperationContext(&req, operation)
			settledStart = operation.StartSemanticEventID
		}
		if identity.valid() {
			pending = identity.pendingMatch(audit.CorrelationOperationTool, req.ToolInvocationID, req.ToolName, req)
			pendingLocator = identity.locator(instance.ConnectorInstanceID, audit.CorrelationOperationTool, req.ToolInvocationID)
		}
	}
	if lifecycle == connector.CorrelationLifecycleModelEnd && spec.Allows(connector.CorrelationInferenceModelBoundary) {
		operation, identity, found, findErr := findHookPendingOperation(
			ctx, repo, instance.ConnectorInstanceID, req, spec,
			connector.CorrelationTargetModelRequest, audit.CorrelationOperationModel,
			req.ModelRequestID, "",
		)
		if findErr != nil && !errors.Is(findErr, audit.ErrCorrelationNotFound) &&
			!errors.Is(findErr, audit.ErrCorrelationConflict) {
			return ctx, req, findErr
		}
		if found {
			if req.ModelRequestID == "" {
				req.ModelRequestID = operation.OperationID
				appendHookCorrelationValue(&req, connector.CorrelationTargetModelRequest, req.ModelRequestID, connector.CorrelationOriginDerived)
			}
			restoreHookOperationContext(&req, operation)
		}
		if identity.valid() {
			pending = identity.pendingMatch(audit.CorrelationOperationModel, req.ModelRequestID, "", req)
			pendingLocator = identity.locator(instance.ConnectorInstanceID, audit.CorrelationOperationModel, req.ModelRequestID)
		}
	}
	// A result that reported no agent takes its agent from its pending start
	// (restoreHookOperationContext). That agent's cursor was not read above:
	// the lookup had no agent to go by, and with a subagent's cursor also
	// active it was ambiguous. Continue that cursor; a fresh sequence-1
	// cursor for an agent that already has one is refused as stale on every
	// attempt, and the result would lose its correlation (#957: Claude Code's
	// PostToolUse for the Agent tool, which follows the subagent's hooks).
	if !hasCursor && req.SessionID != "" && req.AgentID != "" {
		if restored, cursorErr := repo.GetCursor(ctx, instance.ConnectorInstanceID, req.SessionID, req.AgentID); cursorErr == nil {
			cursor, hasCursor = restored, true
		}
	}

	reportedSemantic := audit.SemanticEventID("")
	if req.SemanticEventID != "" && !validCorrelationUUIDv7(req.SemanticEventID) {
		return ctx, req, errors.New("reported semantic event id is not UUIDv7")
	}
	if validCorrelationUUIDv7(req.SemanticEventID) {
		reportedSemantic = audit.SemanticEventID(req.SemanticEventID)
	}
	semantic := reportedSemantic
	if semantic == "" {
		semantic, err = audit.NewSemanticEventID()
		if err != nil {
			return ctx, req, err
		}
	}
	fingerprint := sha256.Sum256(rawBody)
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	allValues := dedupeCorrelationValues(req.CorrelationIdentifiers, req.CorrelationValues)
	eventName := correlationCanonicalEventName(spec, req.HookEventName)
	preferredSource := connector.CorrelationValue{
		Target: connector.CorrelationTargetSourceEvent, Value: req.SourceEventID,
		Namespace: req.SourceNamespace, IDKind: req.SourceIDKind,
	}
	_, sourceDigest := correlationIdentifiersForValues(instance.ConnectorInstanceID, allValues, preferredSource)
	identifiers, _ := correlationIdentifiersForValues(instance.ConnectorInstanceID,
		correlationMatchValuesForRail(spec, audit.CorrelationRailHook, allValues), preferredSource)
	if sourceDigest == "" {
		sourceDigest = reviewedHookToolRetryDigest(
			spec,
			instance.ConnectorInstanceID,
			req,
			lifecycle,
		)
	}
	receipt := correlationReceiptForHook(
		spec,
		instance.ConnectorInstanceID,
		hookReceiptCaller(ctx),
		sourceDigest,
		fingerprintHex,
		now,
	)
	matchInput := audit.CorrelationMatchInput{
		ConnectorInstanceID: instance.ConnectorInstanceID,
		SemanticEventID:     reportedSemantic,
		Receipt:             receiptLookup(receipt),
		Identifiers:         identifiers,
		Pending:             pending,
	}
	var traceID, spanID string
	if spanContext := trace.SpanContextFromContext(ctx); spanContext.IsValid() {
		traceID = spanContext.TraceID().String()
		spanID = spanContext.SpanID().String()
	}
	// A hook is a policy observation carried within trace topology, not the
	// trace span itself. Preserve the exact trace/span evidence below, but do
	// not use it as same-occurrence authority. Only native trace leaves may use
	// an exact trace+span pair for identity matching.
	if hasLifecycle {
		matchInput.MirrorCompatibility = mirrorCompatibilityForHook(spec, lifecycle)
	}
	match, err := repo.MatchOccurrence(ctx, matchInput)
	if err != nil {
		return ctx, req, err
	}
	logical := audit.LogicalEventID(semantic)
	if match.MergeAllowed && match.LogicalEventID != "" {
		logical = match.LogicalEventID
	}
	sourceTime := parseCorrelationSourceTime(req.SourceTimestamp)
	envelope := audit.EnvelopeFromContext(ctx)
	exactIdentityClaims := []audit.CorrelationExactIdentityClaim(nil)
	// A claim waits for the same provider ID on the native rail. A per-user
	// hook has no native counterpart (nativePerUserHookOnly), so its claims
	// were never paired and only took bytes (S8 R5). What that gives up, on
	// a per-user host only: a native exporter wired there by hand is never
	// merged with the hook it mirrors (no same_as, no shared logical event)
	// when the hook comes first, the usual order; and every PostToolUse
	// delivered again (Claude Code sends no source event ID, so it has no
	// receipt) is its own logical event instead of joining the first by its
	// tool ID claim.
	if hasLifecycle && !match.Conflict && !nativePerUserHookOnly {
		exactIdentityClaims = correlationExactIdentityClaims(
			spec, instance.ConnectorInstanceID, audit.CorrelationRailHook, lifecycle, allValues,
		)
	}
	var relationships []audit.CorrelationRelationship
	occurrence, err := repo.RunOccurrence(ctx, audit.CorrelationOccurrenceInput{
		Event: audit.CorrelationEvent{
			SemanticEventID: semantic, LogicalEventID: logical, Connector: req.ConnectorName,
			ConnectorInstanceID: instance.ConnectorInstanceID, Rail: audit.CorrelationRailHook,
			EventName: eventName, SourceTime: sourceTime,
			ReceivedTime: now, SourceEventDigest: sourceDigest, FingerprintSHA256: fingerprintHex,
			FirstRequestID: envelope.RequestID, ProfileVersion: string(spec.ProfileVersion),
			Completeness: correlationCompleteness(spec.Completeness),
		},
		Receipt: receipt, ExactIdentityClaims: exactIdentityClaims,
	}, func(txCtx context.Context, tx *audit.CorrelationTx, occurrence audit.CorrelationOccurrenceResult) error {
		relationships = nil
		if occurrence.Status == audit.CorrelationOccurrenceReplay {
			return nil
		}
		occSemantic := occurrence.SemanticEventID
		occLogical := occurrence.LogicalEventID
		if occurrence.Status == audit.CorrelationOccurrenceConflict {
			occLogical = audit.LogicalEventID(occSemantic)
		}
		occReq := req
		occReq.SemanticEventID = string(occSemantic)
		occReq.LogicalEventID = string(occLogical)
		occReq.ConnectorInstanceID = string(instance.ConnectorInstanceID)
		occReq.CorrelationReceipt = occurrence.Receipt

		for _, value := range allValues {
			digest := correlationValueDigest(instance.ConnectorInstanceID, value)
			kind, ok := auditIdentifierKind(value)
			if digest == "" || !ok || value.Target == connector.CorrelationTargetSemanticEvent ||
				!correlationIdentifierStored(kind) {
				continue
			}
			// The tool identifier of a per-user hook could only join a native
			// leaf of the same call (a mirror match or same_as), and a per-user
			// gateway has none; the call's PostToolUse finds its start through
			// the pending operation (S8 R5).
			if nativePerUserHookOnly && kind == audit.CorrelationIdentifierTool {
				continue
			}
			if _, err := tx.PutIdentifier(txCtx, audit.CorrelationIdentifier{
				SemanticEventID: occSemantic, ConnectorInstanceID: instance.ConnectorInstanceID,
				Namespace: typedCorrelationNamespace(value), Kind: kind, ValueDigest: digest,
				NormalizedValue: value.Value, SourceField: value.Path,
				Origin: correlationIdentityOrigin(value.Origin), ProfileVersion: string(spec.ProfileVersion), ObservedAt: now,
			}); err != nil {
				return err
			}
		}
		var attemptRelationships []audit.CorrelationRelationship
		matchRelationships, err := putCorrelationMatchRelationships(txCtx, tx, occSemantic, occurrence, match, now)
		if err != nil {
			return err
		}
		attemptRelationships = append(attemptRelationships, matchRelationships...)
		traceRelationships, err := putCorrelationTraceTopology(txCtx, tx, occSemantic, traceID, spanID, now)
		if err != nil {
			return err
		}
		attemptRelationships = append(attemptRelationships, traceRelationships...)
		stateAdmissible := occurrence.Status != audit.CorrelationOccurrenceConflict
		if stateAdmissible {
			identityRelationships, identityErr := putHookIdentityRelationships(txCtx, tx, occSemantic, occReq, spec, lifecycle, now)
			if identityErr != nil {
				return identityErr
			}
			attemptRelationships = append(attemptRelationships, identityRelationships...)
		}
		if stateAdmissible && occReq.SessionID != "" && occReq.AgentID != "" && hasLifecycle {
			nextCursor := nextHookCorrelationCursor(cursor, hasCursor, instance.ConnectorInstanceID, occReq, spec, lifecycle, occSemantic, now)
			if err := tx.PutCursor(txCtx, nextCursor); err != nil {
				return err
			}
		}
		if stateAdmissible && lifecycle == connector.CorrelationLifecycleToolStart && occReq.ToolInvocationID != "" {
			identity := hookSessionOperationIdentityForValue(instance.ConnectorInstanceID, occReq.SessionID,
				occReq.CorrelationValues[connector.CorrelationTargetTool], connector.CorrelationTargetTool)
			if !identity.valid() {
				return errors.New("tool start is missing a typed pending-operation identity")
			}
			if err := tx.PutPendingOperation(txCtx, audit.CorrelationPendingOperation{
				ConnectorInstanceID: instance.ConnectorInstanceID, Namespace: identity.namespace,
				Kind: identity.kind, OperationID: occReq.ToolInvocationID,
				Type: audit.CorrelationOperationTool, Name: occReq.ToolName, SessionID: occReq.SessionID,
				ScopeKind: identity.scopeKind, ScopeID: identity.scopeID,
				TurnID: occReq.TurnID, AgentID: occReq.AgentID, ExecutionID: occReq.ExecutionID,
				StartSemanticEventID: occSemantic, StartedAt: now, InputDigest: fingerprintHex,
				Status: audit.CorrelationOperationActive, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		if stateAdmissible && lifecycle == connector.CorrelationLifecycleModelStart && occReq.ModelRequestID != "" {
			identity := hookSessionOperationIdentityForValue(instance.ConnectorInstanceID, occReq.SessionID,
				occReq.CorrelationValues[connector.CorrelationTargetModelRequest], connector.CorrelationTargetModelRequest)
			if !identity.valid() {
				return errors.New("model start is missing a typed pending-operation identity")
			}
			if err := tx.PutPendingOperation(txCtx, audit.CorrelationPendingOperation{
				ConnectorInstanceID: instance.ConnectorInstanceID, Namespace: identity.namespace,
				Kind: identity.kind, OperationID: occReq.ModelRequestID,
				Type: audit.CorrelationOperationModel, SessionID: occReq.SessionID, TurnID: occReq.TurnID,
				ScopeKind: identity.scopeKind, ScopeID: identity.scopeID,
				AgentID: occReq.AgentID, ExecutionID: occReq.ExecutionID, StartSemanticEventID: occSemantic,
				StartedAt: now, InputDigest: fingerprintHex, Status: audit.CorrelationOperationActive, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		if stateAdmissible && lifecycle == connector.CorrelationLifecycleToolEnd && pendingLocator != nil &&
			pendingLocator.OperationID != "" {
			terminalStatus := hookToolCorrelationTerminalStatus(profile, occReq)
			resolveErr := tx.ResolvePendingOperation(txCtx, *pendingLocator, occSemantic, terminalStatus, now)
			if resolveErr != nil && !errors.Is(resolveErr, audit.ErrCorrelationStale) &&
				!errors.Is(resolveErr, audit.ErrCorrelationNotFound) {
				return resolveErr
			}
			// The end settled the call it resolved: its start's own hook receipt
			// (the key the PreToolUse claimed) expires soon (SettleReceipt).
			if resolveErr == nil && settledStart != "" {
				if startReceipt := correlationReceiptForHook(spec, instance.ConnectorInstanceID,
					hookReceiptCaller(txCtx), reviewedHookToolRetryDigest(spec, instance.ConnectorInstanceID, occReq,
						connector.CorrelationLifecycleToolStart), fingerprintHex, now); startReceipt != nil {
					if err := tx.SettleReceipt(txCtx, instance.ConnectorInstanceID, startReceipt.SourceKeyDigest,
						settledStart, now.Add(correlationSettledReceiptTTL)); err != nil {
						return err
					}
				}
			}
		}
		if stateAdmissible && lifecycle == connector.CorrelationLifecycleModelEnd && pendingLocator != nil &&
			pendingLocator.OperationID != "" {
			if resolveErr := tx.ResolvePendingOperation(txCtx, *pendingLocator,
				occSemantic, audit.CorrelationOperationCompleted, now); resolveErr != nil &&
				!errors.Is(resolveErr, audit.ErrCorrelationStale) &&
				!errors.Is(resolveErr, audit.ErrCorrelationNotFound) {
				return resolveErr
			}
		}
		relationships = attemptRelationships
		return nil
	})
	release()
	if err != nil {
		return ctx, req, err
	}
	if occurrence.Status == audit.CorrelationOccurrenceReplay {
		resolved, resolveErr := repo.MatchOccurrence(ctx, audit.CorrelationMatchInput{
			ConnectorInstanceID: instance.ConnectorInstanceID, SemanticEventID: occurrence.SemanticEventID,
		})
		if resolveErr == nil && resolved.LogicalEventID != "" {
			logical = resolved.LogicalEventID
		} else {
			logical = audit.LogicalEventID(occurrence.SemanticEventID)
		}
		req.SemanticEventID = string(occurrence.SemanticEventID)
		req.LogicalEventID = string(logical)
		req.ConnectorInstanceID = string(instance.ConnectorInstanceID)
		req.SuppressCorrelationEmit = occurrence.SuppressEmission
		req.CorrelationReceipt = occurrence.Receipt
		return contextWithHookCorrelation(ctx, req, traceID), req, nil
	}
	semantic = occurrence.SemanticEventID
	logical = occurrence.LogicalEventID
	if occurrence.Status == audit.CorrelationOccurrenceConflict {
		logical = audit.LogicalEventID(semantic)
	}
	req.SemanticEventID = string(semantic)
	req.LogicalEventID = string(logical)
	req.ConnectorInstanceID = string(instance.ConnectorInstanceID)
	req.CorrelationReceipt = occurrence.Receipt
	correlatedCtx := contextWithHookCorrelation(ctx, req, traceID)
	if emitErr := a.emitCorrelationRelationshipsV8(
		correlatedCtx, observability.SourceConnector, req.ConnectorName, semantic, logical,
		instance.ConnectorInstanceID, relationships,
	); emitErr != nil {
		fmt.Fprintln(os.Stderr, "[gateway] committed correlation relationship export incomplete")
	}
	return correlatedCtx, req, nil
}

func hookToolCorrelationTerminalStatus(
	profile connector.HookProfile,
	req agentHookRequest,
) audit.CorrelationOperationStatus {
	switch profile.ToolCallLifecycle.ClassifyTerminalOutcome(
		req.ConnectorName,
		req.HookEventName,
		req.Payload,
	) {
	case connector.ToolLifecycleOutcomeSuccess:
		return audit.CorrelationOperationCompleted
	case connector.ToolLifecycleOutcomeFailure,
		connector.ToolLifecycleOutcomeDenied:
		return audit.CorrelationOperationFailed
	case connector.ToolLifecycleOutcomeCancelled:
		return audit.CorrelationOperationCancelled
	default:
		return audit.CorrelationOperationUnresolved
	}
}

// hookReceiptFollowUpWait bounds how long a hook's answer waits for the
// acceptance mark of its correlation receipt (finalizeHookCorrelationReceipt)
// after its audit row committed. The mark only authorizes the suppression of
// an exact replay; the decision and its audit row are durable before it. A
// mark still waiting for the audit writer when the bound passes finishes in
// the background within agentHookPersistGrace, and a replay that arrives
// before it is evaluated and recorded again, as after a crash between the two
// commits. Under a 100 calls/s flood the mark, one more write per call, held
// answers behind the writer queue (r108 SWEEP-100). A var so tests can
// shorten it.
var hookReceiptFollowUpWait = 500 * time.Millisecond

// finalizeHookCorrelationReceiptBounded marks the receipt accepted, waiting
// at most hookReceiptFollowUpWait for it outside Secure Client, which keeps
// waiting for the mark as before.
func (a *APIServer) finalizeHookCorrelationReceiptBounded(
	ctx context.Context,
	receipt *audit.CorrelationReceiptLocator,
	connectorName, event string,
) {
	if receipt == nil {
		return
	}
	report := func(err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "[gateway] hook receipt finalization failed connector=%s event=%s: %v\n",
				connectorName, event, err)
		}
	}
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		report(a.finalizeHookCorrelationReceipt(ctx, receipt))
		return
	}
	markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentHookPersistGrace)
	done := make(chan error, 1)
	go func() {
		defer cancel()
		defer func() {
			if recovered := recover(); recovered != nil {
				done <- fmt.Errorf("receipt finalization panicked: %v", recovered)
			}
		}()
		done <- a.finalizeHookCorrelationReceipt(markCtx, receipt)
	}()
	timer := time.NewTimer(hookReceiptFollowUpWait)
	defer timer.Stop()
	select {
	case err := <-done:
		report(err)
	case <-timer.C:
		go func() { report(<-done) }()
	}
}

// finalizeHookCorrelationReceipt authorizes exact replay suppression only
// after the handler's canonical local audit row has committed. Keeping this
// marker separate from the occurrence transaction makes a crash between
// correlation acceptance and canonical persistence safely retryable.
func (a *APIServer) finalizeHookCorrelationReceipt(
	ctx context.Context,
	receipt *audit.CorrelationReceiptLocator,
) error {
	if receipt == nil {
		return nil
	}
	if a == nil || a.store == nil {
		return errors.New("hook correlation store is unavailable")
	}
	repo, err := a.store.CorrelationRepository()
	if err != nil {
		return err
	}
	return repo.MarkOccurrenceCanonicalPersisted(ctx, *receipt, time.Now().UTC())
}

func correlationCursorForHook(ctx context.Context, repo *audit.CorrelationRepository, instance audit.ConnectorInstanceID, req agentHookRequest, spec connector.CorrelationSpec, secureClient bool) (audit.CorrelationCursor, bool) {
	if req.SessionID == "" {
		return audit.CorrelationCursor{}, false
	}
	var cursor audit.CorrelationCursor
	var err error
	if req.AgentID != "" {
		cursor, err = repo.GetCursor(ctx, instance, req.SessionID, req.AgentID)
	} else {
		// Outside Secure Client, an identity-scoped agentless hook can
		// restore only its own deterministic root cursor. This exact key
		// lookup does not infer that an arbitrary agentless hook is main.
		// The registry is process-local and cannot authorize a generic
		// cursor after restart.
		if req.AgentIdentityID != "" && !secureClient {
			main := agentNodeID(req.AgentIdentityID, req.ConnectorName, req.SessionID, "root")
			if own, getErr := repo.GetCursor(ctx, instance, req.SessionID, main); getErr == nil && own.Active {
				return own, true
			}
			return audit.CorrelationCursor{}, false
		}
		if req.AgentIdentityID != "" &&
			SharedAgentRegistry().SessionSharedWithOtherIdentity(ctx, req.SessionID, req.AgentIdentityID) {
			return audit.CorrelationCursor{}, false
		}
		cursor, err = repo.FindActiveCursor(ctx, instance, req.SessionID)
		if errors.Is(err, audit.ErrCorrelationConflict) && spec.Allows(connector.CorrelationInferenceAgentlessMainAgent) {
			// A subagent's cursor is active next to the main agent's (a
			// subagent running, backgrounded, or interrupted before its
			// SubagentStop). The profile guarantees that an agentless hook
			// is the main agent's; nextHookCorrelationCursor marked that
			// cursor as its own root.
			cursor, err = repo.FindActiveRootCursor(ctx, instance, req.SessionID)
		}
	}
	return cursor, err == nil
}

func appendHookCorrelationValue(req *agentHookRequest, target connector.CorrelationTarget, value string, origin connector.CorrelationOrigin) {
	if req == nil || value == "" {
		return
	}
	entry := connector.CorrelationValue{Target: target, Value: value, Path: "defenseclaw.minted." + string(target),
		Origin: origin, Namespace: "defenseclaw", IDKind: string(target)}
	req.CorrelationIdentifiers = append(req.CorrelationIdentifiers, entry)
	if req.CorrelationValues == nil {
		req.CorrelationValues = make(map[connector.CorrelationTarget]connector.CorrelationValue)
	}
	req.CorrelationValues[target] = entry
	if req.CorrelationOrigins == nil {
		req.CorrelationOrigins = make(map[connector.CorrelationTarget]connector.CorrelationOrigin)
	}
	req.CorrelationOrigins[target] = origin
}

type hookOperationIdentity struct {
	namespace string
	kind      audit.CorrelationIdentifierKind
	scopeKind audit.CorrelationOperationScopeKind
	scopeID   string
}

func (identity hookOperationIdentity) valid() bool {
	return identity.namespace != "" && identity.kind != "" &&
		identity.scopeKind != "" && identity.scopeID != ""
}

func (identity hookOperationIdentity) pendingMatch(
	operationType audit.CorrelationOperationType,
	operationID string,
	name string,
	req agentHookRequest,
) *audit.CorrelationPendingMatch {
	if !identity.valid() {
		return nil
	}
	return &audit.CorrelationPendingMatch{
		Namespace: identity.namespace, Kind: identity.kind, OperationID: operationID,
		Type: operationType, ScopeKind: identity.scopeKind, ScopeID: identity.scopeID,
		Name: name, SessionID: req.SessionID, TurnID: req.TurnID,
		AgentID: req.AgentID, ExecutionID: req.ExecutionID,
	}
}

func (identity hookOperationIdentity) locator(
	instance audit.ConnectorInstanceID,
	operationType audit.CorrelationOperationType,
	operationID string,
) *audit.CorrelationPendingLocator {
	if !identity.valid() {
		return nil
	}
	return &audit.CorrelationPendingLocator{
		ConnectorInstanceID: instance, Namespace: identity.namespace, Kind: identity.kind,
		OperationID: operationID, Type: operationType,
		ScopeKind: identity.scopeKind, ScopeID: identity.scopeID,
	}
}

// The connector instance, provider namespace and canonical ID kind scope
// every pending operation. Hook starts with a session add that recorded
// session to the key: a provider may reuse a tool ID in another session.
// A terminal lacking its session may recover a start only when the exact ID
// names one active operation across those sessions.
func hookOperationIdentityForValue(
	instance audit.ConnectorInstanceID,
	value connector.CorrelationValue,
	target connector.CorrelationTarget,
) hookOperationIdentity {
	if value.Target == "" {
		value.Target = target
	}
	if value.Namespace == "" {
		value.Namespace = "defenseclaw"
	}
	if value.IDKind == "" {
		value.IDKind = string(target)
	}
	kind, ok := auditIdentifierKind(value)
	if !ok || instance == "" {
		return hookOperationIdentity{}
	}
	return hookOperationIdentity{
		namespace: typedCorrelationNamespace(value), kind: kind,
		scopeKind: audit.CorrelationOperationScopeConnectorInstance, scopeID: string(instance),
	}
}

func hookSessionOperationIdentityForValue(
	instance audit.ConnectorInstanceID,
	sessionID string,
	value connector.CorrelationValue,
	target connector.CorrelationTarget,
) hookOperationIdentity {
	identity := hookOperationIdentityForValue(instance, value, target)
	if identity.valid() && sessionID != "" {
		identity.scopeKind = audit.CorrelationOperationScopeSession
		identity.scopeID = sessionID
	}
	return identity
}

func hookOperationIdentityCandidates(
	instance audit.ConnectorInstanceID,
	req agentHookRequest,
	spec connector.CorrelationSpec,
	target connector.CorrelationTarget,
	exactOperationID string,
) []hookOperationIdentity {
	if exactOperationID != "" {
		return []hookOperationIdentity{hookSessionOperationIdentityForValue(
			instance, req.SessionID, req.CorrelationValues[target], target,
		)}
	}
	values := make([]connector.CorrelationValue, 0, len(spec.HookBindings)+1)
	for _, binding := range spec.HookBindings {
		if binding.Target != target {
			continue
		}
		values = append(values, connector.CorrelationValue{
			Target: target, Namespace: binding.Namespace, IDKind: binding.IDKind,
		})
	}
	// A lifecycle-minted start uses the DefenseClaw namespace even when the
	// connector also has a provider-native binding for this operation kind.
	values = append(values, connector.CorrelationValue{
		Target: target, Namespace: "defenseclaw", IDKind: string(target),
	})
	identities := make([]hookOperationIdentity, 0, 2*len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		for _, identity := range []hookOperationIdentity{
			hookSessionOperationIdentityForValue(instance, req.SessionID, value, target),
			hookOperationIdentityForValue(instance, value, target),
		} {
			key := identity.namespace + "\x00" + string(identity.kind) + "\x00" +
				string(identity.scopeKind) + "\x00" + identity.scopeID
			if !identity.valid() || seen[key] {
				continue
			}
			seen[key] = true
			identities = append(identities, identity)
		}
	}
	return identities
}

func findHookPendingOperation(
	ctx context.Context,
	repo *audit.CorrelationRepository,
	instance audit.ConnectorInstanceID,
	req agentHookRequest,
	spec connector.CorrelationSpec,
	target connector.CorrelationTarget,
	operationType audit.CorrelationOperationType,
	exactOperationID string,
	name string,
) (audit.CorrelationPendingOperation, hookOperationIdentity, bool, error) {
	identities := hookOperationIdentityCandidates(instance, req, spec, target, exactOperationID)
	if len(identities) == 0 {
		return audit.CorrelationPendingOperation{}, hookOperationIdentity{}, false, audit.ErrCorrelationNotFound
	}
	var matched audit.CorrelationPendingOperation
	var matchedIdentity hookOperationIdentity
	found := false
	if exactOperationID != "" {
		// An exact provider ID is sufficient only when it identifies one
		// active operation. A reported session must match a recorded session,
		// or a start with no recorded session. A terminal that omits its
		// session may still recover a unique start across all sessions.
		seen := make(map[string]bool, len(identities))
		for _, identity := range identities {
			key := identity.namespace + "\x00" + string(identity.kind)
			if !identity.valid() || seen[key] {
				continue
			}
			seen[key] = true
			query := audit.CorrelationPendingQuery{
				ConnectorInstanceID: instance, Namespace: identity.namespace, Kind: identity.kind,
				OperationID: exactOperationID, Type: operationType,
				SessionID: req.SessionID, SessionIDOrAbsent: req.SessionID != "",
				Status: audit.CorrelationOperationActive, Limit: 2,
			}
			operations, err := repo.ListPendingOperations(ctx, query)
			if err != nil {
				return audit.CorrelationPendingOperation{}, identity, false, err
			}
			if len(operations) > 1 {
				return audit.CorrelationPendingOperation{}, identity, false, audit.ErrCorrelationConflict
			}
			if len(operations) == 0 {
				continue
			}
			operation := operations[0]
			if found {
				return audit.CorrelationPendingOperation{}, identity, false, audit.ErrCorrelationConflict
			}
			matched = operation
			matchedIdentity = hookOperationIdentity{namespace: operation.Namespace, kind: operation.Kind,
				scopeKind: operation.ScopeKind, scopeID: operation.ScopeID}
			found = true
		}
		if found {
			return matched, matchedIdentity, true, nil
		}
		return audit.CorrelationPendingOperation{}, identities[0], false, audit.ErrCorrelationNotFound
	}
	for _, identity := range identities {
		query := audit.CorrelationPendingQuery{
			ConnectorInstanceID: instance, Namespace: identity.namespace, Kind: identity.kind,
			Type:      operationType,
			ScopeKind: identity.scopeKind, ScopeID: identity.scopeID,
			Name: name, SessionID: req.SessionID, TurnID: req.TurnID,
			AgentID: req.AgentID, ExecutionID: req.ExecutionID,
		}
		operation, err := repo.FindUniquePendingOperation(ctx, query)
		if errors.Is(err, audit.ErrCorrelationNotFound) {
			continue
		}
		if err != nil {
			return audit.CorrelationPendingOperation{}, identity, false, err
		}
		if found && (matched.OperationID != operation.OperationID ||
			matched.Namespace != operation.Namespace || matched.Kind != operation.Kind) {
			return audit.CorrelationPendingOperation{}, hookOperationIdentity{}, false, audit.ErrCorrelationConflict
		}
		matched = operation
		matchedIdentity = identity
		found = true
	}
	if found {
		return matched, matchedIdentity, true, nil
	}
	return audit.CorrelationPendingOperation{}, hookOperationIdentity{}, false, audit.ErrCorrelationNotFound
}

func restoreHookOperationContext(req *agentHookRequest, operation audit.CorrelationPendingOperation) {
	if req == nil {
		return
	}
	req.SessionID = firstNonEmpty(req.SessionID, operation.SessionID)
	req.TurnID = firstNonEmpty(req.TurnID, operation.TurnID)
	req.AgentID = firstNonEmpty(req.AgentID, operation.AgentID)
	req.ExecutionID = firstNonEmpty(req.ExecutionID, operation.ExecutionID)
}

func correlationIdentifiersForValues(
	instance audit.ConnectorInstanceID,
	values []connector.CorrelationValue,
	preferredSource connector.CorrelationValue,
) ([]audit.CorrelationMatchIdentifier, string) {
	identifiers := make([]audit.CorrelationMatchIdentifier, 0, len(values))
	seen := make(map[string]bool, len(values))
	sourceDigest := ""
	for _, value := range values {
		kind, ok := auditIdentifierKind(value)
		if !ok || value.Target == connector.CorrelationTargetSemanticEvent ||
			!correlationIdentifierStored(kind) {
			continue
		}
		digest := correlationValueDigest(instance, value)
		if digest == "" {
			continue
		}
		key := typedCorrelationNamespace(value) + "\x00" + string(kind) + "\x00" + digest
		if seen[key] {
			continue
		}
		seen[key] = true
		identifiers = append(identifiers, audit.CorrelationMatchIdentifier{
			Namespace: typedCorrelationNamespace(value), Kind: kind, ValueDigest: digest,
		})
		if value.Target == connector.CorrelationTargetSourceEvent &&
			(preferredSource.Value == "" || sameTypedCorrelationValue(value, preferredSource)) && sourceDigest == "" {
			sourceDigest = digest
		}
	}
	// A malformed or incomplete caller preference cannot make an otherwise
	// exact source occurrence disappear. Fall back deterministically to the
	// first reviewed source binding only when no preferred typed value matched.
	if sourceDigest == "" {
		for _, value := range values {
			if value.Target == connector.CorrelationTargetSourceEvent {
				sourceDigest = correlationValueDigest(instance, value)
				if sourceDigest != "" {
					break
				}
			}
		}
	}
	return identifiers, sourceDigest
}

// correlationMatchValuesForRail separates preservation from authority. Every
// reviewed value is retained in correlation_identifiers and projected to the
// canonical record. Membership IDs may produce only typed, non-collapsing graph
// links. Occurrence-level IDs enter the cross-rail matcher only when this exact
// path has immutable mirror evidence; a target-level capability never grants
// authority to every alias. Same-rail replay remains governed by the rail-
// scoped durable receipt built from the complete value set.
func correlationMatchValuesForRail(
	spec connector.CorrelationSpec,
	rail audit.CorrelationRail,
	values []connector.CorrelationValue,
) []connector.CorrelationValue {
	surface, surfaceOK := correlationSurfaceForRail(rail)
	result := make([]connector.CorrelationValue, 0, len(values))
	for _, value := range values {
		if correlationOccurrenceIdentityTarget(value.Target) {
			if !surfaceOK {
				continue
			}
			if _, ok := spec.MirrorProofForValue(surface, value); !ok {
				continue
			}
			if rail == audit.CorrelationRailNativeOTLP &&
				!spec.IsAuthoritativeValue(surface, value) {
				continue
			}
		}
		result = append(result, value)
	}
	return result
}

func correlationSurfaceForRail(rail audit.CorrelationRail) (connector.CorrelationSurface, bool) {
	switch rail {
	case audit.CorrelationRailHook:
		return connector.CorrelationSurfaceHook, true
	case audit.CorrelationRailNativeOTLP:
		return connector.CorrelationSurfaceNativeOTLP, true
	case audit.CorrelationRailProxy:
		return connector.CorrelationSurfaceProxy, true
	case audit.CorrelationRailStream:
		return connector.CorrelationSurfaceStream, true
	default:
		return "", false
	}
}

func correlationOccurrenceIdentityTarget(target connector.CorrelationTarget) bool {
	switch target {
	case connector.CorrelationTargetSourceEvent, connector.CorrelationTargetModelRequest,
		connector.CorrelationTargetModelResponse, connector.CorrelationTargetTool:
		return true
	default:
		return false
	}
}

func sameTypedCorrelationValue(left, right connector.CorrelationValue) bool {
	return left.Target == right.Target && left.Value == right.Value &&
		typedCorrelationNamespace(left) == typedCorrelationNamespace(right)
}

func correlationValueDigest(instance audit.ConnectorInstanceID, value connector.CorrelationValue) string {
	return gatewaylog.ComputePayloadHMAC(struct {
		Domain    string `json:"domain"`
		Instance  string `json:"connector_instance_id"`
		Namespace string `json:"namespace"`
		IDKind    string `json:"id_kind"`
		Target    string `json:"target"`
		Value     string `json:"value"`
	}{
		"correlation-identifier-v2", string(instance), normalizedCorrelationNamespace(value),
		normalizedCorrelationIDKind(value), string(value.Target), value.Value,
	})
}

func typedCorrelationNamespace(value connector.CorrelationValue) string {
	return normalizedCorrelationNamespace(value) + "/" + normalizedCorrelationIDKind(value)
}

func normalizedCorrelationNamespace(value connector.CorrelationValue) string {
	namespace := strings.TrimSpace(value.Namespace)
	if namespace == "" {
		namespace = "unknown"
	}
	return namespace
}

func normalizedCorrelationIDKind(value connector.CorrelationValue) string {
	kind := strings.TrimSpace(value.IDKind)
	if kind == "" {
		kind = string(value.Target)
	}
	return kind
}

func auditIdentifierKind(value connector.CorrelationValue) (audit.CorrelationIdentifierKind, bool) {
	if value.Target == connector.CorrelationTargetTurn && value.IDKind == "prompt" {
		return audit.CorrelationIdentifierPrompt, true
	}
	switch value.Target {
	case connector.CorrelationTargetSourceEvent:
		return audit.CorrelationIdentifierSourceEvent, true
	case connector.CorrelationTargetSourceSeq:
		return audit.CorrelationIdentifierSourceSequence, true
	case connector.CorrelationTargetSourceTime:
		return audit.CorrelationIdentifierSourceTimestamp, true
	case connector.CorrelationTargetMessage:
		return audit.CorrelationIdentifierMessage, true
	case connector.CorrelationTargetThread:
		return audit.CorrelationIdentifierThread, true
	case connector.CorrelationTargetStep:
		return audit.CorrelationIdentifierStep, true
	case connector.CorrelationTargetSession:
		return audit.CorrelationIdentifierSession, true
	case connector.CorrelationTargetRootSession:
		return audit.CorrelationIdentifierRootSession, true
	case connector.CorrelationTargetParentSession:
		return audit.CorrelationIdentifierParentSession, true
	case connector.CorrelationTargetChildSession:
		return audit.CorrelationIdentifierChildSession, true
	case connector.CorrelationTargetTurn:
		return audit.CorrelationIdentifierTurn, true
	case connector.CorrelationTargetAgent:
		return audit.CorrelationIdentifierAgent, true
	case connector.CorrelationTargetRootAgent:
		return audit.CorrelationIdentifierRootAgent, true
	case connector.CorrelationTargetParentAgent:
		return audit.CorrelationIdentifierParentAgent, true
	case connector.CorrelationTargetChildAgent:
		return audit.CorrelationIdentifierChildAgent, true
	case connector.CorrelationTargetExecution:
		return audit.CorrelationIdentifierExecution, true
	case connector.CorrelationTargetModelRequest:
		return audit.CorrelationIdentifierModelRequest, true
	case connector.CorrelationTargetModelResponse:
		return audit.CorrelationIdentifierModelResponse, true
	case connector.CorrelationTargetAction:
		return audit.CorrelationIdentifierAction, true
	case connector.CorrelationTargetTool:
		return audit.CorrelationIdentifierTool, true
	default:
		return "", false
	}
}

// correlationIdentifierStored reports whether correlation_identifiers keeps
// identifiers of kind, so whether the matcher looks them up. A turn (or
// prompt) or agent identifier matched another event only as
// scoped-native-membership: a belongs_to between two semantic events that
// putCorrelationMatchRelationship drops, ranked below the session identifier
// that every such event also carries. The turn and agent nodes of the graph
// come from the occurrence (putHookIdentityRelationships, the native and LLM
// rail edges) and the observation columns, not from these rows. The session
// identifier stays: the tool chain partitions an event by it
// (loadExactToolChainSession). Rows a 1.0.9 binary stored stay until
// retention removes their event (S8 R5).
func correlationIdentifierStored(kind audit.CorrelationIdentifierKind) bool {
	switch kind {
	case audit.CorrelationIdentifierTurn, audit.CorrelationIdentifierPrompt, audit.CorrelationIdentifierAgent:
		return false
	default:
		return true
	}
}

func correlationIdentityOrigin(origin connector.CorrelationOrigin) audit.CorrelationIdentityOrigin {
	switch origin {
	case connector.CorrelationOriginMinted:
		return audit.CorrelationOriginDefenseClawMinted
	case connector.CorrelationOriginDerived, connector.CorrelationOriginInferred:
		return audit.CorrelationOriginDerived
	case connector.CorrelationOriginTraceExact:
		return audit.CorrelationOriginTraceExact
	default:
		return audit.CorrelationOriginReported
	}
}

func dedupeCorrelationValues(slices []connector.CorrelationValue, canonical map[connector.CorrelationTarget]connector.CorrelationValue) []connector.CorrelationValue {
	values := append([]connector.CorrelationValue(nil), slices...)
	for _, value := range canonical {
		values = append(values, value)
	}
	seen := make(map[string]bool, len(values))
	out := values[:0]
	for _, value := range values {
		key := string(value.Target) + "\x00" + typedCorrelationNamespace(value) + "\x00" + value.Value
		if value.Value == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}

// correlationReceiptForHook is the delivery receipt of a hook occurrence.
// caller (hookReceiptCaller) scopes it to the verified account that sent
// the hook: on a managed host every account's hooks share one connector
// instance, and the same body from another account is that account's own
// call, never a replay of the first one's, so it keeps its own decision
// records (GAP-1028).
func correlationReceiptForHook(
	spec connector.CorrelationSpec,
	instance audit.ConnectorInstanceID,
	caller, sourceDigest, fingerprint string,
	now time.Time,
) *audit.CorrelationReceiptClaim {
	if sourceDigest == "" ||
		!spec.AllowsReceiptTarget(connector.CorrelationTargetSourceEvent) {
		return nil
	}
	channel := string(connector.CorrelationSurfaceHook)
	if caller != "" {
		channel += "/caller=" + caller
	}
	return &audit.CorrelationReceiptClaim{SourceKeyDigest: correlationReceiptSourceKey(
		instance, audit.CorrelationRailHook, channel, sourceDigest,
	), FingerprintSHA256: fingerprint,
		ReceivedAt: now, ExpiresAt: now.Add(correlationReceiptTTL)}
}

// hookReceiptCaller is the verified caller of a hook (verifiedAuditCaller),
// "" when the gateway has none.
func hookReceiptCaller(ctx context.Context) string {
	caller, ok := verifiedAuditCaller(ctx)
	if !ok || caller.ID == "" {
		return ""
	}
	return caller.IDKind + ":" + caller.ID
}

// reviewedHookToolRetryDigest admits a provider tool invocation ID as an
// exact same-rail delivery identity only when its precise hook field has an
// immutable mirror proof. Session and tool values are HMAC-digested before
// they enter the receipt key, and tool lifecycle scoping keeps the matching
// PostToolUse occurrence distinct. Missing, minted, or generic aliases fail
// closed to a fresh occurrence.
func reviewedHookToolRetryDigest(
	spec connector.CorrelationSpec,
	instance audit.ConnectorInstanceID,
	req agentHookRequest,
	lifecycle connector.CorrelationLifecycle,
) string {
	if lifecycle != connector.CorrelationLifecycleToolStart ||
		instance == "" ||
		strings.TrimSpace(req.SessionID) == "" ||
		strings.TrimSpace(req.ToolInvocationID) == "" {
		return ""
	}
	session, sessionOK := req.CorrelationValues[connector.CorrelationTargetSession]
	tool, toolOK := req.CorrelationValues[connector.CorrelationTargetTool]
	if !sessionOK || !toolOK ||
		session.Value != req.SessionID ||
		tool.Value != req.ToolInvocationID ||
		tool.Origin != connector.CorrelationOriginReported {
		return ""
	}
	proofID, proven := spec.MirrorProofForValue(
		connector.CorrelationSurfaceHook,
		tool,
	)
	if !proven {
		return ""
	}
	sessionDigest := correlationValueDigest(instance, session)
	toolDigest := correlationValueDigest(instance, tool)
	if sessionDigest == "" || toolDigest == "" {
		return ""
	}
	return gatewaylog.ComputePayloadHMAC(struct {
		Domain        string `json:"domain"`
		Instance      string `json:"connector_instance_id"`
		Profile       string `json:"profile_version"`
		Lifecycle     string `json:"lifecycle"`
		SessionDigest string `json:"session_digest"`
		ToolDigest    string `json:"tool_digest"`
		ProofID       string `json:"proof_id"`
	}{
		Domain:        "correlation-hook-tool-retry-v1",
		Instance:      string(instance),
		Profile:       string(spec.ProfileVersion),
		Lifecycle:     string(lifecycle),
		SessionDigest: sessionDigest,
		ToolDigest:    toolDigest,
		ProofID:       proofID,
	})
}

// correlationReceiptSourceKey scopes delivery idempotency to one authenticated
// rail and channel. The unsalted typed identifier remains in
// correlation_identifiers so a hook and native OTLP leaf that report the same
// provider occurrence can be retained separately and joined as same_as. If the
// receipt reused that rail-agnostic digest, their necessarily different wire
// fingerprints would be misclassified as an integrity conflict.
func correlationReceiptSourceKey(
	instance audit.ConnectorInstanceID,
	rail audit.CorrelationRail,
	channel, sourceDigest string,
) string {
	if instance == "" || rail == "" || strings.TrimSpace(channel) == "" || sourceDigest == "" {
		return ""
	}
	return gatewaylog.ComputePayloadHMAC(struct {
		Domain       string `json:"domain"`
		Instance     string `json:"connector_instance_id"`
		Rail         string `json:"rail"`
		Channel      string `json:"channel"`
		SourceDigest string `json:"source_digest"`
	}{
		Domain: "correlation-delivery-receipt-v2", Instance: string(instance),
		Rail: string(rail), Channel: channel, SourceDigest: sourceDigest,
	})
}

func receiptLookup(receipt *audit.CorrelationReceiptClaim) *audit.CorrelationReceiptLookup {
	if receipt == nil {
		return nil
	}
	return &audit.CorrelationReceiptLookup{SourceKeyDigest: receipt.SourceKeyDigest, FingerprintSHA256: receipt.FingerprintSHA256}
}

func mirrorCompatibilityForHook(spec connector.CorrelationSpec, lifecycle connector.CorrelationLifecycle) *audit.CorrelationMirrorCompatibility {
	return mirrorCompatibilityForRail(spec, audit.CorrelationRailHook, lifecycle)
}

func mirrorCompatibilityForRail(
	spec connector.CorrelationSpec,
	rail audit.CorrelationRail,
	lifecycle connector.CorrelationLifecycle,
) *audit.CorrelationMirrorCompatibility {
	kinds := make([]audit.CorrelationIdentifierKind, 0, len(spec.MirrorIdentityTargets))
	seen := make(map[audit.CorrelationIdentifierKind]bool, len(spec.MirrorIdentityTargets))
	proofIDs := make([]string, 0, len(spec.MirrorIdentityTargets))
	seenProof := make(map[string]bool, len(spec.MirrorIdentityTargets))
	for _, target := range spec.MirrorIdentityTargets {
		if !spec.NativeTelemetry.IsAuthoritative(target) {
			continue
		}
		proofID, proven := spec.MirrorProofIDForTarget(target)
		if !proven {
			continue
		}
		if !correlationMirrorTargetAppliesToLifecycle(target, lifecycle) {
			continue
		}
		kind, ok := auditIdentifierKind(connector.CorrelationValue{Target: target})
		occurrenceLevel := kind == audit.CorrelationIdentifierModelRequest ||
			kind == audit.CorrelationIdentifierModelResponse || kind == audit.CorrelationIdentifierTool ||
			kind == audit.CorrelationIdentifierSourceEvent
		if ok && occurrenceLevel && !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
			if !seenProof[proofID] {
				seenProof[proofID] = true
				proofIDs = append(proofIDs, proofID)
			}
		}
	}
	if len(kinds) == 0 {
		return nil
	}
	return &audit.CorrelationMirrorCompatibility{Rail: rail, EventName: string(lifecycle),
		RuleID: strings.Join(proofIDs, "+"), RuleVersion: string(spec.ProfileVersion),
		EquivalentIdentifierKinds: kinds}
}

func exactIdentityCompatibleRails(
	spec connector.CorrelationSpec,
	rail audit.CorrelationRail,
) []audit.CorrelationRail {
	if spec.NativeTelemetry.Stability == connector.NativeTelemetryNone {
		return nil
	}
	if rail != audit.CorrelationRailNativeOTLP {
		return []audit.CorrelationRail{audit.CorrelationRailNativeOTLP}
	}
	result := make([]audit.CorrelationRail, 0, len(spec.Surfaces))
	seen := make(map[audit.CorrelationRail]bool, len(spec.Surfaces))
	for _, surface := range spec.Surfaces {
		var candidate audit.CorrelationRail
		switch surface {
		case connector.CorrelationSurfaceHook:
			candidate = audit.CorrelationRailHook
		case connector.CorrelationSurfaceProxy:
			candidate = audit.CorrelationRailProxy
		case connector.CorrelationSurfaceStream:
			candidate = audit.CorrelationRailStream
		default:
			continue
		}
		if !seen[candidate] {
			seen[candidate] = true
			result = append(result, candidate)
		}
	}
	return result
}

func validExactIdentityClaimKind(kind audit.CorrelationIdentifierKind) bool {
	switch kind {
	case audit.CorrelationIdentifierSourceEvent, audit.CorrelationIdentifierModelRequest,
		audit.CorrelationIdentifierModelResponse, audit.CorrelationIdentifierTool:
		return true
	default:
		return false
	}
}

// correlationExactIdentityClaims converts only reviewed, same-phase provider
// occurrence IDs into atomic cross-rail claims. Membership IDs (session, turn,
// message, agent, execution) are preserved and linked as typed graph nodes but
// can never collapse two occurrences. Minted or cursor-derived IDs are also
// excluded because they were not independently reported on this rail.
func correlationExactIdentityClaims(
	spec connector.CorrelationSpec,
	instance audit.ConnectorInstanceID,
	rail audit.CorrelationRail,
	lifecycle connector.CorrelationLifecycle,
	values []connector.CorrelationValue,
) []audit.CorrelationExactIdentityClaim {
	surface, surfaceOK := correlationSurfaceForRail(rail)
	if !surfaceOK {
		return nil
	}
	compatibleRails := exactIdentityCompatibleRails(spec, rail)
	if len(compatibleRails) == 0 {
		return nil
	}
	claims := make([]audit.CorrelationExactIdentityClaim, 0, len(values)*len(compatibleRails))
	seen := make(map[string]bool, len(values)*len(compatibleRails))
	for _, value := range values {
		if value.Origin != connector.CorrelationOriginReported &&
			value.Origin != connector.CorrelationOriginTraceExact {
			continue
		}
		proofID, proven := spec.MirrorProofForValue(surface, value)
		if !proven || !correlationMirrorTargetAppliesToLifecycle(value.Target, lifecycle) ||
			(rail == audit.CorrelationRailNativeOTLP && !spec.IsAuthoritativeValue(surface, value)) {
			continue
		}
		kind, ok := auditIdentifierKind(value)
		if !ok || !validExactIdentityClaimKind(kind) {
			continue
		}
		digest := correlationValueDigest(instance, value)
		if digest == "" {
			continue
		}
		for _, compatibleRail := range compatibleRails {
			claim := audit.CorrelationExactIdentityClaim{
				Namespace: typedCorrelationNamespace(value), Kind: kind, ValueDigest: digest,
				EventName: string(lifecycle), Rail: rail, CompatibleRail: compatibleRail,
				RuleID: proofID, RuleVersion: string(spec.ProfileVersion),
			}
			key := claim.Namespace + "\x00" + string(claim.Kind) + "\x00" + claim.ValueDigest +
				"\x00" + string(claim.CompatibleRail)
			if seen[key] {
				continue
			}
			seen[key] = true
			claims = append(claims, claim)
		}
	}
	return claims
}

// A provider ID can be authoritative while still describing an enclosing
// operation instead of the current occurrence. In particular, response and
// interaction IDs often appear on every tool event produced by that response.
// Restrict mirror authority to the lifecycle whose boundary the ID names so
// two tool calls sharing one response can never collapse into one event.
func correlationMirrorTargetAppliesToLifecycle(
	target connector.CorrelationTarget,
	lifecycle connector.CorrelationLifecycle,
) bool {
	if target == connector.CorrelationTargetSourceEvent {
		return true
	}
	switch lifecycle {
	case connector.CorrelationLifecycleModelStart:
		return target == connector.CorrelationTargetModelRequest ||
			target == connector.CorrelationTargetMessage
	case connector.CorrelationLifecycleModelEnd:
		return target == connector.CorrelationTargetModelResponse ||
			target == connector.CorrelationTargetMessage
	case connector.CorrelationLifecycleToolStart, connector.CorrelationLifecycleToolEnd:
		return target == connector.CorrelationTargetTool
	case connector.CorrelationLifecycleTurnStart, connector.CorrelationLifecycleTurnEnd:
		return target == connector.CorrelationTargetMessage
	default:
		return false
	}
}

func putCorrelationMatchRelationships(
	ctx context.Context,
	tx *audit.CorrelationTx,
	semantic audit.SemanticEventID,
	occurrence audit.CorrelationOccurrenceResult,
	match audit.CorrelationMatchResult,
	now time.Time,
) ([]audit.CorrelationRelationship, error) {
	if occurrence.Status == audit.CorrelationOccurrenceConflict || len(occurrence.IdentityEvidence) == 0 {
		relationship, err := putCorrelationMatchRelationship(ctx, tx, semantic, occurrence, match, now)
		if err != nil || relationship == nil {
			return nil, err
		}
		return []audit.CorrelationRelationship{*relationship}, nil
	}
	relationships := make([]audit.CorrelationRelationship, 0, len(occurrence.IdentityEvidence))
	seen := make(map[audit.SemanticEventID]bool, len(occurrence.IdentityEvidence))
	for _, evidence := range occurrence.IdentityEvidence {
		if evidence.SemanticEventID == "" || evidence.SemanticEventID == semantic || seen[evidence.SemanticEventID] {
			continue
		}
		seen[evidence.SemanticEventID] = true
		exactMatch := audit.CorrelationMatchResult{
			Rank:                   audit.CorrelationMatchNativeIdentifier,
			MatchedSemanticEventID: evidence.SemanticEventID,
			LogicalEventID:         occurrence.LogicalEventID, Method: audit.CorrelationMethodReported,
			RuleID: evidence.RuleID, RuleVersion: evidence.RuleVersion,
			MergeAllowed: true, RelationshipType: audit.CorrelationSameAs,
		}
		relationship, err := putCorrelationMatchRelationship(ctx, tx, semantic, occurrence, exactMatch, now)
		if err != nil {
			return nil, err
		}
		if relationship != nil {
			relationships = append(relationships, *relationship)
		}
	}
	return relationships, nil
}

func putCorrelationMatchRelationship(ctx context.Context, tx *audit.CorrelationTx, semantic audit.SemanticEventID, occurrence audit.CorrelationOccurrenceResult, match audit.CorrelationMatchResult, now time.Time) (*audit.CorrelationRelationship, error) {
	target := match.MatchedSemanticEventID
	relationType := match.RelationshipType
	method := match.Method
	ruleID, ruleVersion := match.RuleID, match.RuleVersion
	status := audit.CorrelationRelationshipActive
	if occurrence.Status == audit.CorrelationOccurrenceConflict {
		target = occurrence.ConflictsWith
		relationType = audit.CorrelationCorrelatesWith
		method = audit.CorrelationMethodReported
		ruleID, ruleVersion = "source-receipt-conflict", "v1"
		status = audit.CorrelationRelationshipConflicted
	} else if match.CandidateOnly {
		status = audit.CorrelationRelationshipCandidate
	}
	// A grouping identifier or pending start proves membership in a typed
	// session/turn/model/tool node, not membership in another semantic event.
	// Those typed edges are materialized separately. Emitting semantic-event
	// -> semantic-event belongs_to here would give an arbitrary observation the
	// meaning of the shared business identity.
	if !match.MergeAllowed && relationType == audit.CorrelationBelongsTo {
		return nil, nil
	}
	if target == "" || target == semantic || relationType == "" || method == "" {
		return nil, nil
	}
	relationship, err := tx.PutRelationship(ctx, audit.CorrelationRelationshipInput{
		FromKind: audit.CorrelationNodeSemanticEvent, FromID: string(semantic),
		ToKind: audit.CorrelationNodeSemanticEvent, ToID: string(target), Type: relationType,
		Method: method, RuleID: ruleID, RuleVersion: ruleVersion, Status: status, ObservedAt: now,
	})
	if err != nil {
		return nil, err
	}
	if err := putCorrelationRelationshipEvidence(
		ctx, tx, &relationship, semantic, now,
	); err != nil {
		return nil, err
	}
	return &relationship, nil
}

func putCorrelationRelationshipEvidence(
	ctx context.Context,
	tx *audit.CorrelationTx,
	relationship *audit.CorrelationRelationship,
	semantic audit.SemanticEventID,
	now time.Time,
) error {
	return putCorrelationRelationshipEvidenceOf(ctx, tx, relationship, semantic, now, false)
}

// putCorrelationRelationshipEvidenceOf is putCorrelationRelationshipEvidence;
// with firstSource the occurrence is recorded only as the first source of an
// edge that has no source evidence (audit PutRelationshipFirstSourceEvidence).
func putCorrelationRelationshipEvidenceOf(
	ctx context.Context,
	tx *audit.CorrelationTx,
	relationship *audit.CorrelationRelationship,
	semantic audit.SemanticEventID,
	now time.Time,
	firstSource bool,
) error {
	if relationship == nil {
		return fmt.Errorf("correlation relationship evidence requires relationship")
	}
	evidence := audit.CorrelationRelationshipEvidence{
		RelationshipID: relationship.RelationshipID, SemanticEventID: semantic,
		Role: audit.CorrelationEvidenceSource, Integrity: audit.CorrelationIntegrityVerified, CreatedAt: now,
	}
	var err error
	if firstSource {
		_, _, err = tx.PutRelationshipFirstSourceEvidence(ctx, evidence)
	} else {
		_, err = tx.PutRelationshipEvidence(ctx, evidence)
	}
	if err != nil {
		return err
	}
	evidenceCount, err := tx.RelationshipEvidenceCount(ctx, relationship.RelationshipID)
	if err != nil {
		return err
	}
	if evidenceCount <= 0 {
		return fmt.Errorf("correlation relationship has no durable evidence")
	}
	relationship.EvidenceCount = evidenceCount
	return nil
}

func putCorrelationTraceTopology(ctx context.Context, tx *audit.CorrelationTx, semantic audit.SemanticEventID, traceID, spanID string, now time.Time) ([]audit.CorrelationRelationship, error) {
	var relationships []audit.CorrelationRelationship
	nodes := make([]struct {
		kind audit.CorrelationNodeKind
		id   string
		rule string
	}, 0, 2)
	traceValid := validCorrelationHexID(traceID, 16)
	if traceValid {
		nodes = append(nodes, struct {
			kind audit.CorrelationNodeKind
			id   string
			rule string
		}{audit.CorrelationNodeTrace, traceID, "reported-trace-membership"})
	}
	if traceValid && validCorrelationHexID(spanID, 8) {
		nodes = append(nodes, struct {
			kind audit.CorrelationNodeKind
			id   string
			rule string
		}{audit.CorrelationNodeSpan, traceID + ":" + spanID, "reported-span-membership"})
	}
	for _, node := range nodes {
		relationship, err := tx.PutRelationship(ctx, audit.CorrelationRelationshipInput{
			FromKind: audit.CorrelationNodeSemanticEvent, FromID: string(semantic),
			ToKind: node.kind, ToID: node.id, Type: audit.CorrelationBelongsTo,
			Method: audit.CorrelationMethodTraceExact, RuleID: node.rule, RuleVersion: "v1",
			Status: audit.CorrelationRelationshipActive, ObservedAt: now,
		})
		if err != nil {
			return nil, err
		}
		if err := putCorrelationRelationshipEvidence(
			ctx, tx, &relationship, semantic, now,
		); err != nil {
			return nil, err
		}
		relationships = append(relationships, relationship)
	}
	return relationships, nil
}

type hookIdentityRelationshipFact struct {
	fromKind   audit.CorrelationNodeKind
	fromID     string
	fromTarget connector.CorrelationTarget
	toKind     audit.CorrelationNodeKind
	toID       string
	toTarget   connector.CorrelationTarget
	typeName   audit.CorrelationRelationshipType
	ruleID     string
}

// hookSessionScopedRelationshipRules are the identity edges of a session
// that every hook of the session reports again: its turn and agent
// membership and its reported lineage. Their first hook is their source
// evidence; later hooks refresh the edge (last seen) without a row each, so
// the evidence of an edge, its exported evidence count and the writer time
// of a hook no longer grow with the session (S8 GW1, rel-1-0-10 GAP-0621).
// Edges of one tool call or model request keep one row per hook (a start and
// an end).
var hookSessionScopedRelationshipRules = map[string]bool{
	"turn-session-membership":   true,
	"agent-session-membership":  true,
	"reported-session-lineage":  true,
	"reported-agent-lineage":    true,
	"reported-agent-delegation": true,
}

// putHookIdentityRelationships materializes only relationships supported by
// reviewed connector identities or deterministic lifecycle state. Trace
// parentage is deliberately absent: an OTLP parent span is causal topology,
// never agent lineage. Missing or inferred parent claims remain unresolved
// instead of creating a graph edge.
func putHookIdentityRelationships(
	ctx context.Context,
	tx *audit.CorrelationTx,
	semantic audit.SemanticEventID,
	req agentHookRequest,
	spec connector.CorrelationSpec,
	lifecycle connector.CorrelationLifecycle,
	now time.Time,
) ([]audit.CorrelationRelationship, error) {
	semanticID := string(semantic)
	facts := []hookIdentityRelationshipFact{
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeSession, req.SessionID, connector.CorrelationTargetSession, audit.CorrelationBelongsTo, "occurrence-session-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeTurn, req.TurnID, connector.CorrelationTargetTurn, audit.CorrelationBelongsTo, "occurrence-turn-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent, audit.CorrelationBelongsTo, "occurrence-agent-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeExecution, req.ExecutionID, connector.CorrelationTargetExecution, audit.CorrelationBelongsTo, "occurrence-execution-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeTool, req.ToolInvocationID, connector.CorrelationTargetTool, audit.CorrelationBelongsTo, "occurrence-tool-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeModelRequest, req.ModelRequestID, connector.CorrelationTargetModelRequest, audit.CorrelationBelongsTo, "occurrence-model-request-membership"},
		{audit.CorrelationNodeSemanticEvent, semanticID, "", audit.CorrelationNodeModelResponse, req.ModelResponseID, connector.CorrelationTargetModelResponse, audit.CorrelationBelongsTo, "occurrence-model-response-membership"},
		{audit.CorrelationNodeTurn, req.TurnID, connector.CorrelationTargetTurn, audit.CorrelationNodeSession, req.SessionID, connector.CorrelationTargetSession, audit.CorrelationBelongsTo, "turn-session-membership"},
		{audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent, audit.CorrelationNodeSession, req.SessionID, connector.CorrelationTargetSession, audit.CorrelationBelongsTo, "agent-session-membership"},
	}

	if req.ParentSessionID != "" && req.SessionID != "" && req.ParentSessionID != req.SessionID {
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeSession, req.ParentSessionID, connector.CorrelationTargetParentSession,
			audit.CorrelationNodeSession, req.SessionID, connector.CorrelationTargetSession,
			audit.CorrelationParentOf, "reported-session-lineage",
		})
	}
	if req.ParentAgentID != "" && req.AgentID != "" && req.ParentAgentID != req.AgentID {
		facts = append(facts,
			hookIdentityRelationshipFact{
				audit.CorrelationNodeAgent, req.ParentAgentID, connector.CorrelationTargetParentAgent,
				audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent,
				audit.CorrelationParentOf, "reported-agent-lineage",
			},
			hookIdentityRelationshipFact{
				audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent,
				audit.CorrelationNodeAgent, req.ParentAgentID, connector.CorrelationTargetParentAgent,
				audit.CorrelationDelegatedBy, "reported-agent-delegation",
			},
		)
	}
	if req.AgentID != "" && req.ToolInvocationID != "" &&
		(lifecycle == connector.CorrelationLifecycleToolStart || lifecycle == connector.CorrelationLifecycleToolEnd) {
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent,
			audit.CorrelationNodeTool, req.ToolInvocationID, connector.CorrelationTargetTool,
			audit.CorrelationInvokes, "agent-tool-invocation",
		})
	}
	if req.AgentID != "" && req.ModelRequestID != "" &&
		(lifecycle == connector.CorrelationLifecycleModelStart || lifecycle == connector.CorrelationLifecycleModelEnd) {
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent,
			audit.CorrelationNodeModelRequest, req.ModelRequestID, connector.CorrelationTargetModelRequest,
			audit.CorrelationInvokes, "agent-model-invocation",
		})
	}
	if req.ModelResponseID != "" && req.ModelRequestID != "" {
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeModelResponse, req.ModelResponseID, connector.CorrelationTargetModelResponse,
			audit.CorrelationNodeModelRequest, req.ModelRequestID, connector.CorrelationTargetModelRequest,
			audit.CorrelationRespondsTo, "model-response-request",
		})
	}
	if lifecycle == connector.CorrelationLifecycleSubagentStart && req.AgentID != "" && req.ToolInvocationID != "" {
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeAgent, req.AgentID, connector.CorrelationTargetAgent,
			audit.CorrelationNodeTool, req.ToolInvocationID, connector.CorrelationTargetTool,
			audit.CorrelationCausedBy, "spawned-agent-tool-cause",
		})
	}
	if lifecycle == connector.CorrelationLifecycleToolEnd && req.ChildAgentID != "" && req.ToolInvocationID != "" {
		// The result of a spawning call names the agent it ran (Claude
		// Code's Agent tool: tool_response.agentId): the subagent, whose
		// own hooks carry that ID, was caused by this call. Both IDs are the
		// connector's own, so the edge joins the nodes its hooks name.
		facts = append(facts, hookIdentityRelationshipFact{
			audit.CorrelationNodeAgent, req.ChildAgentID, connector.CorrelationTargetChildAgent,
			audit.CorrelationNodeTool, req.ToolInvocationID, connector.CorrelationTargetTool,
			audit.CorrelationCausedBy, "spawned-agent-tool-result",
		})
	}

	profileVersion := string(spec.ProfileVersion)
	if profileVersion == "" {
		profileVersion = "unknown"
	}
	relationships := make([]audit.CorrelationRelationship, 0, len(facts))
	for _, fact := range facts {
		if fact.fromID == "" || fact.toID == "" ||
			(fact.fromKind == fact.toKind && fact.fromID == fact.toID) || fact.typeName == "" {
			continue
		}
		method, ok := hookRelationshipMethod(req, fact.fromTarget, fact.toTarget)
		if !ok {
			continue
		}
		relationship, err := tx.PutRelationship(ctx, audit.CorrelationRelationshipInput{
			FromKind: fact.fromKind, FromID: fact.fromID, ToKind: fact.toKind, ToID: fact.toID,
			Type: fact.typeName, Method: method, RuleID: fact.ruleID, RuleVersion: profileVersion,
			Status: audit.CorrelationRelationshipActive, ObservedAt: now,
		})
		if err != nil {
			return nil, err
		}
		if err := putCorrelationRelationshipEvidenceOf(
			ctx, tx, &relationship, semantic, now, hookSessionScopedRelationshipRules[fact.ruleID],
		); err != nil {
			return nil, err
		}
		relationships = append(relationships, relationship)
	}
	return relationships, nil
}

func hookRelationshipMethod(
	req agentHookRequest,
	targets ...connector.CorrelationTarget,
) (audit.CorrelationRelationshipMethod, bool) {
	method := audit.CorrelationMethodReported
	for _, target := range targets {
		if target == "" {
			continue
		}
		origin, found := req.CorrelationOrigins[target]
		if !found {
			// Cursor restoration and lifecycle-owned parent/session handoff are
			// deterministic associations, not provider-reported facts.
			method = audit.CorrelationMethodDerived
			continue
		}
		switch origin {
		case connector.CorrelationOriginReported:
		case connector.CorrelationOriginMinted, connector.CorrelationOriginDerived:
			method = audit.CorrelationMethodDerived
		case connector.CorrelationOriginTraceExact:
			// Trace evidence is persisted through putCorrelationTraceTopology;
			// it cannot by itself prove a business-identity or lineage edge.
			method = audit.CorrelationMethodDerived
		case connector.CorrelationOriginInferred:
			return "", false
		default:
			return "", false
		}
	}
	return method, true
}

func nextHookCorrelationCursor(existing audit.CorrelationCursor, found bool, instance audit.ConnectorInstanceID, req agentHookRequest, spec connector.CorrelationSpec, lifecycle connector.CorrelationLifecycle, semantic audit.SemanticEventID, now time.Time) audit.CorrelationCursor {
	cursor := existing
	if !found {
		cursor = audit.CorrelationCursor{ConnectorInstanceID: instance, SessionID: req.SessionID, AgentID: req.AgentID, Active: true}
	}
	cursor.Sequence++
	cursor.Phase = string(lifecycle)
	cursor.LastSemanticEventID = semantic
	cursor.ProfileVersion = string(spec.ProfileVersion)
	cursor.UpdatedAt = now
	cursor.ExecutionID = firstNonEmpty(req.ExecutionID, cursor.ExecutionID)
	cursor.RootAgentID = firstNonEmpty(req.RootAgentID, cursor.RootAgentID)
	cursor.ParentAgentID = firstNonEmpty(req.ParentAgentID, cursor.ParentAgentID)
	cursor.RootSessionID = firstNonEmpty(req.RootSessionID, cursor.RootSessionID)
	cursor.ParentSessionID = firstNonEmpty(req.ParentSessionID, cursor.ParentSessionID)
	if spec.Allows(connector.CorrelationInferenceAgentlessMainAgent) && cursor.ParentAgentID == "" &&
		req.CorrelationOrigins[connector.CorrelationTargetAgent] != connector.CorrelationOriginReported {
		// The hook reported no agent (DefenseClaw minted the main agent's ID,
		// or restored it from this cursor or the call's pending start), so
		// under this profile it is the main agent's: its cursor is its own
		// root, which FindActiveRootCursor looks for.
		cursor.RootAgentID = firstNonEmpty(cursor.RootAgentID, cursor.AgentID)
	}
	switch lifecycle {
	case connector.CorrelationLifecycleSessionStart:
		cursor.Active = true
	case connector.CorrelationLifecycleSessionEnd:
		cursor.Active = false
		cursor.ActiveTurnID = ""
		cursor.ActivePromptID = ""
	case connector.CorrelationLifecycleTurnStart:
		cursor.ActiveTurnID = req.TurnID
		if value := req.CorrelationValues[connector.CorrelationTargetTurn]; value.IDKind == "prompt" {
			cursor.ActivePromptID = req.TurnID
		}
	case connector.CorrelationLifecycleTurnEnd:
		cursor.ActiveTurnID = ""
		cursor.ActivePromptID = ""
	}
	return cursor
}

func correlationCanonicalEventName(spec connector.CorrelationSpec, event string) string {
	if lifecycle, ok := spec.LifecycleForEvent(event); ok {
		return string(lifecycle)
	}
	event = strings.TrimSpace(event)
	if event == "" {
		return "unknown"
	}
	return event
}

func correlationCompleteness(value connector.CorrelationCompleteness) audit.CorrelationCompleteness {
	levels := []connector.CorrelationCompletenessLevel{value.Session, value.Turn, value.AgentLifecycle, value.Tool, value.Model, value.NativeOTLP}
	allComplete := true
	for _, level := range levels {
		if level == connector.CorrelationCompletenessUnknown {
			return audit.CorrelationUnknown
		}
		allComplete = allComplete && level == connector.CorrelationCompletenessComplete
	}
	if allComplete {
		return audit.CorrelationComplete
	}
	return audit.CorrelationPartial
}

func parseCorrelationSourceTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func validCorrelationUUIDv7(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed.Version() == 7 && parsed.String() == strings.ToLower(value)
}

func contextWithHookCorrelation(ctx context.Context, req agentHookRequest, traceID string) context.Context {
	envelope := audit.EnvelopeFromContext(ctx)
	envelope.SemanticEventID = req.SemanticEventID
	envelope.LogicalEventID = req.LogicalEventID
	envelope.ConnectorInstanceID = req.ConnectorInstanceID
	envelope.Connector = req.ConnectorName
	if req.SessionID != "" {
		envelope.SessionID = req.SessionID
	}
	if req.TurnID != "" {
		envelope.TurnID = req.TurnID
	}
	if req.AgentID != "" {
		envelope.AgentID = req.AgentID
	}
	if req.ToolInvocationID != "" {
		envelope.ToolID = req.ToolInvocationID
	}
	if traceID != "" {
		envelope.TraceID = traceID
	}
	return audit.ContextWithEnvelope(ctx, envelope)
}
