// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/gateway/notifier"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/managed/mcpasuser"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"mvdan.cc/sh/v3/syntax"
)

// fallbackConnectorRegistry is a process-singleton built on first
// use, exclusively for code paths that look up connector
// capabilities BEFORE APIServer.connectorRegistry is set (early
// init, tests that bypass NewAPIServer, plugin discovery probes).
//
// Why a singleton: NewDefaultRegistry registers ten builtin
// connectors and walks the plugin directory; on the hook hot path
// (every hookCapabilities call), constructing it per-invocation
// turns each block-vs-allow decision into ten allocations and a
// directory walk. The singleton amortises that to once per process.
//
// Thread-safety: sync.Once gives us a happens-before guarantee on
// the assignment, and Registry.Get is documented as concurrent-safe
// for read traffic. We never mutate the singleton after init —
// that's intentional, because the production path already builds a
// per-server registry in NewAPIServer; this is the legacy fallback.
var (
	fallbackConnectorRegistryOnce sync.Once
	fallbackConnectorRegistry     *connector.Registry
)

func getFallbackConnectorRegistry() *connector.Registry {
	fallbackConnectorRegistryOnce.Do(func() {
		fallbackConnectorRegistry = connector.NewDefaultRegistry()
	})
	return fallbackConnectorRegistry
}

type agentHookRequest struct {
	pendingOccurrenceID string
	pendingBodyBytes    int64
	// pendingJournaled is a call whose occurrence has a journal row
	// recovery reads (journalHookDelivery on a gateway that runs it, or a
	// call recovery itself replays).
	pendingJournaled             bool
	pendingRecovery              bool
	pendingProvenance            *pendingHookProvenance
	sandboxReceiptAcknowledgment bool
	pendingSandboxCallRef        string
	managedWatch                 bool   // managed gateway: watch paths follow the verified caller (GAP-0066)
	watchHome                    string // that caller's home, empty when unresolved
	ConnectorName                string
	AgentID                      string
	AgentName                    string
	AgentType                    string
	RootAgentID                  string
	ParentAgentID                string
	ChildAgentID                 string
	HookEventName                string
	SemanticEventID              string
	LogicalEventID               string
	ConnectorInstanceID          string
	SessionID                    string
	ThreadID                     string
	TurnID                       string
	MessageID                    string
	RootSessionID                string
	ParentSessionID              string
	ChildSessionID               string
	ToolInvocationID             string
	ModelRequestID               string
	ModelResponseID              string
	SourceEventID                string
	SourceSequence               string
	SourceTimestamp              string
	SourceNamespace              string
	SourceIDKind                 string
	ExecutionID                  string
	StepID                       string
	CorrelationProfileVersion    connector.CorrelationProfileVersion
	CorrelationCompleteness      connector.CorrelationCompleteness
	CorrelationSurface           connector.CorrelationSurface
	CorrelationOrigins           map[connector.CorrelationTarget]connector.CorrelationOrigin
	CorrelationValues            map[connector.CorrelationTarget]connector.CorrelationValue
	CorrelationIdentifiers       []connector.CorrelationValue
	SuppressCorrelationEmit      bool
	CorrelationUnavailable       bool // correlation failed, not a replay: decision exported without join IDs, still audited
	CorrelationReceipt           *audit.CorrelationReceiptLocator
	CWD                          string
	ReportedCWD                  string // the cwd as sent, before hookCWDForContext; user text only (requireSandboxHostRun)
	ToolName                     string
	// ToolNameIsLabel marks ToolName as a placeholder ("tool", "session",
	// "message", "subagent") filled in for logs and spans because the payload
	// named no tool. It is never sent to AID as a tool call's name.
	ToolNameIsLabel             bool
	ToolArgs                    json.RawMessage
	ToolArgsProjectionUncertain bool
	// ToolArgsAreHookEnvelope marks ToolArgs as the whole hook body, used when
	// the payload carries no tool-argument object.
	ToolArgsAreHookEnvelope bool
	// PromptField is the text of a declared prompt field of the payload
	// (prompt, user_prompt, userPrompt, initial_prompt, initialPrompt): what the
	// user typed, as opposed to the fallback fields Content may come from.
	PromptField string
	// ContentFromResultField marks Content as read from a result-shaped field
	// (tool_response, result, error, or a tool_info command/response), not from
	// a prompt-shaped one. A prompt event that carries only such text has no user
	// text: Content is still inspected, but never recorded as the user's task
	// (GAP-0150).
	ContentFromResultField bool
	// ToolCallUnparsed: the connector's decoder found no tool call it can
	// read (connector.HookProfileRequest.ToolCallUnparsed).
	ToolCallUnparsed bool
	// toolCallShapeUnparsed: ToolCallUnparsed for a reason other than the
	// missing write evidence of an argumentless Copilot callback (a
	// duplicate key, a decoy dialect field, both argument fields, a decoder
	// refusal). Such a callback is never bound to an earlier call.
	toolCallShapeUnparsed bool
	Content               string
	Direction             string
	// HookSurface names the connector-owned hook config that invoked this
	// request, for connectors that install more than one with differing veto
	// contracts. Setup marks each config's command and the bridge forwards
	// the marker out-of-band, so the raw stdin body stays unchanged for
	// audit. Empty when the connector installs a single config, or when the
	// config predates the marker.
	HookSurface string
	// HermesProfile and HermesProfileStatus are the Hermes named profile a
	// Hermes hook came from and how it was told (hermesProfileAttribution);
	// both empty for another connector and a default-only install.
	HermesProfile       string
	HermesProfileStatus string
	// AgentIdentityID is the agent identity (agt-) the request runs under, ""
	// when it has none. It scopes the agent ids the request mints.
	AgentIdentityID    string
	Payload            map[string]interface{}
	toolChain          *toolChainHookCapture
	alertOnlySQLNotice bool
	// toolResultInjection marks a tool-result verdict with a prompt-injection
	// finding: the agent-facing text tells the agent not to follow the
	// result's instructions (GAP-0605).
	toolResultInjection bool
}

func hookActionCommandAuditExtra(req agentHookRequest, home string) map[string]string {
	command, ok := trustedBashCommandInput(actionfacts.Input{Tool: req.ToolName, Args: req.ToolArgs})
	if !ok {
		return nil
	}
	reason := hookpaths.ActionCommandAuditReason(command, req.CWD, home)
	if hookpaths.UnprovenWriteTitle(reason) == "" {
		return nil
	}
	return map[string]string{"unresolved_command": reason}
}

type agentHookResponse struct {
	agentInspectSSPResults string
	Action                 string                 `json:"action"`
	RawAction              string                 `json:"raw_action,omitempty"`
	Severity               string                 `json:"severity"`
	Reason                 string                 `json:"reason,omitempty"`
	Findings               []string               `json:"findings,omitempty"`
	Mode                   string                 `json:"mode"`
	WouldBlock             bool                   `json:"would_block"`
	AdditionalContext      string                 `json:"additional_context,omitempty"`
	HookOutput             map[string]interface{} `json:"hook_output,omitempty"`
	// KernelBlocksTold are the ids of the kernel denials the answer told the
	// agent of, for the audit row (kernel_blocks_told); never on the wire.
	KernelBlocksTold []string `json:"-"`
	// FailedOpen marks a failed check that Secure Client's fail-open contract
	// answered with an allow: no policy verdict. Never on the wire.
	FailedOpen bool `json:"-"`
	// EvaluationID + RuleIDs join this hook response to the
	// matching scan_findings rows / audit row. Additive — older
	// connector hook scripts ignore the fields.
	EvaluationID string   `json:"evaluation_id,omitempty"`
	RuleIDs      []string `json:"rule_ids,omitempty"`
	RuleNames    []string `json:"-"`
	// AgentIdentityID (agt-) and AgentInstanceID (ais-, the session or
	// sub-agent instance) are the ids the gateway derived for this hook,
	// the ones its audit rows and telemetry carry. hookAnswerBody stamps
	// them; additive, and omitted when the hook has none.
	AgentIdentityID string `json:"agent_identity_id,omitempty"`
	AgentInstanceID string `json:"agent_instance_id,omitempty"`
	// RedactionEnabled carries the cloud-controlled per-inspection
	// redaction directive from the evaluator back to the HTTP handler
	// so finalizeAgentHookAnswer can re-inject it onto the context before it
	// emits the hook_decision event + audit row (the evaluator's
	// ctx-injection is local to evaluate*). Never serialized on the
	// hook response wire.
	RedactionEnabled *bool `json:"-"`
	// CompanionRedactionEnabled is the per-inspection directive for a distinct
	// canonical prompt/response companion emitted for this hook. Present keeps
	// an absent cloud directive distinct from hooks with no override.
	CompanionRedactionEnabled *bool `json:"-"`
	CompanionRedactionPresent bool  `json:"-"`
	// ReasonRedactionEnabled scopes SourceReason when it came from a distinct
	// companion inspection rather than the hook event content.
	ReasonRedactionEnabled *bool `json:"-"`
	ReasonRedactionPresent bool  `json:"-"`
	// InspectedContent carries exact AI Defense input only for hooks without a
	// companion canonical content event. It is emitted through the generated
	// telemetry contract and is never serialized to connector clients.
	InspectedContent        string `json:"-"`
	InspectedContentPresent bool   `json:"-"`
	// SourceReason is retained only for canonical v8 routing. Reason remains
	// the connector-safe response projection and is never reused as source.
	SourceReason string `json:"-"`
	// laneVerdict carries ToolInspectVerdict.laneVerdict: a scan lane
	// took part in the verdict. Never serialized.
	laneVerdict bool
	// SuppressNotification retains evaluator-side asset-policy ownership until
	// finalization. Evaluators must not dispatch notifications before the
	// matching audit facts are durable.
	SuppressNotification bool `json:"-"`
	// aiDefenseEnforced is trusted in-process provenance derived from the AID
	// verdict before local asset-policy merging. It is never accepted from or
	// serialized to a connector hook.
	aiDefenseEnforced bool
	// secureClientQuarantined identifies a local projection decision so
	// dedupe can check that it is still in force before reusing it.
	secureClientQuarantined bool
}

const sqlAlertOnlyHookNotice = " Rule impact.sql_destructive_mutation is alert-only; block_at does not turn it into a block."

func hasAlertOnlySQLFinding(findings []string) bool {
	for _, finding := range findings {
		if strings.HasPrefix(finding, "impact.sql_destructive_mutation:") {
			return true
		}
	}
	return false
}

func hookSourceReason(resp agentHookResponse) string {
	if resp.SourceReason != "" {
		return resp.SourceReason
	}
	return resp.Reason
}

func hookSourceReasonForSink(ctx context.Context, resp agentHookResponse) string {
	reason := hookSourceReason(resp)
	if !resp.ReasonRedactionPresent {
		return reason
	}
	return redaction.ReasonForSink(reason, hookReasonSinkPolicy(ctx, resp))
}

func hookReasonSinkPolicy(ctx context.Context, resp agentHookResponse) redaction.SinkPolicy {
	if resp.ReasonRedactionPresent {
		if !ManagedEnterpriseActive() {
			return redaction.SinkPolicyDefault
		}
		// A present nil reason directive belongs to the reason inspection and
		// fails closed. It must not inherit an event context stamped raw.
		return managedSinkPolicy(resp.ReasonRedactionEnabled)
	}
	return sinkPolicyFor(ctx, resp.RedactionEnabled)
}

// agentHookDisconnectGrace bounds how long an accepted hook keeps working
// after its client has gone away. A var so tests can expire it.
var agentHookDisconnectGrace = 30 * time.Second

type hookClientContextKey struct{}

// hookDeliveryReceiptContextKey marks the finalization of a hook call that
// used the GAP-0286 delivery receipt: the receipt, not the connection,
// records whether the agent took the answer.
type hookDeliveryReceiptContextKey struct{}

// agentHookPersistGrace is the maximum lifetime of a persistence attempt.
// A live request must not hold a stalled SQLite writer without a deadline.
const agentHookPersistGrace = 10 * time.Second

// agentHookCompletionContext keeps the request's values, but not its
// cancellation: a hook client that hangs up after its own budget (while the
// gateway waits on the local store, say) used to cancel the persistence of a
// verdict the gateway had enforced anyway, so the verdict lost its audit row and
// hook_decision. The work is cancelled agentHookDisconnectGrace after the
// disconnect, or when the handler returns.
func agentHookCompletionContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := contextWithCancelGrace(parent, agentHookDisconnectGrace)
	// Persistence may outlive the HTTP connection, but the connection's
	// cancellation remains evidence that its client cannot receive an allow.
	return context.WithValue(ctx, hookClientContextKey{}, parent), cancel
}

// agentHookPersistenceContext keeps the existing cancellation grace for
// Secure Client finalization and sandbox receipts.
func agentHookPersistenceContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return contextWithCancelGrace(ctx, agentHookPersistGrace)
}

// hookPersistenceContext gives ordinary hooks one deadline across telemetry,
// finalization and batch close. Secure Client retains its existing grace.
func (a *APIServer) hookPersistenceContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		persistCtx, cancel := agentHookPersistenceContext(ctx)
		return audit.WithCallWriteAfterCancel(persistCtx), cancel
	}
	return context.WithTimeout(context.WithoutCancel(ctx), agentHookPersistGrace)
}

// A receipt-capable call has already offered its answer before its terminal
// records are written, so give finalization a fresh window after earlier
// telemetry and the wait for the receipt used the ordinary 10 s window.
// Writes queued in that window finish after its deadline. On a per-user
// gateway only those records hold the answer (it journals no occurrence,
// rel-1-0-10 GAP-0088). On a managed gateway the window also covers the
// journal update that marks the occurrence decided: without it an overloaded
// host lost the connector-hook row of a delivered decision (context_done) and
// left recovery an undecided occurrence (rel-1-0-10 GAP-0277). This does not
// extend the hook's answer deadline or Secure Client's path.
func (a *APIServer) hookDeliveredPersistenceContext(ctx context.Context, receiptBacked bool) (context.Context, context.CancelFunc) {
	if !receiptBacked {
		return ctx, nil
	}
	cfg := a.decisionConfig(ctx)
	if cfg == nil || cfg.SecureClientIntegration() {
		return ctx, nil
	}
	durableCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	return audit.WithCallWriteAfterCancel(durableCtx), cancel
}

// contextWithCancelGrace keeps parent's values and is cancelled grace after
// parent is done, or when the returned cancel runs.
func contextWithCancelGrace(parent context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	stop := context.AfterFunc(parent, func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-ctx.Done():
		}
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

func (a *APIServer) handleAgentHook(connectorName string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The request is one hook call: its reads wait for network shares
		// one answer wait in all, its own (rel-1-0-6:GAP-0482).
		defer hookpaths.HookCall()()
		chargeBudget := func(receipt bool) bool {
			if err := chargeSandboxHookBudget(r.Context(), receipt); err != nil {
				reason, message := sandboxHookRefusal(err)
				writeHookRateLimited(w, reason, message)
				return false
			}
			return true
		}
		if r.Method != http.MethodPost {
			if !chargeBudget(false) {
				return
			}
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "method", 0)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// A tool call's hook waits a few seconds for the decision; tell it
		// when the decision waits on a remote scanner (hook_progress.go).
		w, r, closeProgress := withHookProgress(w, r)
		defer closeProgress()
		delivery := hookDeliveryReceiptForRequest(r)
		if delivery == nil {
			delivery = a.beginHookDeliveryReceipt(w, r)
		}
		if delivery != nil {
			delivery.bindBody(r.Body)
		}
		// Resolve the identity-based guardrail profile once, after
		// authentication, from the route's connector, the verified subject
		// and the agent identity derived from both (never the payload).
		// No-op without profiles.
		r = r.WithContext(a.withGuardrailProfileDecision(withProfilePath(r.Context(), profilePathHook), connectorName))
		// What a standalone hook read in its user's home for asset_policy
		// (skill names, the MCP server definition): claims, never authority.
		r = r.WithContext(withClaimedAssetFacts(r.Context(), r.Header))
		if a.scannerCfg != nil && a.scannerCfg.SecureClientIntegration() && agentInspectRouteActive() {
			r = r.WithContext(withAgentInspectMCPDestination(r.Context(), r.Header.Get(hookexec.MCPDestinationHeader)))
		}
		// A standalone hook reporting a call it refused itself (too large to
		// inspect): recorded, never evaluated. Secure Client hooks send none.
		r = r.WithContext(withHookSideRefusal(r.Context(), r.Header))

		// Run installs the same ordinary API ceiling globally. Keep the hook
		// handler bounded as a standalone unit too because connector tests and
		// internal adapters invoke it directly.
		var rawBody []byte
		var err error
		if delivery != nil {
			rawBody, err = delivery.readPayload()
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, apiRequestBodyMaxBytes)
			rawBody, err = io.ReadAll(r.Body)
		}
		if err != nil {
			if !chargeBudget(false) {
				return
			}
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				a.recordConnectorHookRejection(
					r.Context(), connectorName, "unknown", "body_too_large",
					apiRequestBodyMaxBytes+1,
				)
				a.writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
					"error": "request body too large", "reason": hookexec.MalformedHookPayloadReason,
				})
				return
			}
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_json", 0)
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body", "reason": hookexec.MalformedHookPayloadReason})
			return
		}
		receiptID, receiptBody, receiptLike := classifySandboxHookReceiptBody(rawBody)
		if !chargeBudget(receiptLike) {
			return
		}
		invalidReceipt := receiptLike && !receiptBody
		if claimsSandboxHookReceipt(r) {
			values := r.Header.Values(sandboxrelay.HookReceiptHeader)
			invalidReceipt = invalidReceipt || len(values) != 1 || values[0] != sandboxrelay.HookReceiptHeaderValue || !receiptBody
		}
		if invalidReceipt {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_receipt", int64(len(rawBody)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid sandbox hook receipt", "reason": hookexec.MalformedHookPayloadReason,
			})
			return
		}
		if receiptBody {
			a.handleSandboxHookReceipt(w, r, connectorName, receiptID)
			return
		}
		// A sandboxed agent's secret goes into the account's vault and out
		// of the body before anything evaluates or records it.
		rawBody, vaultCapture := captureSandboxVault(r.Context(), a.sandboxVaultStore(), connectorName, r.Header, rawBody, func() bool {
			// The answer's mode decides whether a stopped prompt goes on:
			// decided before the capture's one write.
			return sandboxHookMode(r.Context(), connectorName, a.agentHookMode(r.Context(), connectorName)) != "action"
		})
		a.afterSandboxVaultCapture(r.Context(), connectorName, vaultCapture)
		if vaultCapture == nil && relayedSandboxRequest(r.Context()) {
			// A managed host's sandbox daemon captured before it relayed:
			// answer and record the call as the block it is.
			vaultCapture = vaultCaptureFromHeader(connectorName, r.Header.Get(sandboxrelay.VaultCaptureHeader))
		}
		payload, b, err := rawPayloadFromJSONDecoder(json.NewDecoder(bytes.NewReader(rawBody)))
		if err != nil {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_json", 0)
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body", "reason": hookexec.MalformedHookPayloadReason})
			return
		}
		if _, reason := hookEventEnvelope(payload); reason != "" {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", reason, int64(len(rawBody)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "malformed hook event: " + reason, "reason": hookexec.MalformedHookPayloadReason,
			})
			return
		}
		registeredEvent := ""
		if connectorName == "antigravity" {
			// Antigravity's official stdin schemas omit the event name. Setup
			// binds each synchronous handler to `--event`, and the bridge
			// forwards that trusted registration value out-of-band so the raw
			// official body remains unchanged for audit and provenance.
			event := strings.TrimSpace(r.Header.Get("X-DefenseClaw-Antigravity-Event"))
			if event == "" {
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "missing_event", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Antigravity hook event registration is required", "reason": hookexec.MalformedHookPayloadReason})
				return
			}
			if !validAntigravityHookEvent(event) {
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_event", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Antigravity hook event", "reason": hookexec.MalformedHookPayloadReason})
				return
			}
			registeredEvent = event
		}
		if connectorName == "copilot" {
			// Native camelCase Copilot bodies likewise omit event identity.
			// The authenticated bridge forwards Setup's event-specific
			// registration argument in a private header. Keep the official
			// stdin object unchanged for audit and schema-drift evidence.
			event := strings.TrimSpace(r.Header.Get("X-DefenseClaw-Copilot-Event"))
			if event == "" {
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "missing_event", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Copilot hook event registration is required", "reason": hookexec.MalformedHookPayloadReason})
				return
			}
			// The registered surface selects the profile and the command
			// binds the event. The per-user CLI profile reads either body
			// shape under the same CLI policy.
			var vscodeLocal bool
			event, vscodeLocal = copilotargs.LocalDialect(copilotHookDialectFromHeaders(r.Header), event)
			if vscodeLocal {
				// The VS Code Local harness names the event in its body.
				// It must be the event the hook command is bound to, so a
				// body cannot pick a weaker event's handling.
				if !connector.ValidCopilotVSCodeLocalHookEvent(event) {
					a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_event", int64(len(b)))
					a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Copilot hook event", "reason": hookexec.MalformedHookPayloadReason})
					return
				}
				if payloadString(payload, "hook_event_name") != event {
					a.recordConnectorHookRejection(r.Context(), connectorName, event, "harness_event_mismatch", int64(len(b)))
					a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "harness_event_mismatch", "reason": hookexec.MalformedHookPayloadReason})
					return
				}
				r = r.WithContext(withCopilotVSCodeLocal(r.Context()))
			} else if !connector.ValidCopilotHookEvent(event) {
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "invalid_event", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Copilot hook event", "reason": hookexec.MalformedHookPayloadReason})
				return
			} else {
				// The per-user CLI document is read by both harnesses. Its
				// shared parser accepts two disjoint body shapes under the
				// command-bound event and keeps the same CLI policy for each.
				// Strict, managed and Secure Client keep their exact schemas.
				cfg := a.decisionConfig(r.Context())
				if cfg != nil && !cfg.SecureClientIntegration() &&
					!managed.IsManagedEnterprise(cfg.DeploymentMode) &&
					cfg.HookPolicyTierForConnector("copilot") != config.HookPolicyTierStrict {
					r = r.WithContext(withCopilotCLISharedEvent(r.Context(), event))
				}
			}
			if hookName := payloadString(payload, "hookName"); hookName != "" && hookName != event {
				a.recordConnectorHookRejection(r.Context(), connectorName, event, "bound_event_mismatch", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Copilot stdin event does not match installer-bound event", "reason": hookexec.MalformedHookPayloadReason})
				return
			}
			registeredEvent = event
		}

		profile := a.hookProfileForRequest(r.Context(), connectorName)
		if connectorName == "codex" {
			boundEvent := strings.TrimSpace(r.Header.Get("X-DefenseClaw-Hook-Event"))
			boundContract := strings.TrimSpace(r.Header.Get("X-DefenseClaw-Hook-Contract"))
			stdinEvent := payloadString(payload, "hook_event_name")
			switch {
			case boundEvent == "":
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "missing_bound_event", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "installer-bound Codex hook event is required", "reason": hookexec.MalformedHookPayloadReason})
				return
			case stdinEvent == "" || stdinEvent != boundEvent:
				a.recordConnectorHookRejection(r.Context(), connectorName, boundEvent, "bound_event_mismatch", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Codex stdin event does not match installer-bound event", "reason": hookexec.MalformedHookPayloadReason})
				return
			case boundContract == "":
				a.recordConnectorHookRejection(r.Context(), connectorName, boundEvent, "missing_bound_contract", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "installer-bound Codex hook contract is required", "reason": hookexec.MalformedHookPayloadReason})
				return
			case profile.ContractID == "" || boundContract != profile.ContractID:
				a.recordConnectorHookRejection(r.Context(), connectorName, boundEvent, "bound_contract_mismatch", int64(len(b)))
				a.writeJSON(w, http.StatusConflict, map[string]string{"error": "Codex hook contract does not match protected runtime lock"})
				return
			case !eventIn(boundEvent, profile.SupportedEvents):
				a.recordConnectorHookRejection(r.Context(), connectorName, boundEvent, "event_outside_contract", int64(len(b)))
				a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Codex hook event is not registered by protected runtime contract", "reason": hookexec.MalformedHookPayloadReason})
				return
			}
		}
		if header := r.Header.Get(hookpaths.Header); header != "" {
			targets, ok := hookpaths.Decode(header)
			if !ok {
				// Evidence that is present but unreadable never proves a
				// write safe: every operand is unknown. The marker also drops
				// the client's cwd, so a gateway that cannot resolve an
				// operand itself denies a write it cannot place (GAP-0278
				// review): a malformed header is never more permissive than
				// a valid one without the fact.
				targets = map[string]string{hookpaths.TruncatedKey: "1"}
			}
			r = r.WithContext(context.WithValue(r.Context(), resolvedWritesContextKey{}, targets))
		}
		if value := r.Header.Get(hookpaths.ShellStartupHeader); value != "" {
			startup, ok := hookpaths.DecodeShellStartup(value)
			if !ok {
				// An unreadable header never proves a statement safe.
				startup = hookpaths.UnknownShellStartup()
			}
			r = r.WithContext(context.WithValue(r.Context(), shellStartupContextKey{}, &startup))
		}
		if registeredEvent != "" && !eventIn(registeredEvent, profile.SupportedEvents) {
			a.recordConnectorHookRejection(r.Context(), connectorName, registeredEvent, "event_outside_contract", int64(len(b)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hook event is outside the active contract", "reason": hookexec.MalformedHookPayloadReason})
			return
		}
		if reason := malformedHookPayloadReason(connectorName, rawBody, payload, registeredEvent); reason != "" {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", reason, int64(len(rawBody)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed hook event: " + reason, "reason": hookexec.MalformedHookPayloadReason})
			return
		}
		if connectorName == "hermes" && registeredEvent == "" {
			named, alternate := strings.TrimSpace(payloadString(payload, "hook_event_name")), strings.TrimSpace(payloadString(payload, "event"))
			if named != "" && alternate != "" && !strings.EqualFold(named, alternate) {
				// A conflicting event is not a valid policy boundary. Return the
				// native block even if an administrator chose open for outages.
				a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "conflicting_event", int64(len(b)))
				if a.secureClientHookChecksFailOpen(r.Context()) {
					// Secure Client never fails closed: answer as a malformed
					// payload, which its hook lets run and records.
					a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed hook event: conflicting_event", "reason": hookexec.MalformedHookPayloadReason})
					return
				}
				resp := agentHookResponse{
					Action: "block", Reason: "Hermes hook event fields disagree",
					HookOutput: map[string]interface{}{"action": "block", "message": "DefenseClaw blocked this tool call because its hook event could not be verified."},
				}
				resp = a.hermesWireBlockText(r.Context(), connectorName,
					agentHookRequest{ConnectorName: "hermes", HookEventName: "pre_tool_call"}, resp)
				a.writeJSON(w, http.StatusOK, map[string]interface{}{
					"action": resp.Action, "reason": resp.Reason, "hook_output": resp.HookOutput,
				})
				return
			}
		}
		runtime := hookRuntimeForProfile(profile)
		// The agent identity (agt-) the hook runs under comes from the
		// verified caller, not the payload. It scopes the agent ids the
		// request mints.
		identityFacts := resolveHookAgentIdentity(r.Context(), agentHookRequest{ConnectorName: connectorName, Payload: payload})
		req := normalizeAgentHookRequestWithRawProfileEvent(connectorName, payload, rawBody, profile, registeredEvent, identityFacts.ID)
		req = req.withManagedWatchHome(r.Context())
		r = r.WithContext(withHookIdentitySnapshot(r.Context(), identityFacts))
		if len(profile.SupportedEvents) > 0 && !eventIn(req.HookEventName, profile.SupportedEvents) {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "event_outside_contract", int64(len(rawBody)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "hook event is outside the active contract", "reason": hookexec.MalformedHookPayloadReason,
			})
			return
		}
		// A retained registration follows its configured outage mode while
		// setup is unfinished. An absent agent remains denied until restart,
		// except under Secure Client, which never fails closed: its call goes
		// through the ordinary policy path with the setup warning.
		setupWarning := ""
		if reason, state := a.health.connectorHookAdmission(connectorName); reason != "" {
			cfg := a.runtimeConfigSnapshot()
			if cfg != nil && cfg.SecureClientIntegration() ||
				state != connectorHookSkipped && cfg != nil && !cfg.SecureClientIntegration() &&
					!managed.IsManagedEnterprise(cfg.DeploymentMode) &&
					cfg.EffectiveHookOutageFailModeForConnector(connectorName) == "open" {
				// Continue through the ordinary policy path so a protected
				// call can still receive its block during setup.
				setupWarning = reason
			} else {
				// Health may include the executable path; this hook reason does not.
				resp := agentHookResponseForProfile(profile, req, "block", "block", "HIGH", reason,
					nil, "action", false, profile.Capabilities)
				// The reason is gateway-authored and contains no user text or path.
				// Preserve it in the native answer; generic scan-reason redaction
				// would otherwise hide the restart instruction.
				resp.Reason = reason
				if profile.Respond != nil {
					resp.HookOutput = profile.Respond(connector.HookRespondInput{
						Req: hookProfileRequestFromAgentHook(req), Action: "block", RawAction: "block",
						Reason: reason, Caps: profile.Capabilities,
					}).Output
				}
				resp.RuleIDs = []string{"CONNECTOR-NOT-STARTED"}
				a.writeHookAnswer(w, a.hookAnswerBody(r.Context(), profile, connectorName, req,
					a.hermesWireBlockText(r.Context(), connectorName, req, resp), ""))
				return
			}
		}
		// A connector the administrator's config turns off is answered allow
		// here, before anything about the call is recorded (rel-1-0-6:GAP-0325).
		if vaultCapture == nil && a.answerDisabledConnectorHook(r.Context(), w, r.Header, profile, connectorName, req) {
			// A captured call is never answered allow: Claude Code and Codex
			// would send the original prompt with its secret on.
			return
		}
		a.noteProtectedFileActivity(r.Context(), connectorName, req, identityFacts.ID)
		toolRoute := profile.ToolCallLifecycle.RouteForEvent(req.HookEventName)
		if (connectorName == "claudecode" || connectorName == "codex") &&
			req.HookEventName == "PreToolUse" && !preToolFieldsValid(payload) {
			req.ToolCallUnparsed = true
		}
		structuredToolRoute := toolRoute == connector.ToolEventRouteStructuredAction ||
			profile.ToolCallLifecycle.Version == 0 && isGenericToolInspectionEvent(req.HookEventName)
		if structuredToolRoute {
			copilotCLILocalBody := false
			if connectorName == "copilot" {
				_, copilotCLILocalBody = copilotargs.CLIHookLocalEvent(
					copilotCLISharedEventFromContext(r.Context()), payloadString(payload, "hook_event_name"))
			}
			if !hookToolCallJSONUnambiguous(connectorName, rawBody) {
				req.ToolCallUnparsed = true
			}
			// A mapped Local event owns snake_case tool fields. A CLI-shaped
			// decoy cannot switch the registered route or hide its target.
			if connectorName == "copilot" && copilotVSCodeLocalFromContext(r.Context()) &&
				(payload["toolName"] != nil || payload["toolArgs"] != nil) {
				req.ToolCallUnparsed = true
			}
			if connectorName == "copilot" && !copilotVSCodeLocalFromContext(r.Context()) &&
				!copilotCLILocalBody &&
				(payload["hook_event_name"] != nil || payload["tool_name"] != nil ||
					payload["tool_input"] != nil) {
				req.ToolCallUnparsed = true
			}
			if connectorName == "copilot" && copilotCLILocalBody &&
				(copilotCLIMixedLocalFields(payload) ||
					payload["tool_name"] == nil || payload["tool_input"] == nil ||
					req.ToolName == "" || req.ToolArgsProjectionUncertain) {
				req.ToolCallUnparsed = true
			}
			if connectorName == "copilot" && req.HookEventName == "permissionRequest" {
				_, hasToolArgs := payload["toolArgs"]
				_, hasToolInput := payload["toolInput"]
				if hasToolArgs && hasToolInput {
					req.ToolCallUnparsed = true
				}
			}
		}
		// Every reason so far is a shape no earlier decision can vouch for.
		// Only the write evidence below is what an argumentless permission
		// callback lacks by design (copilotPermissionJoin.match).
		req.toolCallShapeUnparsed = req.ToolCallUnparsed
		// writeProofCWD is the directory the write proof places targets in;
		// a permission callback bound to an earlier call (below) is proven
		// again the same way.
		writeProofCWD := req.CWD
		// A native Copilot preToolUse can carry a model's parallel tool
		// calls; every call is proven and judged (copilotNativeToolCalls).
		var nativeCalls []copilotargs.NativeCall
		if structuredToolRoute && connectorName == "copilot" {
			nativeCalls = copilotNativeToolCalls(req)
			if copilotCallsUnproven(req, nativeCalls, writeProofCWD, hookActiveHome(r.Context()), copilotManagedPatchEvidence(r.Context())) {
				req.ToolCallUnparsed = true
			}
		}
		if strings.EqualFold(connectorName, "hermes") {
			req.HermesProfile, req.HermesProfileStatus = hermesProfileAttribution(req.Payload, a.decisionConfig(r.Context()).HermesProfileNames())
		}
		a.hermesTasks.fill(&req)
		if req.HookEventName == "" {
			a.recordConnectorHookRejection(r.Context(), connectorName, "unknown", "missing_event", int64(len(b)))
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hook event name is required", "reason": hookexec.MalformedHookPayloadReason})
			return
		}
		req.ReportedCWD = strings.TrimSpace(req.CWD)
		req.CWD = hookCWDForContext(r.Context(), req.CWD)
		// Kiro installs two hook configs with different veto contracts and
		// they are indistinguishable by release version, because v3 is a flag
		// on the 2.x binary rather than a new release. Setup marks the
		// .kiro/hooks command, so the request states which config invoked it.
		if connectorName == "kiro" {
			req.HookSurface = kiroHookSurfaceFromHeaders(r.Header)
		}
		if connectorName == "copilot" && copilotVSCodeLocalFromContext(r.Context()) {
			req.HookSurface = connector.CopilotHookSurfaceVSCodeLocal
		}
		// A session's prompts and tool calls wait for its start verdict and
		// are refused while it blocks (GAP-0806, session_start_gate.go). A
		// start that ends without a verdict blocks.
		startGateKey := sessionStartGateKey(r.Context(), connectorName, req.SessionID)
		var startTicket *sessionStartTicket
		startVerdictBlocked, startVerdictReason := true, sessionStartUnfinishedReason
		if canonicalHookLifecycleEvent(req.HookEventName) == "session_start" {
			startTicket = a.sessionStartGate.begin(startGateKey)
			// The refusal this request was resolved to was issued before the
			// start began; the start is expected to end with it.
			startTicket.adopt(profileRefusal(r.Context()))
			defer func() { startTicket.finish(startVerdictBlocked, startVerdictReason) }()
		}
		// tokenAuth wraps this handler in APIServer.Run, so reaching this point
		// proves the connector hook route authenticated the request. A fresh
		// SessionStart is the last authoritative recovery signal before a
		// Codex session proceeds; synchronously upsert a missing managed runtime
		// registration through the Sidecar-owned guard. No other connector/event
		// may mutate registration from hook input; a call of a session whose
		// start never reached this gateway runs the same repair in that start's
		// place (sessionStartCheck, GAP-1448), from nothing in the call. A
		// sandboxed Codex has no host registration to repair: its hooks are
		// baked into the sandbox image. The Guardian owns Secure Client
		// registrations, and Secure Client never fails closed, so its start
		// skips this check as sessionStartCheck does.
		if req.HookEventName == "SessionStart" && !a.secureClientHookChecksFailOpen(r.Context()) {
			if refusal := a.codexStartRegistrationRefusal(r.Context(), connectorName); refusal != "" {
				a.recordConnectorHookRejection(r.Context(), connectorName, req.HookEventName, "registration_recovery", int64(len(b)))
				startVerdictReason = refusal
				a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": refusal})
				return
			}
		}
		// A second delivery of one Copilot or Kiro tool call (see
		// agent_hook_copilot_dedupe.go) gets the first delivery's verdict,
		// rendered for its own profile, and is not evaluated or audited
		// again. The verdict was decided under the same generation and
		// guardrail profile (the keys carry them); an allow is replayed only
		// when the live profile, require-sandbox, and quarantine gates still
		// permit it; otherwise the delivery is decided on its own.
		earlier, deduped, dedupeTicket := a.copilotDedupe.begin(r.Context(), connectorName, req, a.copilotDedupePolicy(r.Context()))
		defer dedupeTicket.release()
		if deduped && a.copilotDedupeReplayable(r.Context(), connectorName, req, requireSandboxSurface(r.Context(), r.Header), earlier) {
			if version, replay := a.copilotDedupeQuarantineReplay(r.Context(), req, rawBody, registeredEvent, earlier); replay {
				if version != 0 {
					w.Header().Set(agentquarantine.CheckedHeader, strconv.Itoa(version))
				}
				dedupedResp := copilotDedupedResponse(profile, req, earlier)
				startVerdictBlocked, startVerdictReason = sessionStartVerdictBlocks(dedupedResp), dedupedResp.Reason
				a.writeHookAnswer(w, a.hookAnswerBody(r.Context(), profile, connectorName, req,
					a.hermesWireBlockText(r.Context(), connectorName, req, dedupedResp), ""))
				return
			}
		}
		// From here on the hook is accepted. A managed native hook confirms
		// delivery before the hook_decision and audit row claim enforcement.
		// Other callers keep the ordinary response contract.
		ctx, cancelCompletion := agentHookCompletionContext(r.Context())
		defer cancelCompletion()
		// The call's event-history rows and correlation observations commit
		// together, with its audit row (audit.CallWriteBatch): one commit
		// instead of one per row (GAP-1303, GAP-1791, GAP-0614). What the call
		// writes after its verdict commits when the handler returns.
		ctx = audit.WithCallWriteBatch(ctx, a.store)
		var cancelTelemetry context.CancelFunc
		var telemetryPersistenceCtx context.Context
		var finalPersistenceCtx context.Context
		var cancelFinalPersistence context.CancelFunc
		defer func() {
			if cancelTelemetry != nil {
				defer cancelTelemetry()
			}
			if cancelFinalPersistence != nil {
				defer cancelFinalPersistence()
			}
			closeCtx := finalPersistenceCtx
			if closeCtx == nil {
				closeCtx = telemetryPersistenceCtx
			}
			if closeCtx == nil {
				var cancelClose context.CancelFunc
				closeCtx, cancelClose = a.hookPersistenceContext(ctx)
				defer cancelClose()
			}
			audit.CloseCallWrites(closeCtx)
		}()
		ctx, correlatedReq, correlationErr := a.correlateHookOccurrence(
			a.hookCorrelationBoundContext(ctx, connectorName, req.HookEventName, r), profile, req, b)
		if correlationErr != nil {
			// Correlation persistence is fail-closed for the cross-call join IDs,
			// not for policy enforcement or export. The hook must still be
			// evaluated if the local ledger is temporarily unavailable; the
			// verdict keeps its local audit row, its decision export
			// (finalizeAgentHookAnswer) and its LLM event (hookLLMEventExportable).
			fmt.Fprintf(os.Stderr, "[gateway] hook correlation unavailable connector=%s event=%s: %v\n",
				connectorName, req.HookEventName, correlationErr)
			req.SuppressCorrelationEmit, req.CorrelationUnavailable = true, true
		} else {
			req = correlatedReq
		}
		// Only the scoped hook credential, connector-owned server metadata,
		// and the correlated connector instance may mint a tool resource
		// identity. The request-scoped projection is re-bound to the exact
		// native tool name by each typed evaluator below.
		ctx = withAuthenticatedToolResource(ctx, req, rawBody)
		// The agent install the call comes from, under the AI Defense 2.0
		// contracts only (avc_agent_id.go): attribution, never a decision
		// input. The observed MCP tool below records it.
		ctx = withAvcAgent(ctx, connectorName, r.Header)
		a.recordObservedMCPToolIfInventoryOn(ctx, req)
		// Capture trusted ActionFacts even when correlation persistence is
		// degraded. Durable cross-call joins require correlation, but the
		// experimental final-artifact execution gate is a same-request
		// decision and can still protect the exact pre-execution boundary.
		req.toolChain = &toolChainHookCapture{reportedCWD: req.ReportedCWD}
		ctx = withToolChainHookCapture(ctx, req.toolChain)
		ctx = withSandboxCoverage(ctx)
		ctx = withAgentHost(ctx, r.Header)
		// Secure Client hook audit keeps the shape of main.
		if coworkInspected(a.decisionConfig(ctx)) {
			ctx = withCowork(ctx, r.Header, connectorName)
		}
		ctx = enrichAgentHookContext(ctx, req)
		// The Hermes named profile decides the mode of every decision of the
		// request from here on (hermesProfileDecisionConfig).
		ctx = withHermesProfile(ctx, a.decisionConfig(ctx), &req)
		ctx = withHookToolCallCapture(ctx, &hookToolCallCapture{})
		ctx = withHookPanicCapture(ctx)
		ctx = withHookJudgeFallbackNote(ctx)
		if shouldResetToolJudgeSession(req) {
			sessionKey := sandboxSessionStateKey(ctx, req.SessionID)
			for _, judge := range a.hookSessionJudges(ctx) {
				judge.ResetToolJudgeSession(ctx, judgeSessionKeyFor(ctx, req.SessionID))
			}
			a.resetUserDownloadRequests(sessionKey)
		}
		if canonicalEvent(req.HookEventName) == "subagentstart" && req.ParentSessionID != "" &&
			req.SessionID != "" && req.ParentSessionID != req.SessionID {
			// A subagent with its own session id is judged with its parent's task
			// (GAP-0151).
			childKey := judgeSessionKeyFor(ctx, req.SessionID)
			parentKey := judgeSessionKeyFor(ctx, req.ParentSessionID)
			for _, judge := range a.hookSessionJudges(ctx) {
				judge.LinkChildSession(childKey, parentKey)
			}
		}
		t0 := time.Now()
		// attemptedWrite covers BOTH "writeJSON returned successfully"
		// AND "writeJSON started writing and panicked partway". Once
		// the first writeJSON is invoked we must not retry it from the
		// defer: the response stream is in an indeterminate state and
		// a second invocation against a broken writer would just
		// re-panic (this time uncaught, since the defer is not itself
		// wrapped in another recover).
		attemptedWrite := false
		// finalized guards against a double-emit when the post-finalize
		// code (renderAgentHookResponseForProfile / writeJSON) panics.
		// Without this flag the deferred recover would re-run
		// finalizeAgentHookAnswer, doubling audit rows, hook-outcome metrics,
		// and the connector telemetry log for a single request.
		finalized := false
		// wireResp is the answer the hook is given; once the decision is
		// finalized, a later panic answers with it (GAP-1096).
		var wireResp agentHookResponse
		// pending is the journal row of a receipt-capable call
		// (agent_hook_pending.go); its records carry its IDs.
		var pending *pendingHookOccurrence
		// answered is the answer the agent was given once it is committed:
		// the decision of an answer offered on a managed receipt channel, and
		// otherwise the finalized answer about to be written. A panic after
		// that point keeps it: the audit row, the export and the late write
		// carry what the native hook applies, never a later fail-mode verdict
		// (an acknowledged allow is never recorded as a block).
		var answered *agentHookResponse
		var rawEventIDs []string
		defer func() {
			if recovered := recover(); recovered != nil {
				elapsed := time.Since(t0)
				a.handleHookPanic(ctx, connectorName, req.HookEventName, recovered)
				// A later empty permission callback must not reuse an older
				// pre-tool allow after this call failed before its decision.
				a.copilotPermission.record(ctx, req, false)
				var resp agentHookResponse
				if answered != nil {
					resp = *answered
				} else {
					w.Header().Del(agentquarantine.CheckedHeader)
					resp = a.hookPanicResponse(ctx, connectorName, req, b, payload)
					if pending != nil && attemptedWrite {
						// The proposal may have reached the hook; nothing
						// proves which answer the hook gave.
						resp = pending.NoReceipt.response()
					}
				}
				enrichAgentHookSpan(ctx, req, resp, elapsed)
				// A finalized call's row, export and metrics are written: the
				// span keeps their result, and the late panic is on
				// defenseclaw.panics.total and the gateway log (GAP-1014).
				if !finalized {
					persistCtx := telemetryPersistenceCtx
					var cancelPersist context.CancelFunc
					if persistCtx == nil {
						persistCtx, cancelPersist = a.hookPersistenceContext(ctx)
					}
					if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
						if answered != nil {
							if durableCtx, cancelDurable := a.hookDeliveredPersistenceContext(persistCtx, pending != nil && delivery != nil); cancelDurable != nil {
								if cancelPersist != nil {
									defer cancelPersist()
								}
								persistCtx = durableCtx
								cancelPersist = cancelDurable
							}
						}
						finalPersistenceCtx = persistCtx
						if cancelPersist != nil {
							cancelFinalPersistence = cancelPersist
						}
					} else {
						defer cancelPersist()
					}
					// The panic is on the row either way (the hook's panic
					// capture); only a fail-mode verdict is a panic verdict.
					finalization := a.finalizeAgentHookAnswer(a.pendingHookDecidedContext(persistCtx, pending, resp),
						connectorName, req, resp, rawEventIDs, b, elapsed, answered == nil, hookActorAuditExtra(ctx), answered != nil)
					if finalization.Panicked {
						enrichAgentHookSpanPanic(ctx)
					}
					if finalization.AuditPersisted && !finalization.ReceiptFinalized {
						a.finalizeHookCorrelationReceiptBounded(persistCtx, req.CorrelationReceipt, connectorName, req.HookEventName)
					}
					a.settlePendingHook(persistCtx, pending, finalization)
					finalized = true
				}
				if !attemptedWrite {
					// Wrap the fall-back write in its own recover so a
					// second panic (e.g. the same broken
					// http.ResponseWriter that triggered the outer
					// recovery) cannot escape the handler and tear down
					// the HTTP server's serving goroutine.
					func() {
						defer func() { _ = recover() }()
						body := a.hookAnswerBody(ctx, profile, connectorName, req,
							a.hermesWireBlockText(ctx, connectorName, req, resp), "")
						attemptedWrite = true
						a.writeHookAnswer(w, body)
					}()
				}
			}
		}()

		// Profile-driven raw event remembering. Every connector that
		// maps to a hook event with prompt /
		// tool-call / tool-result shape now gets dedup IDs for
		// joining native OTLP traffic with the hook surface. The
		// IDs flow into the audit envelope below so a SIEM query
		// can correlate a guardrail block with the upstream OTLP
		// log without bespoke per-connector wiring.
		//
		// hookOnly connectors (hermes/cursor/etc.) previously had
		// no dedup coverage; this addition is additive — empty IDs
		// are dropped by the envelope omitempty rule.
		//
		// The profile runtime routes connectors with exact native
		// correlation IDs (Codex / Claude Code today) through their
		// registered dedupe callback and every other connector
		// through the generic profile path.
		if !req.SuppressCorrelationEmit {
			rawEventIDs = runtime.RememberRawEvents(a, ctx, req, b, payload)
		}

		// Emit the LLM event (prompt/tool/response) BEFORE the
		// evaluator runs. Capturing what the agent attempted
		// regardless of whether the evaluation later blocks it
		// keeps the audit trail honest. Bespoke emitters apply
		// to claudecode/codex so existing PromptID/ToolID
		// correlation chains remain wire-compatible with what the
		// per-connector emitters produced before the unified
		// collector landed; every other connector uses the generic
		// agentHookRequest-driven emitter.
		//
		// Managed Cisco AI Defense carve-out (managed_enterprise only):
		// the per-inspection is_redaction_enabled directive does not exist
		// until the evaluator has inspected THIS event, so emitting the LLM
		// event up front — as the OSS path does — forces it to fail closed
		// to redact even when the cloud directive would allow raw. In
		// managed_enterprise we defer the emit until after safeEvaluateHook
		// stamps the directive onto ctx (see below), so the event's own
		// directive governs its content fields. Outside managed_enterprise
		// the emit stays BEFORE the evaluator (audit-honest ordering).
		deferManagedHookEmit := managedEnterpriseActive.Load()
		if !deferManagedHookEmit && hookLLMEventExportable(req) && !hookSideRefusal(ctx) {
			// An expired client must not erase the attempted tool call while
			// the verdict can still persist. Give emission the verdict's
			// persistence grace and defer cancellation until the batch flush.
			// Secure Client retains its existing telemetry lifetime.
			telemetryCtx := ctx
			if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
				telemetryCtx, cancelTelemetry = a.hookPersistenceContext(ctx)
				telemetryCtx = observabilityruntime.WithDeadlineLossReporting(telemetryCtx)
				telemetryPersistenceCtx = telemetryCtx
			}
			runtime.EmitLLMEvent(a, telemetryCtx, req, b, payload, rawEventIDs)
		}

		// Dispatch evaluation through the profile runtime. Connector-
		// specific event switches, scan triggers, and asset-policy
		// probes are registered callbacks rather than HTTP handlers or
		// gateway-level connector branches. The
		// returned agentHookResponse carries the connector's
		// output map in HookOutput — handleAgentHook below renders
		// that map under the right top-level JSON key
		// (claude_code_output / codex_output / hook_output) so the
		// wire shape stays compatible for each agent CLI.
		//
		// safeEvaluateHook wraps the evaluator in a deferred
		// recover: a panic in any connector-specific scan / asset
		// probe / inspectToolPolicy path no longer terminates the
		// HTTP request uncaught. Before the unified collector each
		// bespoke per-connector handler could panic independently
		// (blast radius: one connector); now this is the SOLE hot
		// path for every connector, so unrecovered panics would take
		// the whole agent estate
		// down at once. The recover emits a RecordPanic counter
		// with subsystem=gateway and returns the configured fail-mode
		// response. Operators alert on
		// defenseclaw.panics.total{subsystem="gateway"} and on the
		// `result="panic"` label on the standard hook invocation
		// counter.
		//
		// resp.EvaluationID + resp.RuleIDs are stamped inside the
		// per-profile evaluators (claudeCode / codex / generic) so
		// they round-trip back to the HTTP response and onto the
		// audit envelope without a second pass here.
		if cfg := a.decisionConfig(ctx); shellHookBoundsToolGate(connectorName, req.HookEventName, r) &&
			(cfg == nil || !cfg.SecureClientIntegration()) {
			ctx = withShellToolGateBound(ctx, r)
		}
		// One wait for walk slots for the whole request: its evaluation, each
		// call of a Copilot envelope, the members of an artifact and the
		// tool-chain stage all draw on it (substrate-1:GAP-1083). The artifact
		// stage runs on ctx, not on evaluationCtx, so the wait is put here,
		// where both come from (RV-0674T F4).
		ctx = withHookWalkBudget(ctx)
		accountingCtx := ctx
		evaluationCtx, managedAIDFailOpenGate := deferManagedAIDFailOpenNativeHookAccounting(ctx)
		// An argumentless Copilot permission callback is bound to the call of
		// the one audited preToolUse allow it follows and decided again, now,
		// like that call: its write targets are proven and resolved as they
		// are now, under the live policy and sandbox floor. An earlier
		// decision is never reused. Every callback consumes the candidate; one
		// that cannot be bound, or whose bound call cannot be proven now (a
		// private managed home the user-side hook did not prove for this
		// callback), keeps its own unparsed decision.
		// A callback after a parallel envelope is bound to each of its
		// calls it can stand for and decided on all of them (GAP-1831).
		if bound, ok := a.copilotPermission.bind(ctx, req, rawBody); ok {
			req.ToolName, req.ToolArgs, req.ToolArgsProjectionUncertain = bound[0].Name, bound[0].Args, false
			if len(bound) > 1 {
				nativeCalls = bound
			}
			req.ToolCallUnparsed = copilotCallsUnproven(req, nativeCalls, writeProofCWD,
				hookActiveHome(r.Context()), copilotManagedPatchEvidence(r.Context()))
		}
		// Local Emergency Stop pre-gate runs before profile refusal and all
		// evaluation lanes, flowing through finalizeAgentHookAnswer.
		resp, gated := a.emergencyStopHook(ctx, profile, connectorName, req, b, payload, nativeCalls)
		// An uncertain identity refuses before any profile-specific gate can
		// replace its missing-fact explanation.
		if !gated {
			resp, gated = a.refuseProfileHook(ctx, profile, connectorName, req, b, payload)
		}
		quarantineEligible := !gated && a.secureClientHookQuarantineEligible(ctx, req, rawBody, registeredEvent)
		quarantineVerified := false
		if quarantineEligible {
			projection, verified := a.currentSecureClientQuarantineProjection()
			quarantineVerified = verified && projection.VerifiedFor(connectorName)
			if quarantineVerified {
				w.Header().Set(agentquarantine.CheckedHeader, strconv.Itoa(projection.Version))
				if projection.Blocks(connectorName, req.HookEventName) {
					resp, gated = secureClientQuarantineHookResponse(profile, req), true
				}
			}
		}
		// An unparsed call is answered without evaluation. Its block stands
		// at once; any other answer (the observe allow of an unreadable
		// Copilot call) is given only after the live require-sandbox gate,
		// which refuses a host run whatever the call. A hook's report of a
		// call it refused as too large has no tool input by design: it is
		// recorded under HOOK-PAYLOAD-TOO-LARGE (safeEvaluateHook), not as
		// an unreadable call (GAP-1313).
		var unparsedAnswer *agentHookResponse
		if !gated && req.ToolCallUnparsed && !hookSideRefusal(ctx) &&
			toolRoute == connector.ToolEventRouteStructuredAction {
			a.recordParserUncertaintyMetricV8(ctx, req.ConnectorName, 1)
			answer := a.unparsedStructuredHookResponse(ctx, profile, req)
			if answer.Action == "block" {
				resp, gated = answer, true
			} else {
				unparsedAnswer = &answer
			}
		}
		// Secure Client never fails closed: a call whose session start has no
		// verdict yet, or whose start check did not finish, goes on to its own
		// evaluation and is recorded with SESSION-START-PENDING. A start policy
		// verdict still blocks.
		startIncomplete := false
		if !gated && !hookSideRefusal(ctx) && sessionStartGateEvent(req.HookEventName) {
			reason, refuse := a.sessionStartGate.await(ctx, startGateKey, sessionStartGateWait(connectorName, req.HookEventName),
				a.sessionStartArrival(ctx, profile, connectorName), a.sessionStartCheck(connectorName))
			switch {
			case refuse && sessionStartCheckIncomplete(reason) && a.secureClientHookChecksFailOpen(ctx):
				startIncomplete = true
			case refuse:
				resp, gated = a.sessionStartGateRefusal(ctx, profile, connectorName, req, payload, reason), true
			}
		}
		sandboxGate := requireSandboxOutcome{}
		if !gated {
			// The require-sandbox gate answers a host run of a connector
			// the caller's proven floor requires in a sandbox.
			sandboxGate, resp, gated = a.requireSandboxHostRun(ctx, profile, connectorName, req, b, payload, requireSandboxSurface(ctx, r.Header))
		}
		if !gated {
			// The strict tier refuses a call while an install or upgrade of
			// this account holds its data directory (GAP-1438).
			resp, gated = a.strictInstallWindowGate(ctx, profile, connectorName, req)
		}
		if !gated && unparsedAnswer != nil {
			resp, gated = *unparsedAnswer, true
		}
		panicked := false
		if !gated {
			workCtx, finish := evaluationCtx, finishUntrackedQuarantineWork
			if quarantineVerified {
				workCtx, finish = a.secureClientQuarantineWork.begin(
					evaluationCtx, connectorName, req.HookEventName,
					a.currentSecureClientQuarantineProjection, quarantineWorkPollInterval,
				)
				defer finish()
			}
			resp, panicked, req = a.safeEvaluateHookCalls(workCtx, connectorName, req, nativeCalls, b, payload, runtime)
			if finish() {
				resp, gated, panicked = secureClientQuarantineHookResponse(profile, req), true, false
			}
		}
		if quarantineEligible && panicked {
			w.Header().Del(agentquarantine.CheckedHeader)
		}
		var chainFinalization toolChainHookFinalization
		if !panicked && !gated {
			resp = a.safeApplyExperimentalArtifactPromotion(
				ctx,
				profile,
				req,
				resp,
				time.Since(t0),
			)
			chainCtx := ctx
			if delivery == nil && !isSubstrateActorRequest(ctx) {
				if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
					chainCtx = audit.WithDeferToolChainPending(ctx)
				}
			}
			resp, chainFinalization = a.safeApplyAgentHookToolChains(
				chainCtx,
				profile,
				req,
				b,
				resp,
				time.Since(t0),
			)
			// Secret flow tracking: on a successful credential-read tool
			// result, index its secret values into the session so a later
			// outbound call that sends them (even re-encoded) is caught. It
			// self-gates on guardrail.cascade.lanes.secret_flow and records only keyed
			// digests, never the raw value.
			addSecretFlowResultValues(ctx, req)
			// Last, once the verdict is final: a sandbox verdict carries
			// a plain reason (rule, title, what to do instead) to the
			// agent, the activity feed and last_blocked.
			resp = a.safeApplySandboxVerdictReason(ctx, profile, connectorName, req, b, payload, resp)
			// On a managed host, the post-tool answer tells the agent of
			// the kernel denials its tool calls hit (kernel_block_notice.go).
			resp = a.safeAddKernelBlockNotice(ctx, profile, connectorName, req, b, payload, resp)
		}
		if vaultCapture != nil {
			resp = a.applySandboxVaultCapture(ctx, profile, req, b, payload, resp, vaultCapture)
		}
		if oversizeUninspectedPayload(payload) && (resp.Action == "allow" || resp.Action == "alert") {
			// The hook could not send this oversized call whole: never a
			// silent allow of what was not inspected (an observe-mode alert
			// already warns and audits its own finding).
			// The field only tightens a verdict, so any sender may set it.
			if mode := a.agentHookMode(ctx, connectorName); resp.Action == "allow" || mode == "action" {
				secureClient := false
				if cfg := a.decisionConfig(ctx); cfg != nil {
					secureClient = cfg.SecureClientIntegration()
				}
				if secureClient {
					// Secure Client never fails closed: a call it could not
					// inspect whole is recorded as an alert, not refused.
					mode = "observe"
				}
				resp = oversizeUninspectedHookResponse(profile, req, mode, resp,
					secureClient || sandboxHookForConnector(ctx, connectorName))
			}
		}
		if payload["bounded_prefix_review"] == true && (resp.Action == "allow" || resp.Action == "alert") {
			// The gateway inspected only the bounded head. Keep the allow
			// decision, but make its audit and telemetry severity conspicuous.
			resp.Severity = "HIGH"
		}
		if sandboxGate.Notice && (resp.Action == "allow" || resp.Action == "alert") {
			caller, userName := requireSandboxCaller(ctx)
			if caller == "" {
				caller = userName
			}
			var record bool
			sandboxGate.Notice, record = a.requireSandboxAlerts.first(caller, config.NormalizeConnectorName(connectorName),
				firstNonEmpty(req.SessionID, req.RootSessionID, req.AgentID), sandboxGate.Code, sandboxGate.HolderAccount)
			if record {
				a.requireSandboxEmit(ctx, connectorName, sandboxGate)
			}
		}
		if sandboxGate.Notice && (resp.Action == "allow" || resp.Action == "alert") {
			notice := "DefenseClaw: this session is running outside your organization's sandbox requirement because " +
				strings.TrimRight(sandboxGate.Why, ". ") + "; your administrators were alerted."
			resp.AdditionalContext = strings.TrimSpace(resp.AdditionalContext + " " + notice)
			if profile.Respond != nil {
				resp.HookOutput = profile.Respond(connector.HookRespondInput{
					Req: hookProfileRequestFromAgentHook(req), Action: resp.Action, RawAction: resp.RawAction,
					Reason: resp.Reason, AdditionalContext: resp.AdditionalContext, Caps: profile.Capabilities,
				}).Output
			} else {
				resp.HookOutput = hookOutputFor(req, resp.Action, resp.RawAction, resp.Reason, resp.AdditionalContext, profile.Capabilities)
			}
		}
		if startIncomplete {
			// Record the call that ran without a session-start verdict; its
			// own verdict stands.
			if !slices.Contains(resp.Findings, sessionStartPendingFinding) {
				resp.Findings = append(resp.Findings, sessionStartPendingFinding)
			}
			if resp.Action == "allow" || resp.Action == "alert" {
				setupWarning = strings.TrimSpace(setupWarning + " " + secureClientSessionStartIncompleteNote)
			}
		}
		if setupWarning != "" && (resp.Action == "allow" || resp.Action == "alert") {
			resp.Reason = strings.TrimSpace(resp.Reason + " " + setupWarning)
			resp.AdditionalContext = strings.TrimSpace(resp.AdditionalContext + " " + setupWarning)
			if profile.Respond != nil {
				resp.HookOutput = profile.Respond(connector.HookRespondInput{
					Req: hookProfileRequestFromAgentHook(req), Action: resp.Action, RawAction: resp.RawAction,
					Reason: resp.Reason, AdditionalContext: resp.AdditionalContext, Caps: profile.Capabilities,
				}).Output
			} else {
				resp.HookOutput = hookOutputFor(req, resp.Action, resp.RawAction, resp.Reason, resp.AdditionalContext, profile.Capabilities)
			}
		}
		if sandboxGate.Notice && (connectorName == "claudecode" || connectorName == "codex") &&
			(resp.Action == "allow" || resp.Action == "alert") {
			// AdditionalContext can reach only the model on early hooks.
			// These connectors show a top-level systemMessage to the person.
			if resp.HookOutput == nil {
				resp.HookOutput = make(map[string]interface{})
			}
			notice := "DefenseClaw: this session is running outside your organization's sandbox requirement because " +
				strings.TrimRight(sandboxGate.Why, ". ") + "; your administrators were alerted."
			shown, _ := resp.HookOutput["systemMessage"].(string)
			if !strings.Contains(shown, notice) {
				resp.HookOutput["systemMessage"] = strings.TrimSpace(shown + " " + notice)
			}
		}
		// Re-inject the cloud-controlled per-inspection redaction
		// directive the evaluator resolved (evaluate*'s ctx-injection is
		// local to that call) so finalizeAgentHookAnswer emits the
		// hook_decision event + audit row under the same decision.
		ctx = withRedactionDecision(ctx, resp.RedactionEnabled)
		if telemetryPersistenceCtx != nil {
			telemetryPersistenceCtx = withRedactionDecision(telemetryPersistenceCtx, resp.RedactionEnabled)
		}

		// Managed carve-out (see deferManagedHookEmit above): the directive
		// from this event's evaluation is now on ctx, so emit the deferred
		// LLM event here — before finalize so the prompt/tool/response event
		// still precedes the hook_decision event, preserving the OSS event
		// ordering. A distinct companion uses its own inspection directive;
		// an absent directive fails closed instead of inheriting this event's.
		if deferManagedHookEmit && hookLLMEventExportable(req) && !hookSideRefusal(ctx) {
			telemetryCtx := ctx
			if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
				telemetryCtx, cancelTelemetry = a.hookPersistenceContext(ctx)
				telemetryCtx = observabilityruntime.WithDeadlineLossReporting(telemetryCtx)
				telemetryPersistenceCtx = telemetryCtx
			}
			telemetryCtx = withRedactionDecision(telemetryCtx, hookLLMEventRedactionDirective(resp))
			runtime.EmitLLMEvent(a, telemetryCtx, req, b, payload, rawEventIDs)
		}

		// A managed answer is only an evaluated proposal until the hook
		// commits it to its agent: the audit row, hook_decision and
		// dedupe get the decision the agent was given (GAP-0286).
		wireResp = resp
		auditExtra := mergeHookEnvelopeExtra(hookRequestAuditExtra(ctx, profile), sandboxGate.auditExtra())
		auditExtra = mergeHookEnvelopeExtra(auditExtra, hookActionCommandAuditExtra(req, hookActiveHome(ctx)))
		auditExtra = mergeHookEnvelopeExtra(auditExtra, coworkCallAuditExtra(ctx, req.Payload, req.ToolName))
		if payload["bounded_prefix_review"] == true {
			auditExtra = mergeHookEnvelopeExtra(auditExtra, map[string]string{"bounded_prefix_review": "true"})
		}
		if oversizeUninspectedPayload(payload) {
			auditExtra = mergeHookEnvelopeExtra(auditExtra, map[string]string{hookexec.OversizeUninspectedField: "true"})
		}
		if len(resp.KernelBlocksTold) > 0 {
			auditExtra = mergeHookEnvelopeExtra(auditExtra, map[string]string{kernelBlocksToldExtra: strings.Join(resp.KernelBlocksTold, ",")})
		}
		sandboxReceipt := a.wantsSandboxHookReceipt(ctx, connectorName, req.HookEventName, resp) &&
			(!req.SuppressCorrelationEmit || req.CorrelationUnavailable)
		if (delivery != nil || sandboxReceipt) && (!req.SuppressCorrelationEmit || req.CorrelationUnavailable) {
			var journalErr error
			pending, journalErr = a.journalHookDelivery(ctx, &req, resp, rawEventIDs,
				int64(len(b)), time.Since(t0), panicked, auditExtra, sandboxReceipt)
			if journalErr != nil {
				fmt.Fprintf(os.Stderr, "[gateway] hook delivery journal unavailable connector=%s: %v\n",
					connectorName, journalErr)
				// No answer leaves this process unjournaled. The 503
				// closes the managed hook before the proposal is offered.
				resp = pendingFailureHookDecision(resp, a.secureClientHookChecksFailOpen(ctx))
				// A journal failure is a store problem, not load: no
				// capacity outcome.
				persistCtx := telemetryPersistenceCtx
				var cancelPersist context.CancelFunc
				if persistCtx == nil {
					persistCtx, cancelPersist = a.hookPersistenceContext(ctx)
				}
				if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
					finalPersistenceCtx = persistCtx
					if cancelPersist != nil {
						cancelFinalPersistence = cancelPersist
					}
				}
				finalization := a.finalizeAgentHookAnswer(
					context.WithValue(a.pendingHookDecidedContext(persistCtx, pending, resp), hookCapacityExcludedContextKey{}, true),
					connectorName, req, resp, rawEventIDs, b, time.Since(t0), panicked, auditExtra, false)
				a.settlePendingHook(persistCtx, pending, finalization)
				if cancelPersist != nil && finalPersistenceCtx == nil {
					cancelPersist()
				}
				finalized = true
				attemptedWrite = true
				a.writeJSON(w, http.StatusServiceUnavailable, hookAuditUnavailableBody(journalErr))
				return
			}
		}
		if sandboxReceipt {
			// A buffered sandbox relay cannot keep the original request open
			// for the native full-duplex receipt. Its hook sends the receipt
			// on this authenticated route after validating the proposed
			// answer. Only that second call writes the final audit verdict.
			if err := chainFinalization.attach(ctx, resp.EvaluationID); err != nil {
				fmt.Fprintf(os.Stderr, "[gateway] sandbox tool-call chain finalization failed connector=%s event=%s: %v\n",
					connectorName, req.HookEventName, err)
			}
			body := a.hookAnswerBody(ctx, profile, connectorName, req,
				a.hermesWireBlockText(ctx, connectorName, req, wireResp), pending.ID)
			a.scheduleSandboxHookReceiptRecovery(pending.ID)
			// Flush any writes queued on the call's batch (such as deferred
			// tool-chain pending state or scan summaries) before answering the
			// sandbox relay so commit-before-answer holds.
			audit.FlushCallWrites(ctx)
			// The first request is done; a later authenticated receipt owns
			// this journal row. The bounded recovery pass may now inspect it.
			pendingHooksInFlight.Delete(pending.ID)
			finalized = true
			attemptedWrite = true
			a.writeHookAnswer(w, body)
			return
		}
		// Reading or closing the answer can cancel the HTTP request before
		// offer returns. Only a hang-up observed before the answer was sent
		// can establish that an unreceipted hook missed that answer.
		hungUpBeforeAnswer := r.Context().Err() != nil
		var preKey preToolDecisionKey
		preNoted := false
		// A managed shell bridge post and a verified Substrate actor's kit
		// post answer their agent with this reply and send no receipt
		// (GAP-2614, GAP-0550).
		synchronousPost := r.Header.Get(hookexec.HookShellBridgeHeader) == "shell" || isSubstrateActorRequest(ctx)
		unreceipted := func(proposal agentHookResponse) agentHookResponse {
			if a.scannerCfg != nil && !a.scannerCfg.SecureClientIntegration() && !synchronousPost &&
				r.Header.Get(hookexec.HookDeliveryReceiptHeader) == "1" &&
				hookexec.DeliveryReceiptEvent(connectorName, req.HookEventName) {
				return a.deliveredHookDecision(connectorName, proposal, "")
			}
			return a.unreceiptedHookDecision(synchronousPost, hungUpBeforeAnswer, connectorName, req.HookEventName, proposal)
		}
		var capacityReceipt *hookCapacityReceipt
		if delivery != nil {
			preKey, preNoted = a.notePreToolDecision(ctx, req, wireResp)
			body := a.hookAnswerBody(ctx, profile, connectorName, req,
				a.hermesWireBlockText(ctx, connectorName, req, wireResp), "")
			attemptedWrite = true
			receipt := func() string {
				resume := pauseHookRunSlot(ctx)
				defer resume()
				return delivery.offer(w, func() {
					a.writeHookAnswer(w, body)
				})
			}()
			if receipt == hookexec.HookDeliveryReleased {
				resp = unreceipted(resp)
			} else {
				resp = a.deliveredHookDecision(connectorName, resp, receipt)
				capacityReceipt = &hookCapacityReceipt{line: receipt}
			}
			delivered := resp
			answered = &delivered
			hookStageForTest(ctx, "delivered")
		} else {
			resp = unreceipted(resp)
		}
		elapsed := time.Since(t0)
		persistCtx := telemetryPersistenceCtx
		var cancelPersist context.CancelFunc
		if persistCtx == nil {
			persistCtx, cancelPersist = a.hookPersistenceContext(ctx)
		}
		if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
			if durableCtx, cancelDurable := a.hookDeliveredPersistenceContext(persistCtx, pending != nil && delivery != nil); cancelDurable != nil {
				if cancelPersist != nil {
					defer cancelPersist()
				}
				persistCtx = durableCtx
				cancelPersist = cancelDurable
			}
			finalPersistenceCtx = persistCtx
			if cancelPersist != nil {
				cancelFinalPersistence = cancelPersist
			}
		} else {
			defer cancelPersist()
		}
		if delivery != nil {
			// The receipt decided what the agent got (delivered or
			// unconfirmed); a hang-up after it is not a missed answer.
			persistCtx = context.WithValue(persistCtx, hookDeliveryReceiptContextKey{}, true)
		}
		if capacityReceipt != nil {
			// What the receipt said is the deadline evidence of the call.
			persistCtx = context.WithValue(persistCtx, hookCapacityReceiptContextKey{}, *capacityReceipt)
		}
		if delivery == nil && quarantineEligible && resp.Action != "block" {
			// Secure Client answers synchronously. Recheck after all policy and
			// persistence preparation so the audit and reply use one verdict.
			// A panic fallback can be denied, but cannot attest an allow.
			hookStageForTest(ctx, "secure_client_quarantine_before_audit")
			projection, verified := a.currentSecureClientQuarantineProjection()
			verified = verified && projection.VerifiedFor(connectorName)
			blocked := verified && projection.Blocks(connectorName, req.HookEventName)
			if blocked {
				resp = secureClientQuarantineHookResponse(profile, req)
				wireResp = resp
				delete(auditExtra, kernelBlocksToldExtra)
			}
			if blocked || (verified && !panicked) {
				w.Header().Set(agentquarantine.CheckedHeader, strconv.Itoa(projection.Version))
			} else {
				w.Header().Del(agentquarantine.CheckedHeader)
			}
		}
		enrichAgentHookSpan(ctx, req, resp, elapsed)
		// A managed answer offered on the receipt channel is already on the
		// wire: finalization records it as delivered and cannot replace it.
		finalization := a.finalizeAgentHookAnswer(a.pendingHookDecidedContext(persistCtx, pending, resp),
			connectorName, req, resp, rawEventIDs, b, elapsed, panicked, auditExtra, delivery != nil)
		// A verdict whose audit row could not be written may be adjusted to
		// a degraded-audit alert or a closed answer. The agent and accounting
		// must receive the same final verdict.
		resp = finalization.Response
		if preNoted && (!finalization.AuditPersisted || panicked || resp.Action == hookActionUnconfirmed) {
			a.forgetPreToolDecision(ctx, preKey)
		}
		a.copilotPermission.record(persistCtx, req, finalization.AuditPersisted && !panicked && resp.Action == "allow")
		if delivery == nil && !finalization.AuditPersisted {
			wireResp = resp
		}
		// The start verdict is final: release the session's waiting calls.
		startVerdictBlocked, startVerdictReason = sessionStartVerdictBlocks(wireResp), wireResp.Reason
		startTicket.finish(startVerdictBlocked, startVerdictReason)
		if delivery == nil {
			final := wireResp
			answered = &final
		}
		// The span carries the result of the call's row and export.
		if finalization.Panicked {
			enrichAgentHookSpanPanic(ctx)
		}
		if !panicked && resp.Action != hookActionUnconfirmed {
			dedupeTicket.complete(resp)
		}
		if err := chainFinalization.attach(persistCtx, resp.EvaluationID); err != nil {
			fmt.Fprintf(os.Stderr, "[gateway] tool-call chain finalization failed connector=%s event=%s: %v\n",
				connectorName, req.HookEventName, err)
		}
		if finalization.AuditPersisted && !finalization.ReceiptFinalized {
			a.finalizeHookCorrelationReceiptBounded(persistCtx, req.CorrelationReceipt, connectorName, req.HookEventName)
		}
		a.settlePendingHook(persistCtx, pending, finalization)
		// The decision is persisted: a panic in the notifier must not
		// finalize it again (GAP-1096).
		finalized = true
		hookStageForTest(ctx, "finalized")
		a.dispatchFinalizedAgentHookNotification(ctx, req, resp, finalization)
		a.recordManagedAIDFailOpenForSelectedNativeHookResult(
			accountingCtx, managedAIDFailOpenGate, resp.Action, panicked,
		)

		// Render the wire response with the connector-specific
		// top-level field name for the output map (e.g.
		// "claude_code_output", "codex_output", "hook_output").
		// Without this projection, agentHookResponse always
		// renders the output under "hook_output", which Claude
		// Code and Codex agent CLIs reject. See
		// renderAgentHookResponseForProfile() for the canonical
		// connector → field-name mapping. hookAnswerBody cannot
		// panic, so the native hook always gets the finalized answer.
		if delivery == nil {
			body := a.hookAnswerBody(ctx, profile, connectorName, req,
				a.hermesWireBlockText(ctx, connectorName, req, wireResp), "")
			// Mark the write attempt BEFORE writing. A panic from the
			// writer then signals "do not retry from the defer"; the
			// response stream may already be partially written, and a
			// second attempt against the same writer would just re-panic.
			attemptedWrite = true
			a.writeHookAnswer(w, body)
		}
	}
}

func hookLLMEventRedactionDirective(resp agentHookResponse) *bool {
	if resp.CompanionRedactionPresent {
		return resp.CompanionRedactionEnabled
	}
	return resp.RedactionEnabled
}

// hookAnswerBody is the wire body of the hook answer resp, ready to write.
// A body the native hook cannot read (the render panicked, or the encoder
// failed on a value of the connector's output) makes the hook apply its own
// fail mode, not the answer the audit row, the export and the metrics record
// (GAP-1014). That answer then goes out with the callback-free native output
// of its own action (failedCheckFallbackOutput). A recovered panic is counted
// in defenseclaw.panics.total and logged with its stack, once per answer; it
// does not change the answer, which may already be finalized. It cannot
// panic.
func (a *APIServer) hookAnswerBody(ctx context.Context, profile connector.HookProfile, connectorName string, req agentHookRequest, resp agentHookResponse, receiptID string) []byte {
	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	resp = a.withHookAnswerAgentIDs(ctx, resp)
	counted := false
	onPanic := func(recovered any) {
		defer func() { _ = recover() }()
		if !counted {
			counted = true
			a.recordHookPanic(ctx, connectorName, req.HookEventName, fmt.Sprintf("hook answer render panic: %v", recovered))
		}
	}
	body, err := encodeHookAnswer(profile, resp, receiptID, onPanic)
	if err == nil {
		return body
	}
	fmt.Fprintf(os.Stderr, "[gateway] hook answer render failed connector=%s event=%s action=%s: %v; answering with its native fallback output\n",
		connectorName, req.HookEventName, resp.Action, err)
	fallback := resp
	fallback.HookOutput = func() (output map[string]interface{}) {
		defer func() {
			if recovered := recover(); recovered != nil {
				onPanic(recovered)
				output = nil
			}
		}()
		return failedCheckFallbackOutput(profile, req, resp.Action, resp.RawAction, resp.Reason, resp.AdditionalContext)
	}()
	if body, err = encodeHookAnswer(profile, fallback, receiptID, onPanic); err == nil {
		return body
	}
	fallback.HookOutput = nil
	body, _ = encodeHookAnswer(profile, fallback, receiptID, onPanic)
	return body
}

// withHookAnswerAgentIDs puts the agent identity (agt-) and the session or
// sub-agent instance (ais-) that enrichAgentHookContext derived for this hook
// on its answer, next to evaluation_id, so a caller can join the answer to
// DefenseClaw's audit rows and telemetry without deriving the ids itself.
// Only the derived forms are copied. Secure Client keeps its process-scoped
// instance ids and its answer shape, so it gets neither field.
func (a *APIServer) withHookAnswerAgentIDs(ctx context.Context, resp agentHookResponse) agentHookResponse {
	if ManagedEnterpriseActive() || a.managedAIDOnly() {
		return resp
	}
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		return resp
	}
	identity := AgentIdentityFromContext(ctx)
	if resp.AgentIdentityID == "" && strings.HasPrefix(identity.IdentityID, agentidentity.AgentIDPrefix) {
		resp.AgentIdentityID = identity.IdentityID
	}
	if resp.AgentInstanceID == "" && strings.HasPrefix(identity.AgentInstanceID, agentidentity.InstanceIDPrefix) {
		resp.AgentInstanceID = identity.AgentInstanceID
	}
	return resp
}

// encodeHookAnswer renders and encodes resp as writeJSON did (HTML-escaped
// JSON and a newline), with the delivery receipt ID of a sandbox receipt
// channel when there is one. A render panic is reported to onPanic, in the
// recovery, and returned as an error.
func encodeHookAnswer(profile connector.HookProfile, resp agentHookResponse, receiptID string, onPanic func(any)) (body []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			onPanic(recovered)
			body, err = nil, fmt.Errorf("render panic: %v", recovered)
		}
	}()
	wire := renderAgentHookResponseForProfile(profile, resp)
	if receiptID != "" {
		wire["delivery_receipt"] = receiptID
	}
	if body, err = json.Marshal(wire); err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

// writeHookAnswer writes an encoded hook answer.
func (a *APIServer) writeHookAnswer(w http.ResponseWriter, body []byte) {
	if runtime.GOOS == "linux" && a.scannerCfg != nil && a.scannerCfg.DeploymentMode != "managed_enterprise" &&
		!a.firstHookAnswerRecorded.Load() {
		a.firstHookAnswerMu.Lock()
		if !a.firstHookAnswerRecorded.Load() {
			dataDir := a.configDataDir()
			if dataDir != "" {
				if err := hookexec.PerUserGatewayRecordLocalAnswer(dataDir); err != nil {
					a.firstHookAnswerMu.Unlock()
					http.Error(w, "gateway answer unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			a.firstHookAnswerRecorded.Store(true)
		}
		a.firstHookAnswerMu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func validAntigravityHookEvent(event string) bool {
	switch event {
	case "PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop":
		return true
	default:
		return false
	}
}

// hookReplayWritesNoRow reports an exact replay of an allowed delivery whose
// audit row is already persisted, answered allow again: the one case that
// collapses into the earlier row. Everything else has its own row and decision
// export: a block, an alert or an unconfirmed answer, and an allow whose
// earlier record is a block, an alert or a record that does not say allow (a
// block answered by an allow on a re-sent id keeps both rows, GAP-1060). A
// lookup that fails proves nothing, so it writes; an event with no linked hook
// record has nothing to contradict and stays silent. A hook whose correlation
// ledger write failed is not a replay (GAP-1536).
func (a *APIServer) hookReplayWritesNoRow(ctx context.Context, req agentHookRequest, resp agentHookResponse) bool {
	if !req.SuppressCorrelationEmit || req.CorrelationUnavailable || resp.Action != "allow" {
		return false
	}
	if a.store == nil || req.SemanticEventID == "" {
		return true
	}
	earlier, found, err := a.store.LatestHookVerdictOfEvent(ctx, req.SemanticEventID)
	return err == nil && (!found || earlier.Action == "allow")
}

// hookLLMEventExportable reports whether the hook's prompt/tool/response
// event (the invoke_agent and execute_tool spans Galileo receives) is
// exported. A hook whose correlation ledger write failed (disk full) is
// exported without the cross-call join IDs, like its decision: otherwise
// Galileo gets nothing while the local audit store is down (GAP-1536). Only
// an exact replay of an already exported delivery stays unexported.
func hookLLMEventExportable(req agentHookRequest) bool {
	return !req.SuppressCorrelationEmit || req.CorrelationUnavailable
}

type hookFinalizationResult struct {
	AuditPersisted bool
	// ReceiptFinalized reports whether the correlation receipt acceptance mark
	// already committed atomically with the call's audit row in CallWriteBatch.
	ReceiptFinalized bool
	// DecisionSettled: the hook_decision record is persisted, or no retry
	// can keep it (its collection is off, or it cannot be built).
	DecisionSettled      bool
	EnforcementPersisted bool
	Enforced             bool
	// Response is the verdict to answer with: the evaluated one, or the
	// fail-mode verdict when the audit row could not be written
	// (AuditFailedClosed).
	Response          agentHookResponse
	AuditFailedClosed bool
	// Panicked says the call's audit row and export record result panic.
	// The hook span reports the same result.
	Panicked bool
}

func (result hookFinalizationResult) notificationReady() bool {
	return result.AuditPersisted && (!result.Enforced || result.EnforcementPersisted)
}

// finalizeAgentHookAnswer finalizes a verdict. delivered says the answer is
// already on the wire (a managed hook's receipt channel): a failed audit
// write is then reported on its own and never replaces the verdict the
// agent got, so the export, the status counters and the dedupe record keep
// what was delivered.
func (a *APIServer) finalizeAgentHookAnswer(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
	resp agentHookResponse,
	rawEventIDs []string,
	rawBody []byte,
	elapsed time.Duration,
	panicked bool,
	extra map[string]string,
	delivered bool,
) hookFinalizationResult {
	receipted, _ := ctx.Value(hookDeliveryReceiptContextKey{}).(bool)
	// clientLeft: a script caller that left without a delivery receipt. No
	// answer reaches it, so what is recorded is only what the gateway can prove.
	client, hasClient := ctx.Value(hookClientContextKey{}).(context.Context)
	clientLeft := hasClient && client.Err() != nil && !receipted
	if clientLeft && resp.Action != hookActionUnconfirmed {
		resp = a.clientLeftHookDecision(ctx, connectorName, req, rawBody, resp)
	}
	// Treat a block response as enforced unless identity stamping proves
	// otherwise. If identity stamping itself panics, notification stays
	// fail-closed behind canonical enforcement persistence.
	result := hookFinalizationResult{Enforced: resp.Action == "block", Response: resp}
	// A recovered journal row writes only its durable records. A sandbox
	// acknowledgement is a live answer even though it reuses the pending
	// occurrence IDs to deduplicate audit writes.
	live := !req.pendingRecovery || req.sandboxReceiptAcknowledgment
	if live {
		// The overload signal (DESIGN 18); recovers its own panics, so it
		// never changes this answer.
		a.noteHookCallCapacity(ctx, connectorName, resp, clientLeft)
	}
	safeSection := func(section string, fn func()) {
		defer func() {
			if recovered := recover(); recovered != nil {
				a.handleHookPanic(ctx, connectorName, req.HookEventName,
					fmt.Sprintf("hook finalize %s panic: %v", section, recovered))
			}
		}()
		hookStageForTest(ctx, "finalize_"+section)
		fn()
	}

	// Build + stamp the audit envelope ONCE, up front, so every sink —
	// OTel signals, structured logs, and the SQLite row — carries the
	// SAME per-connector identity (connector/step_idx/enforced/
	// rule_pack_dir). step_idx has a per-turn side effect, so it MUST be
	// computed exactly once; stamping here (rather than per-sink) keeps
	// the OTel log/span and the audit row in agreement (DN2 parity).
	env := HookAuditEnvelope{
		Connector:    connectorName,
		Event:        req.HookEventName,
		Result:       "ok",
		Action:       resp.Action,
		RawAction:    resp.RawAction,
		Enforced:     resp.Action == "block",
		Severity:     resp.Severity,
		Mode:         resp.Mode,
		Reason:       hookSourceReasonForSink(ctx, resp),
		WouldBlock:   resp.WouldBlock,
		ElapsedMs:    elapsed.Milliseconds(),
		BodyBytes:    int64(len(rawBody)),
		RawOrigin:    rawOriginIfHook(rawEventIDs),
		RawEventIDs:  rawEventIDs,
		EvaluationID: resp.EvaluationID,
		RuleIDs:      resp.RuleIDs,
		RuleNames:    resp.RuleNames,
		// The connected Cowork folders ride in their own path-class field.
		WorkspaceHostPaths: coworkWorkspaceHostPaths(ctx),
	}
	if req.pendingOccurrenceID != "" {
		env.occurrenceID = req.pendingOccurrenceID
		env.BodyBytes = req.pendingBodyBytes
	}
	env.Extra = mergeHookEnvelopeExtra(env.Extra, extra)
	if reason := hookJudgeFallbackReason(ctx); reason != "" {
		// The rules decided because the judge gave no verdict in time (#1395).
		env.Extra = mergeHookEnvelopeExtra(env.Extra, map[string]string{hookJudgeFallbackExtraKey: reason})
	}
	// Every panic recovered before the call's audit row is written is an
	// evaluator failure on its row and export, whatever verdict was kept: the
	// evaluator's, a later additive check's, a renderer's or the identity
	// section's (GAP-0900). The row and the hook_decision export are one
	// record of the decision and carry one result, so once the row is written
	// its result is fixed for the export too. A panic in a section after the
	// row (the status counters, the sandbox record, the managed hook join, the
	// sensitive-result alert) changes no verdict: handleHookPanic counts it in
	// defenseclaw.panics.total and logs its stack. A call without a row (the
	// write failed or panicked, or no audit store is configured) is recorded
	// by its export alone, which takes every panic recovered before it.
	recordPanic := func() {
		if result.AuditPersisted {
			return
		}
		if panicked || hookPanicRecovered(ctx) {
			env.Result = "panic"
			env.Extra = mergeHookEnvelopeExtra(env.Extra, map[string]string{"panic": "true"})
		}
	}
	recordPanic()
	safeSection("identity", func() {
		if req.pendingProvenance != nil {
			// A journaled call was stamped before its answer was offered.
			req.pendingProvenance.stamp(&env)
			env.Enforced = resp.Action == "block"
		} else {
			a.stampHookEnvelopeIdentity(ctx, connectorName, &env, req, resp)
		}
		result.Enforced = env.Enforced
		// These fields describe the already-active HTTP/hook span. They are
		// independent of metric export and must remain available even when the
		// destination collects traces but not metrics.
		if live {
			enrichConnectorHookIdentitySpan(ctx, env.StepIdx, env.Enforced, env.RulePackDir)
		}
	})

	// Compose both durable-audit invariants:
	// (a) GAP-1536: a hook whose correlation ledger write failed (disk full)
	//     still exports its decision, without the cross-call join IDs,
	//     otherwise every allow and block disappears from Grafana and Galileo
	//     while the local audit is down. Only an exact replay stays unexported.
	// (b) #850: an enforced block MUST write the audit row + enforcement
	// Keep the observability_v8 and audit row gated by the same replay
	// classification so a suppressed replay stays silent across both and
	// notificationReady() does not fire on half of its invariants. The AVC
	// enforcement companion that #850 wanted to persist here is not
	// forward-ported; the primary hook_decision log + audit row are the
	// only durable artefacts of this decision in Part 1.
	replay := a.hookReplayWritesNoRow(ctx, req, resp)
	// Every verdict has its audit row, save the exact replay of an allowed
	// delivery whose row is already persisted: a hook whose correlation
	// failed is audited too, and a block always has its own row (GAP-1060). The row is written first, so the export, the status
	// counters, the sandbox's record, the managed hook join and the span all
	// carry the verdict the agent gets: a call whose row could not be written
	// gets the fail-mode verdict instead of its computed allow, unless that
	// allow was already delivered.
	recordPanic()
	// decisionInAudit: the hook_decision record is the call's row of record
	// and was written in the audit section with the connector-hook record
	// export only (#1384); AuditPersisted is then its commit.
	decisionInAudit := false
	// connectorRowMissing: the audit section ran and did not commit the
	// call's connector-hook row (its write failed, it panicked, or the row
	// of record was abandoned), so the fail-mode decision written below may
	// be the decision's only local hook row (rel-1-0-10:GAP-0316). The store
	// lists it only while no connector-hook row of its event is stored: a
	// row that is already there, or one a queued write, the failure report
	// or pending recovery commits later, pairs it.
	connectorRowMissing := false
	if !replay {
		var auditErr error
		safeSection("audit", func() {
			if req.pendingRecovery && a.store != nil {
				// A recovered pending occurrence whose row already landed
				// is not written twice (w3-g3-obs).
				persisted, err := a.store.HasAuditEventID(ctx, req.pendingOccurrenceID)
				if err != nil {
					auditErr = err
					return
				}
				if persisted {
					result.AuditPersisted = true
					return
				}
			}
			// The rows the call queued commit with its audit row, and the
			// verdict waits for that commit, as it waited for its row alone.
			auditCtx, auditOutcome := audit.WithCallWriteOutcome(ctx)
			connectorCtx := auditCtx
			var decisionCtx context.Context
			var decisionOutcome *audit.CallWriteOutcome
			flushed := false
			defer func() {
				if !flushed && decisionInAudit {
					// A panic between the queued row of record and its flush:
					// the row and every export of the attempt are dropped, so
					// the fail-mode verdict the call now gets is its only
					// decision record (S8 R4 review P1).
					audit.AbandonCallWrites(decisionCtx, errHookAuditSectionPanicked)
					decisionInAudit = false
				}
			}()
			if a.hookDecisionIsRowOfRecord(ctx, req, resp, env, panicked) {
				connectorCtx, decisionCtx, decisionOutcome, decisionInAudit = a.writeHookDecisionRowOfRecord(auditCtx, req, resp, env)
			}
			hookStageForTest(ctx, "finalize_audit_row_of_record")
			if env.Result == "ok" && !clientLeft {
				// Only a delivered answer clears a refusal. A canceled client
				// without a delivery receipt has not received this verdict.
				hookEvents.noteAnswered(connectorName, req.HookEventName)
			}
			auditErr = a.logConnectorHookAuditEnvelope(connectorCtx, env)
			if auditErr != nil && decisionInAudit {
				// The connector-hook record failed beside the row of record:
				// the call is unaudited as in 1.0.9, so its queued
				// hook_decision row and export are dropped, and the decision
				// is recorded below with the fail-mode verdict.
				audit.AbandonCallWrites(decisionCtx, auditErr)
				decisionInAudit = false
			}
			var deferredReceipt *audit.DeferredReceiptAcceptance
			if auditErr == nil && req.CorrelationReceipt != nil && a.store != nil {
				if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
					if repo, repoErr := a.store.CorrelationRepository(); repoErr == nil {
						required := []*audit.CallWriteOutcome{auditOutcome}
						if decisionInAudit && decisionOutcome != nil {
							required = append(required, decisionOutcome)
						}
						deferredReceipt, _ = repo.DeferMarkOccurrenceCanonicalPersisted(
							ctx, *req.CorrelationReceipt, time.Now().UTC(), required...,
						)
					}
				}
			}
			audit.FlushCallWrites(ctx)
			flushed = true
			if auditErr == nil {
				auditErr = auditOutcome.Err()
			}
			if auditErr == nil && decisionInAudit {
				// The verdict stands only when its row of record committed;
				// its export and the connector-hook export follow the same
				// outcome (ExportAfterCallCommit).
				auditErr = decisionOutcome.Err()
			}
			result.AuditPersisted = auditErr == nil
			result.ReceiptFinalized = result.AuditPersisted && deferredReceipt != nil && deferredReceipt.Accepted()
			result.DecisionSettled = decisionInAudit && result.AuditPersisted
		})
		// A call backed by a journaled occurrence (w3-g3-obs; only a
		// receipt-capable delivery on a gateway that runs recovery has one)
		// is recovered from the published occurrence, which holds the answer
		// the agent got: the records keep that answer instead of a fail-mode
		// verdict the agent never saw. An unjournaled occurrence keeps its
		// record IDs but nothing recovers it.
		recoverable := req.pendingJournaled
		connectorRowMissing = !result.AuditPersisted && !errors.Is(auditErr, errHookAuditNotConfigured)
		if !result.AuditPersisted && !panicked && !errors.Is(auditErr, errHookAuditNotConfigured) {
			if auditErr == nil {
				auditErr = errors.New("the audit section panicked")
			}
			adjusted, denied := resp, false
			// A pending occurrence keeps its delivery state for recovery: never
			// report a retroactive block the agent did not receive (s2-obs). An
			// answer already on the wire (delivered) is never replaced either.
			if !delivered && !recoverable {
				if !clientLeft || resp.Action != hookActionUnconfirmed {
					// An unconfirmed call whose client left stays unconfirmed:
					// an audit fault must not turn a proposal nobody delivered
					// into a block (GAP-1028, GAP-1031).
					adjusted, denied = a.hookAuditFailureResponse(ctx, connectorName, req, rawBody, resp)
				}
				// The answer goes out with no row; keep the call's record
				// outside the store for the failure report (GAP-1031).
				a.recordUnauditedHookCall(connectorName, req, adjusted)
			}
			resp = adjusted
			env.adoptVerdict(resp)
			result.Enforced, result.Response, result.AuditFailedClosed = env.Enforced, resp, denied
			if denied {
				safeSection("span", func() {
					enrichConnectorHookIdentitySpan(ctx, env.StepIdx, env.Enforced, env.RulePackDir)
					enrichAgentHookSpan(ctx, req, resp, elapsed)
				})
			}
			fmt.Fprintf(os.Stderr, "[gateway] hook audit persistence failed connector=%s event=%s action=%s denied_for_audit=%t delivered=%t: %v\n",
				connectorName, req.HookEventName, resp.Action, denied, delivered, auditErr)
			// A full volume also gets the store's one ALERT line
			// (substrate-1:GAP-0554), whichever write found it full.
			a.store.NoteWriteError("hook audit record", auditErr)
		}
	}
	if req.sandboxReceiptAcknowledgment && !result.AuditPersisted {
		// This answer has not reached its sandbox agent. Do not emit a
		// decision or count an allow while its audit write is uncertain;
		// the receipt handler either confirms an existing row or closes.
		return result
	}
	if !replay && result.AuditPersisted && !panicked {
		safeSection("pre_tool_audit", func() {
			a.auditMissingPreToolDecision(ctx, req, resp)
		})
	}

	safeSection("health", func() {
		if !live || !a.recordsConnectorHealth(ctx) {
			return
		}
		a.health.RecordConnectorRequestFor(connectorName)
		if _, cowork := coworkFromContext(ctx); cowork {
			a.health.RecordConnectorSurfaceRequestFor(connectorName, connector.CoworkSurface, req.HookEventName)
			// Kept across a gateway restart for status and doctor (GAP-0038).
			persistCoworkActivity(a.configDataDir(), req.HookEventName, time.Now())
		}
		if connName(connectorName) == "opencode" {
			loadProof, _ := req.Payload["load_heartbeat"].(bool)
			if canonicalEvent(req.HookEventName) == "defenseclawpluginloaded" || loadProof {
				a.health.RecordConnectorLoadHeartbeatFor(connectorName)
			}
		}
		if resp.Action == "block" {
			a.health.RecordToolBlockFor(connectorName)
		}
		if isGenericToolInspectionEvent(req.HookEventName) {
			a.health.RecordToolInspectionFor(connectorName)
		}
	})
	if live {
		safeSection("sandbox", func() {
			a.observeSandboxHookDecision(ctx, req, resp)
		})
	}
	if live && !panicked {
		// Before the response is written, so the decision is in the
		// runtime planes' join ring when the tool's process starts.
		safeSection("hook_join", func() {
			a.recordManagedHookDecision(ctx, connectorName, req, resp)
		})
	}
	if replay {
		result.Panicked = env.Result == "panic"
		return result
	}
	if live && !panicked {
		safeSection("sensitive_result", func() {
			a.alertSensitiveHookToolResult(ctx, connectorName, req, resp)
		})
	}
	recordPanic()
	safeSection("observability_v8", func() {
		if req.pendingRecovery && a.store != nil {
			var err error
			result.DecisionSettled, err = a.store.HasAuditEventID(ctx, req.pendingOccurrenceID+"-decision")
			if err != nil {
				return
			}
		}
		if !result.DecisionSettled {
			decisionBaseCtx := ctx
			if ctx.Err() != nil {
				if renewed, cancel := a.hookDeliveredPersistenceContext(ctx, req.pendingOccurrenceID != "" && delivered); cancel != nil {
					decisionBaseCtx = renewed
					defer cancel()
				}
			}
			if connectorRowMissing {
				decisionBaseCtx = audit.WithLoneHookDecisionAwaitingReport(decisionBaseCtx)
			}
			decisionCtx, decisionOutcome := audit.WithCallWriteOutcome(decisionBaseCtx)
			decision := a.emitHookDecisionObservabilityV8(decisionCtx, req, resp, env, panicked)
			// The hook_decision record is committed before the answer.
			audit.FlushCallWrites(decisionBaseCtx)
			result.DecisionSettled = decision.settled() && decisionOutcome.Err() == nil
			if decision == hookDecisionLogUnbuildable && req.pendingOccurrenceID != "" {
				fmt.Fprintf(os.Stderr, "[gateway] hook_decision record cannot be built connector=%s event=%s; the connector audit row keeps the decision\n",
					connectorName, req.HookEventName)
			}
		} else if decisionInAudit {
			// The record was written in the audit section; its metrics are
			// counted here, as every decision's.
			a.recordHookDecisionMetricsOfCall(ctx, req, resp, env, panicked)
		}
		// With no companion to persist, an enforced hook is
		// notification-ready as soon as its audit row has landed.
		result.EnforcementPersisted = env.Enforced
		if live && !panicked {
			a.emitHookGuardrailOutcomeV8(ctx, req, resp, elapsed)
		}
	})
	result.Panicked = env.Result == "panic"
	return result
}

// hookAuditFailureResponse is the verdict of an accepted hook whose audit row
// could not be written: the disk is full, or the audit store stayed busy
// through its busy timeout and retries. A computed allow in a per-user
// balanced or permissive tier remains allowed with a visible degraded-audit
// alert. Strict and managed installs stay closed; Secure Client keeps its
// separate failure contract. An existing block is never weakened. rawBody is
// the hook's request body: Claude Code's native denial
// (hookSpecificOutput.permissionDecision) is rendered from the event it
// names, and without it the denial fell back to a generic decision:block.
func (a *APIServer) hookAuditFailureResponse(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	resp agentHookResponse,
) (agentHookResponse, bool) {
	if resp.Action == "block" {
		return resp, false
	}
	cfg := a.decisionConfig(ctx)
	if (resp.Action == "allow" || resp.Action == hookActionUnconfirmed && resp.RawAction == "allow") &&
		cfg != nil && !managed.IsManagedEnterprise(cfg.DeploymentMode) &&
		cfg.HookPolicyTierForConnector(connectorName) != config.HookPolicyTierStrict &&
		!sandboxHookForConnector(ctx, connectorName) {
		// A missing receipt leaves a decision unconfirmed, but an audit
		// failure still gives a balanced caller its visible allow answer.
		resp.Action = "allow"
		resp.RawAction = "alert"
		resp.Severity = "WARN"
		resp.WouldBlock = false
		resp.SourceReason = "defenseclaw audit is degraded"
		return a.renderSandboxVerdict(ctx, a.hookProfileForRequest(ctx, connectorName), req, rawBody, req.Payload, resp,
			"DefenseClaw audit is degraded: this call was allowed, but its audit record could not be written. Check the DefenseClaw data directory and gateway log."), false
	}
	failure := hookCheckFailure{
		base: agentHookResponse{
			Severity: "WARN",
			Reason:   "defenseclaw audit record could not be written",
			AdditionalContext: fmt.Sprintf("DefenseClaw could not write the audit record of %s/%s. Operators: check the free space of the DefenseClaw data directory and the gateway log for \"hook audit persistence failed\".",
				connectorName, req.HookEventName),
		},
		cause: "because it could not write the call's audit record",
		// A sandbox names the audit store, not an internal error (GAP-0402).
		sandboxReason: sandboxAuditFailureReason,
	}
	closed := a.hookFailedCheckResponse(ctx, connectorName, req, rawBody, req.Payload, failure)
	if closed.Action != "block" {
		return resp, false
	}
	closed.EvaluationID = resp.EvaluationID
	return closed, true
}

// dispatchFinalizedAgentHookNotification prevents a user-visible notification
// from getting ahead of its durable audit facts. Enforced blocks require both
// the connector audit row and the canonical enforcement.block.applied record
// that backs AVC Active Alerts.
func (a *APIServer) dispatchFinalizedAgentHookNotification(
	ctx context.Context,
	req agentHookRequest,
	resp agentHookResponse,
	finalization hookFinalizationResult,
) {
	if resp.SuppressNotification {
		return
	}
	if !finalization.notificationReady() {
		if finalization.Enforced {
			fmt.Fprintf(
				os.Stderr,
				"[gateway] hook block notification suppressed until durable audit finalization connector=%s event=%s connector_audit=%t enforcement_audit=%t\n",
				req.ConnectorName,
				req.HookEventName,
				finalization.AuditPersisted,
				finalization.EnforcementPersisted,
			)
		}
		return
	}
	a.dispatchAgentHookNotification(
		ctx,
		req,
		resp.Action,
		resp.RawAction,
		resp.Severity,
		hookSourceReasonForSink(ctx, resp),
		resp.WouldBlock,
		hookEvaluationContext{EvaluationID: resp.EvaluationID, RuleIDs: resp.RuleIDs},
		hookReasonSinkPolicy(ctx, resp),
	)
}

func (a *APIServer) hookDecisionMeta(
	ctx context.Context,
	req agentHookRequest,
) (llmEventMeta, string, bool) {
	if req.ConnectorName == "opencode" && req.HookEventName == "defenseclaw.plugin.loaded" {
		// A plugin load comes before any session, so it has no agent
		// instance: it is a lifecycle event, and its connector audit row
		// stays, rather than a hook decision that cannot name the instance
		// (GAP-0577). A load that does carry an instance, and Secure Client,
		// keep their decision.
		cfg := a.decisionConfig(ctx)
		if (cfg == nil || !cfg.SecureClientIntegration()) && AgentIdentityFromContext(ctx).AgentInstanceID == "" {
			return llmEventMeta{}, "", false
		}
	}
	source := strings.TrimSpace(req.ConnectorName)
	if source == "" {
		return llmEventMeta{}, "", false
	}

	// Use the exact same deterministic normalization as the LLM/lifecycle
	// emitter. At this point that emitter has already populated the bounded
	// hook-session snapshot, so mergeHookSessionLifecycle recovers the active
	// execution identity without advancing the phase sequence a second time.
	meta := hookLLMEventMeta(
		ctx,
		source,
		req.SessionID,
		req.TurnID,
		firstString(req.Payload, "model", "model_name", "modelName"),
		source,
		req.AgentID,
		req.AgentName,
		req.AgentType,
		req.Payload,
	)
	meta.ToolID = req.ToolInvocationID
	meta.ToolName = req.ToolName
	meta = applyHookEventMeta(meta, req.HookEventName, req.Payload)
	meta = a.applyCursorToolEventOutcome(meta, req.HookEventName, req.Payload)
	meta = a.reconcileHookParent(meta)
	meta = a.mergeHookSessionLifecycle(meta)
	if snapshot, ok := a.hookDeliveryPhaseSnapshot(meta, req.Payload); ok {
		// The lifecycle emitter recorded this delivery's transition
		// immediately before evaluation. Reuse its phase/sequence/operation
		// identifiers so the decision nests beside that hook transition
		// rather than looking like a second, synthetic phase change. The
		// transition is this request's own (by its tool-use id), never the
		// session cursor's latest, which a concurrent hook may have advanced.
		//
		// Start events are the important exception to the ordinary merge
		// rule: mergeHookSessionLifecycle intentionally preserves a newly
		// rotated start execution. This decision path does not rotate an
		// execution, however; it describes the same delivery the lifecycle
		// emitter already recorded. The exact retained agent/session snapshot
		// is therefore the source of truth. Without this assignment a
		// SessionStart produced one execution ID on session_start and a second
		// pre-rotation ID on hook_decision for the very same hook request.
		if snapshot.ExecutionID != "" {
			meta.ExecutionID = snapshot.ExecutionID
		}
		meta.Phase = firstNonEmpty(snapshot.Phase, meta.Phase)
		meta.PreviousPhase = firstNonEmpty(snapshot.PreviousPhase, meta.PreviousPhase)
		meta.OperationID = firstNonEmpty(snapshot.OperationID, meta.OperationID)
		if snapshot.Sequence > 0 {
			meta.Sequence = snapshot.Sequence
		}
	}

	// A request that did not create an LLM/lifecycle anchor (for example a
	// malformed early hook) can still carry reliable identity in the context.
	// Fill only blank fields so an upstream-native agent ID remains canonical.
	identity := AgentIdentityFromContext(ctx)
	meta.AgentID = firstNonEmpty(meta.AgentID, identity.AgentID)
	meta.AgentName = firstNonEmpty(meta.AgentName, identity.AgentName)
	meta.AgentType = firstNonEmpty(meta.AgentType, identity.AgentType)

	correlation := audit.EnvelopeFromContext(ctx)
	if strings.EqualFold(source, "hermes") && req.HookEventName == "transform_terminal_output" &&
		req.SessionID == "" && identity.IdentityVerified && correlation.SessionID != "" {
		meta.SessionID = correlation.SessionID
		meta.AgentID = correlation.AgentID
	}
	meta.RunID = firstNonEmpty(meta.RunID, correlation.RunID)
	meta.RequestID = firstNonEmpty(meta.RequestID, correlation.RequestID)
	meta.PolicyID = firstNonEmpty(meta.PolicyID, correlation.PolicyID)
	meta.DestinationApp = firstNonEmpty(
		meta.DestinationApp,
		correlation.DestinationApp,
		hookToolDestinationApp(payloadString(req.Payload, "mcp_server_name"), req.ToolName),
	)
	return meta, source, true
}

// renderAgentHookResponseForProfile projects the unified
// agentHookResponse onto the wire JSON each connector's agent CLI expects:
// the output map goes under the profile's ResponseFieldName, else
// hookOutputFieldName (Claude Code and Codex read "claude_code_output" and
// "codex_output"; the others read "hook_output").
func renderAgentHookResponseForProfile(profile connector.HookProfile, resp agentHookResponse) map[string]interface{} {
	severity := resp.Severity
	if severity == "" {
		severity = "NONE"
	}
	action := resp.Action
	if action == "" {
		action = "allow"
	}
	out := map[string]interface{}{
		"action":      action,
		"severity":    severity,
		"mode":        resp.Mode,
		"would_block": resp.WouldBlock,
	}
	if resp.RawAction != "" {
		out["raw_action"] = resp.RawAction
	}
	if resp.Reason != "" {
		out["reason"] = resp.Reason
	}
	if len(resp.Findings) > 0 {
		out["findings"] = resp.Findings
	}
	if resp.AdditionalContext != "" {
		out["additional_context"] = resp.AdditionalContext
	}
	if len(resp.HookOutput) > 0 {
		fieldName := strings.TrimSpace(profile.ResponseFieldName)
		if fieldName == "" {
			fieldName = hookOutputFieldName(profile.Name)
		}
		out[fieldName] = resp.HookOutput
	}
	// Surface the unified-pipeline correlation keys so hook scripts
	// + downstream tooling can pivot HTTP responses on the same
	// evaluation_id used by canonical logs and the audit DB. Both
	// fields are additive — pre-existing hook scripts that ignore
	// unknown keys continue to parse the same shape.
	if resp.EvaluationID != "" {
		out["evaluation_id"] = resp.EvaluationID
	}
	if len(resp.RuleIDs) > 0 {
		out["rule_ids"] = resp.RuleIDs
	}
	if resp.AgentIdentityID != "" {
		out["agent_identity_id"] = resp.AgentIdentityID
	}
	if resp.AgentInstanceID != "" {
		out["agent_instance_id"] = resp.AgentInstanceID
	}
	return out
}

// hookOutputFieldName returns the top-level JSON key under which a
// connector expects its hook-output map to be rendered. Defaults to
// "hook_output" for any connector that has not declared a custom
// key; claudecode and codex are the only two custom mappings today.
//
// This MUST stay in sync with HookProfile.Respond.FieldName for
// each connector — the connector_hook_profile_test golden-shape
// tests assert that on the connector-side, and
// TestRenderAgentHookResponse_FieldNames asserts the gateway-side
// projection here matches. Adding a new connector with a custom
// key is a one-line change to both this switch and the connector's
// HookProfile.Respond callback.
func hookOutputFieldName(connectorName string) string {
	switch connectorName {
	case "claudecode":
		return "claude_code_output"
	case "codex":
		return "codex_output"
	default:
		return "hook_output"
	}
}

// handleAgentHookSynthetic runs the same unified evaluate + audit +
// metrics pipeline as handleAgentHook but skips the HTTP-decode
// step. Only the Secure Client profile still folds a Codex notify into
// it (issue #1092). Callers (handleCodexNotify) construct a fully populated
// agentHookRequest themselves so the unified collector can ingest
// non-HTTP-shaped signals (codex notify fire-and-forget POSTs,
// future webhook-style integrations) the same way as a hook-shaped
// POST.
//
// The function intentionally does NOT write to w — callers own the
// transport-layer response shape (codex notify returns 200 / "{}"
// regardless of evaluator outcome, hook POSTs return the
// agentHookResponse JSON). rawBody is supplied only so the audit
// envelope can compute BodyBytes; it is never reparsed.
//
// Telemetry: same generated v8 metric families as handleAgentHook,
// active-span enrichment, plus a structured audit envelope persisted
// under audit.ActionConnectorHookSynthetic.
//
// Why a DIFFERENT audit action? The caller (handleCodexNotify)
// already persists the canonical `codex.notify.<sanitized-type>`
// audit row, and downstream SIEM rules pin "1 codex.notify in → 1
// codex.notify.* row out". Routing the synthetic envelope under
// ActionConnectorHookSynthetic keeps that contract intact while
// adding a separate row class for the synthetic Stop event so
// connector.hook dashboards see the synthesized invocation; the
// two action constants are independent so neither row count
// changes when the other moves.
//
// The OTel attributes carry `defenseclaw.hook.synthetic=true` so
// dashboards can filter synthetic events out of the "real" hook
// traffic when needed (set by enrichAgentHookSpanSynthetic).
func (a *APIServer) handleAgentHookSynthetic(ctx context.Context, connectorName string, req agentHookRequest, rawBody []byte) agentHookResponse {
	// The synthetic entry point receives the route identity separately. Make it
	// authoritative before any lifecycle or telemetry producer observes the
	// request; reduced fixtures and future bridges are not required to duplicate
	// it inside agentHookRequest.
	if strings.TrimSpace(connectorName) != "" {
		req.ConnectorName = connectorName
	}
	profile := a.hookProfileForRequest(ctx, connectorName)
	correlatedCtx, correlatedReq, correlationErr := a.correlateHookOccurrence(ctx, profile, req, rawBody)
	if correlationErr != nil {
		fmt.Fprintf(os.Stderr, "[gateway] synthetic hook correlation unavailable connector=%s event=%s: %v\n",
			connectorName, req.HookEventName, correlationErr)
		req.SuppressCorrelationEmit, req.CorrelationUnavailable = true, true
	} else {
		ctx, req = correlatedCtx, correlatedReq
	}
	ctx = enrichAgentHookContext(ctx, req)
	var rawEventIDs []string
	if !req.SuppressCorrelationEmit {
		rawEventIDs = a.rememberHookRawEvents(req)
	}
	if hookLLMEventExportable(req) {
		a.emitAgentHookLLMEvent(ctx, req, rawBody)
	}

	// Synthetic paths use the generic evaluator (notify carries no
	// scan/tool context), but they still need panic safety: the
	// codex-notify caller writes "{}" and a 200 regardless of
	// outcome, but the audit + metrics pipeline below this MUST
	// run even when the evaluator dies. Same RecordPanic +
	// configured fail-mode contract as handleAgentHook.
	t0 := time.Now()
	accountingCtx := ctx
	evaluationCtx, managedAIDFailOpenGate := deferManagedAIDFailOpenNativeHookAccounting(ctx)
	resp, panicked := a.safeEvaluateSyntheticHook(evaluationCtx, connectorName, req)
	elapsed := time.Since(t0)
	enrichAgentHookSpan(ctx, req, resp, elapsed)
	enrichAgentHookSpanSynthetic(ctx)
	if panicked {
		enrichAgentHookSpanPanic(ctx)
	}

	if a.recordsConnectorHealth(ctx) {
		a.health.RecordConnectorRequestFor(connectorName)
		if resp.Action == "block" {
			a.health.RecordToolBlockFor(connectorName)
		}
	}

	// Persist the synthetic envelope under a distinct audit action
	// so the canonical caller row count stays intact while SIEM /
	// dashboards still see the synthesized Stop event. See the
	// function godoc for the row-counting contract.
	envResult := "ok"
	if panicked {
		envResult = "panic"
	}
	extra := map[string]string{"synthetic": "true"}
	if panicked {
		extra["panic"] = "true"
	}
	env := HookAuditEnvelope{
		Connector:           connectorName,
		Event:               req.HookEventName,
		Result:              envResult,
		Action:              resp.Action,
		RawAction:           resp.RawAction,
		Severity:            resp.Severity,
		Mode:                resp.Mode,
		Reason:              hookSourceReasonForSink(ctx, resp),
		WouldBlock:          resp.WouldBlock,
		ElapsedMs:           elapsed.Milliseconds(),
		BodyBytes:           int64(len(rawBody)),
		RawOrigin:           rawOriginIfHook(rawEventIDs),
		RawEventIDs:         rawEventIDs,
		EvaluationID:        resp.EvaluationID,
		RuleIDs:             resp.RuleIDs,
		RuleNames:           resp.RuleNames,
		AuditActionOverride: string(audit.ActionConnectorHookSynthetic),
		Extra:               mergeHookEnvelopeExtra(extra, hookRequestAuditExtra(ctx, profile)),
	}
	a.stampHookEnvelopeIdentity(ctx, connectorName, &env, req, resp)
	enrichConnectorHookIdentitySpan(ctx, env.StepIdx, env.Enforced, env.RulePackDir)
	// Keep observability and audit row gated by the same replay classification
	// so a suppressed replay stays silent on both; the enforcement companion
	// that #850 wanted here is not forward-ported in Part 1.
	silent := a.hookReplayWritesNoRow(ctx, req, resp)
	if !silent {
		a.emitHookDecisionObservabilityV8(ctx, req, resp, env, panicked)
	}
	// As in finalizeAgentHookAnswer: only an exact replay of an allow goes
	// without its row.
	if !silent {
		if err := a.logConnectorHookAuditEnvelope(ctx, env); err != nil {
			fmt.Fprintf(os.Stderr, "[gateway] synthetic hook audit persistence failed connector=%s event=%s: %v\n",
				connectorName, req.HookEventName, err)
		} else {
			if finalizeErr := a.finalizeHookCorrelationReceipt(ctx, req.CorrelationReceipt); finalizeErr != nil {
				fmt.Fprintf(os.Stderr, "[gateway] synthetic hook receipt finalization failed connector=%s event=%s: %v\n",
					connectorName, req.HookEventName, finalizeErr)
			}
		}
	}
	a.recordManagedAIDFailOpenForSelectedNativeHookResult(
		accountingCtx, managedAIDFailOpenGate, resp.Action, panicked,
	)
	return resp
}

// enrichAgentHookSpanSynthetic stamps a defenseclaw.hook.synthetic
// attribute on the active span so trace queries can split "real" hook
// POSTs from notify-bridge synthetic Stop events. Kept as a separate helper so
// the existing enrichAgentHookSpan signature does not grow a
// boolean parameter (every existing call site would otherwise need
// updating).
func enrichAgentHookSpanSynthetic(ctx context.Context) {
	span := trace.SpanFromContext(ctx)
	if span == nil || !span.IsRecording() {
		return
	}
	span.SetAttributes(attribute.Bool("defenseclaw.hook.synthetic", true))
}

// enrichAgentHookSpanPanic stamps a defenseclaw.hook.panic attribute
// on the active span AND sets the span status to Error so trace
// backends surface the failure even though the HTTP response itself
// was 200 (the recovered verdict follows the effective fail mode).
//
// Marking Error is what lets Tempo / Jaeger / Honeycomb filters
// like "status=error" and the OTel collector's error-rate panel
// see panic-recovered hook spans without scanning every attribute.
// The attribute is additionally set so per-span detail views and
// drill-downs can split "ordinary upstream error" from "DefenseClaw
// internal evaluator panic".
func enrichAgentHookSpanPanic(ctx context.Context) {
	span := trace.SpanFromContext(ctx)
	if span == nil || !span.IsRecording() {
		return
	}
	span.SetAttributes(
		attribute.Bool("defenseclaw.hook.panic", true),
		attribute.String("defenseclaw.connector.result", "panic"),
		attribute.String("defenseclaw.hook.reason", "panic"),
	)
	span.SetStatus(codes.Error, "hook evaluator panic recovered")
}

// hookReasonLabelAllowlist constrains the `reason` Prometheus/OTLP
// label cardinality on the connector-hook invocation counter. Verdicts
// from the evaluator are an enum today (allow/block/alert/confirm)
// but nothing in the type system enforces that at the metric
// boundary; if a future evaluator branch were to leak free-form text
// into resp.Action, the TSDB would absorb arbitrary cardinality.
// Anything outside this set collapses to "other" so dashboards stay
// stable.
//
// Synthesized labels:
//   - would_block: resp.Action would have blocked except mode != "action".
//   - panic:       safeEvaluateHook caught a panic.
//   - other:       anything not modelled here (must never reach prod).
//   - none:        empty action (defensive — shouldn't happen).
var hookReasonLabelAllowlist = map[string]struct{}{
	"allow":       {},
	"block":       {},
	"alert":       {},
	"confirm":     {},
	"would_block": {},
	"unconfirmed": {},
	"panic":       {},
	"other":       {},
	"none":        {},
}

// normalizeHookReasonLabel projects (resp.Action, resp.WouldBlock)
// onto the bounded hookReasonLabelAllowlist so the connector-hook
// invocation counter cannot grow unbounded reason cardinality.
func normalizeHookReasonLabel(action string, wouldBlock bool) string {
	if wouldBlock {
		return "would_block"
	}
	a := strings.TrimSpace(action)
	if a == "" {
		return "none"
	}
	a = strings.ToLower(a)
	if _, ok := hookReasonLabelAllowlist[a]; ok {
		return a
	}
	return "other"
}

func normalizeHookActionLabel(action string) string {
	a := strings.ToLower(strings.TrimSpace(action))
	if a == "" {
		return "none"
	}
	if _, ok := hookReasonLabelAllowlist[a]; ok {
		return a
	}
	return "other"
}

func normalizeHookEventLabel(event string) string {
	canon := canonicalEvent(event)
	if canon == "" {
		return "unknown"
	}
	switch {
	case isPromptLikeEvent(canon):
		return "prompt"
	case isGenericToolInspectionEvent(canon):
		return "tool_call"
	case isResultLikeEvent(canon) || canon == "posttoolbatch":
		return "tool_result"
	}
	switch canon {
	case "permissionrequest":
		return "permissionrequest"
	case "stop", "agentstop", "subagentstop":
		return "stop"
	case "notification":
		return "notification"
	case "sessionstart":
		return "sessionstart"
	default:
		return "other"
	}
}

func hookMetricToolLabel(connectorName, event string) string {
	connectorName = normalizeHookTelemetryLabel(connectorName, "unknown")
	return connectorName + ":" + normalizeHookEventLabel(event)
}

func hookLogLabel(value string) string {
	value = strings.ToLower(strings.TrimSpace(stripLogInjectionRunes(value)))
	if value == "" {
		return "unknown"
	}
	if len(value) > 64 {
		return "other"
	}
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.' || r == '_' || r == '-' || r == ':':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "other"
	}
	return out
}

func hookCompatibilityExtra(profile connector.HookProfile) map[string]string {
	extra := map[string]string{}
	if profile.ContractID != "" {
		extra["hook_contract_id"] = profile.ContractID
	}
	if profile.HookScriptVersion != "" {
		extra["hook_script_version"] = profile.HookScriptVersion
	}
	if profile.AgentVersion != "" {
		extra["agent_version_raw"] = profile.AgentVersion
	}
	if profile.NormalizedAgentVersion != "" {
		extra["agent_version_normalized"] = profile.NormalizedAgentVersion
	}
	if profile.CompatibilityStatus != "" {
		extra["hook_compatibility_status"] = profile.CompatibilityStatus
	}
	if profile.CompatibilityReason != "" {
		extra["hook_compatibility_reason"] = profile.CompatibilityReason
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

// adoptVerdict replaces the envelope's verdict fields with resp, which took
// the evaluated verdict's place after the envelope was stamped (a failed audit
// write, hookAuditFailureResponse). The identity fields stamped once
// (step_idx and the rule pack) stay.
func (env *HookAuditEnvelope) adoptVerdict(resp agentHookResponse) {
	env.Action, env.RawAction, env.Severity, env.Mode = resp.Action, resp.RawAction, resp.Severity, resp.Mode
	env.Reason, env.WouldBlock = hookSourceReason(resp), resp.WouldBlock
	env.Enforced = resp.Action == "block"
}

func mergeHookEnvelopeExtra(base map[string]string, extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return base
	}
	if base == nil {
		base = map[string]string{}
	}
	for k, v := range extra {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			continue
		}
		base[k] = v
	}
	return base
}

// safeEvaluateHook wraps the profile-runtime evaluator with a
// deferred recover so a panic in any connector-specific code path
// (asset-policy probes, scanner invocations, codex notify-bridge
// fan-out, …) cannot terminate the HTTP request uncaught.
//
// Threat model: before the unified collector, each connector owned
// its own bespoke HTTP handler so a panic's blast radius was one
// connector. This is now the SOLE hot path for every connector, so
// an unrecovered panic would take the entire agent estate down at
// once. The recover:
//
//   - records defenseclaw.panics.total{subsystem="gateway"} (the
//     shared process-health counter from the telemetry package) so
//     existing SRE alerting fires without us inventing a new
//     metric.
//   - logs the recovered value + stack to stderr (only place we
//     have during a panic — the structured logger may itself be
//     the panic source).
//   - returns an agentHookResponse according to the decision mode and
//     configured fail mode. The rendered hook output carries the same
//     verdict to the agent harness. The audit row retains result="panic".
//
// The bool return tells the caller whether to label downstream
// metrics + audit envelope with result="panic". Without it, the
// caller would have to inspect the response to infer "did we
// panic?" which is fragile.
func (a *APIServer) safeEvaluateHook(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	runtime hookProfileRuntime,
) (resp agentHookResponse, panicked bool) {
	defer hookpaths.HookCall()()
	baseCtx := ctx
	ctx = withShareBodyStrict(ctx, func() bool { return a.shareBodyStrictTier(baseCtx, connectorName) })
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			resp = a.hookPanicResponse(ctx, connectorName, req, rawBody, payload)
			a.handleHookPanic(ctx, connectorName, req.HookEventName, r)
		}
	}()
	if hookSideRefusal(ctx) && !a.managedAIDOnly() {
		return a.hookSideRefusalResponse(ctx, connectorName, req), false
	}
	if runtime.Evaluate == nil {
		runtime = defaultHookProfileRuntime(connector.HookProfile{Name: connectorName})
	}
	resp = runtime.Evaluate(a, ctx, req, rawBody, payload)
	return resp, false
}

// safeEvaluateSyntheticHook is the synthetic-path counterpart of
// safeEvaluateHook. It uses the same fail-mode response; the generic evaluator
// is the only callee (notify-bridge events have no per-connector
// scan / asset-policy semantics).
func (a *APIServer) safeEvaluateSyntheticHook(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
) (resp agentHookResponse, panicked bool) {
	defer hookpaths.HookCall()()
	ctx = withHookWalkBudget(ctx)
	baseCtx := ctx
	ctx = withShareBodyStrict(ctx, func() bool { return a.shareBodyStrictTier(baseCtx, connectorName) })
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			resp = a.hookPanicResponse(ctx, connectorName, req, nil, req.Payload)
			a.handleHookPanic(ctx, connectorName, req.HookEventName, r)
		}
	}()
	resp = a.evaluateAgentHook(ctx, req)
	return resp, false
}

// safeHookPanicResponse provides the common audit source reason before the
// effective mode and fail-mode verdict are applied.
func safeHookPanicResponse(connectorName, eventName string) agentHookResponse {
	return agentHookResponse{
		Severity:          "WARN",
		Reason:            "defenseclaw internal evaluator error",
		AdditionalContext: fmt.Sprintf("DefenseClaw hook check for %s/%s could not complete. Operators: check defenseclaw.panics.total and recent audit rows with extra.panic=true.", connectorName, eventName),
	}
}

// hookPanicResponse renders one fail-mode verdict for every recovery path.
func (a *APIServer) hookPanicResponse(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
) agentHookResponse {
	return a.hookFailedCheckResponse(ctx, connectorName, req, rawBody, payload, hookCheckFailure{
		base:           safeHookPanicResponse(connectorName, req.HookEventName),
		cause:          "because of an internal evaluator error",
		recoveredPanic: true,
	})
}

// hookCheckFailure is why a hook check could not complete: base carries the
// audit source reason and the operator context, and cause ends the plain
// sentence "DefenseClaw could not complete its hook check ...".
type hookCheckFailure struct {
	base           agentHookResponse
	cause          string
	recoveredPanic bool
	// sandboxReason is the plain reason of the sandbox's closed verdict;
	// empty is sandboxInternalErrorReason.
	sandboxReason string
}

// hookFailedCheckResponse renders the fail-mode verdict of a hook check that
// could not complete. Sandbox ingress has its own mandatory closed verdict and
// is rendered once.
//
// A failed check produced no usable policy verdict. One rule covers every
// connector:
//   - On an enforcement event (any event that is not a lifecycle event,
//     hookexec.LifecycleEvent), a recovered panic or a failed audit write
//     answers the closed verdict, in observe mode too: closed blocks every
//     event whose native hook can carry a block (failedCheckNativeAction).
//     An advisory event whose native hook has no block control gets the
//     allow with would_block, audited as not enforced. It is no gateway
//     outage, so neither a per-user outage mode nor an administrator's
//     outage-open applies; only Secure Client keeps its open failure verdict.
//   - On a stop, session-end or idle event a block keeps the agent running
//     and repeats the failing hook, so no failed check blocks it. It gets the
//     connector's neutral allow without follow-up context, or its terminal
//     answer where the connector documents one (Claude Code's continue:false
//     ends the turn). The audit row still records the evaluator failure.
//
// Other failed checks retain the native event-capability mapping.
func (a *APIServer) hookFailedCheckResponse(
	ctx context.Context,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	failure hookCheckFailure,
) (out agentHookResponse) {
	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	if req.Payload == nil {
		req.Payload = payload
	}
	base := failure.base
	profile := a.hookProfileForRequest(ctx, connectorName)
	mode := a.agentHookMode(ctx, connectorName)
	lifecycle := hookexec.LifecycleEvent(connectorName, req.HookEventName)
	action, wouldBlock := failedCheckNativeAction(ctx, profile, connectorName, req, failure.recoveredPanic)
	// A sandbox's mandatory closed verdict refuses what the agent can be
	// refused. A block on a lifecycle event refuses nothing and repeats the
	// hook, whatever failed (an evaluator panic or an audit write): the
	// lifecycle rule below answers it.
	if sandboxHookForConnector(ctx, connectorName) && action == "block" && !lifecycle {
		resp := agentHookResponse{Action: action, RawAction: "block", Severity: base.Severity, Mode: "action", WouldBlock: wouldBlock, Reason: base.Reason, AdditionalContext: base.AdditionalContext}
		reason := failure.sandboxReason
		if reason == "" {
			reason = sandboxInternalErrorReason
		}
		return a.failSandboxHookClosedFor(ctx, profile, connectorName, req, rawBody, payload, resp, reason)
	}
	cfg := a.decisionConfig(ctx)
	// A local evaluation or audit failure is not a gateway connection outage.
	// Secure Client retains its configured failure contract, including its
	// unset open default (#1163). Every other deployment closes this failure,
	// even with a saved per-user open or managed outage-open preference.
	failOpen := cfg != nil && cfg.SecureClientIntegration() &&
		cfg.EffectiveActionHookFailModeForConnector(connectorName) == "open"
	if !failOpen && !lifecycle && (action == "block" || failure.recoveredPanic) {
		// Observe mode applies to policy verdicts, not failed checks.
		mode = "action"
	}
	if mode != "action" && !failure.recoveredPanic {
		action, wouldBlock = mapHookActionForProfile("block", mode, req.HookEventName, profile.Capabilities, profile, req.Payload)
	}
	plain := "DefenseClaw could not complete its hook check " + failure.cause + ". "
	terminal, neutral := false, false
	switch {
	case failOpen:
		action, wouldBlock = "allow", true
		plain += "The call was allowed because the hook fails open. Ask your administrator to review the hook and audit log."
	case failure.recoveredPanic && lifecycle && terminalLifecycleEvent(connectorName, req.HookEventName):
		action, wouldBlock, mode, terminal = "block", false, "action", true
		plain += "The agent turn was stopped because the hook fails closed. Contact your administrator before continuing."
	case lifecycle:
		// A denied stop, session-end or idle event keeps the agent running
		// instead of stopping a tool call, and the failing hook runs again.
		action, wouldBlock, neutral = "allow", true, true
		plain += "The event was allowed because a denial would keep the agent running instead of stopping a tool call. Ask your administrator to review the hook and audit log."
	case action != "block":
		plain += "The call could not be blocked on this hook event. Ask your administrator to review the hook and audit log."
	default:
		plain += "The call was blocked because the hook fails closed. Retry the call; if this continues, contact your administrator."
	}
	// A fail-open allow of a lifecycle event is neutral too: a would-block
	// follow-up there starts another turn as well.
	neutral = neutral || (lifecycle && action == "allow")
	resp := agentHookResponse{Action: action, RawAction: "block", Severity: base.Severity, Mode: mode, WouldBlock: wouldBlock, Reason: plain, SourceReason: base.Reason, AdditionalContext: base.AdditionalContext, FailedOpen: failOpen}
	// A lifecycle answer is fixed by the event, not by the verdict text: a
	// rendered follow-up or veto would start another turn.
	lifecycleOutput := func(out agentHookResponse) agentHookResponse {
		switch {
		case terminal:
			out.HookOutput = map[string]interface{}{"continue": false, "stopReason": out.Reason}
		case neutral:
			out.HookOutput = neutralLifecycleHookOutput(ctx, profile, req, rawBody, payload, out)
		}
		return out
	}
	// A connector-owned response renderer can be the source of the original
	// evaluation error. Keep the configured verdict if it fails again.
	defer func() {
		if recovered := recover(); recovered != nil {
			// Usually the failure the answer reports, recurring: it is on
			// the hook panic capture and the log, not counted again.
			markHookPanicRecovered(ctx)
			fmt.Fprintf(os.Stderr, "[gateway] failed-check response render panic connector=%s event=%s: %v\n",
				connectorName, req.HookEventName, recovered)
			out = resp
			out.HookOutput = failedCheckFallbackOutput(profile, req, resp.Action, resp.RawAction, plain, resp.AdditionalContext)
			out = withCopilotBlockedPrompt(req, lifecycleOutput(out))
		}
	}()
	return withCopilotBlockedPrompt(req, lifecycleOutput(a.renderSandboxVerdict(ctx, profile, req, rawBody, payload, resp, plain)))
}

// failedCheckNativeAction is the closed answer of a failed check (and of a
// profile refusal) before the fail mode and the lifecycle rule apply: the
// event's certified native
// control. That is a block where the connector's resolved contract can block
// the event, and otherwise the advisory allow with would_block, so the agent,
// the enforced audit field and the export agree. An advisory event's native
// answer carries no denial: Antigravity PostToolUse answers {}, Cursor
// afterFileEdit and the other after* events only observe. With
// everyNativeBlock (a recovered panic, a profile refusal) it also blocks the
// events whose native hook documents a block the policy contract does not
// list (nativeOnlyBlockEvent): neither is a policy verdict the contract maps.
// The profile's verdict mapper may be the failing code: if it panics, the
// capability table answers.
func failedCheckNativeAction(ctx context.Context, profile connector.HookProfile, connectorName string, req agentHookRequest, everyNativeBlock bool) (action string, wouldBlock bool) {
	func() {
		defer func() {
			if recover() != nil {
				markHookPanicRecovered(ctx)
				action, wouldBlock = mapHookAction("block", "action", req.HookEventName, profile.Capabilities)
			}
		}()
		action, wouldBlock = mapHookActionForProfile("block", "action", req.HookEventName, profile.Capabilities, profile, req.Payload)
	}()
	if everyNativeBlock && action == "allow" && nativeOnlyBlockEvent(connectorName, req.HookEventName) {
		return "block", false
	}
	if action == "allow" && copilotBlockedPromptRewrite(req, "action", "block") {
		// The gateway's replacement is the block of a Copilot CLI prompt
		// (GAP-1730), so a closed failed check replaces it too
		// (withCopilotBlockedPrompt, GAP-1753).
		return "block", false
	}
	return action, wouldBlock
}

// withCopilotBlockedPrompt gives a blocked Copilot CLI prompt of a failed
// check the generic replacement, the hook output that carries the block
// (GAP-1753). Any other answer is returned unchanged.
func withCopilotBlockedPrompt(req agentHookRequest, resp agentHookResponse) agentHookResponse {
	if resp.Action == "block" && copilotBlockedPromptRewrite(req, "action", "block") {
		resp.HookOutput = copilotBlockedPromptOutput(req, "action", "block", nil, resp.HookOutput)
	}
	return resp
}

// nativeOnlyBlockEvent names the events whose native hook can block although
// the resolved policy contract keeps them advisory. Claude Code
// honors decision:block on PostToolBatch in every certified contract:
// claudecode-hooks-v2 lists it as a block event, and v1, the contract of an
// unversioned install, documents that it blocks continuation before the next
// model call (GAP-0440).
func nativeOnlyBlockEvent(connectorName, event string) bool {
	return connectorName == "claudecode" && event == "PostToolBatch"
}

// terminalLifecycleEvent names the lifecycle events whose connector documents
// a closed answer that ends processing without another hook call. Claude
// Code's universal continue:false takes precedence over the event's retrying
// decision:block, so a persistent failure cannot repeat Stop.
func terminalLifecycleEvent(connectorName, event string) bool {
	if connectorName != "claudecode" {
		return false
	}
	switch event {
	case "Stop", "SubagentStop", "TeammateIdle":
		return true
	}
	return false
}

// neutralLifecycleHookOutput renders the connector's plain allow for a
// lifecycle event, without the would-block context: Cursor submits any stop
// message as the next prompt. It cannot panic: the callback-free renderer
// answers when the connector's responder fails again.
func neutralLifecycleHookOutput(
	ctx context.Context,
	profile connector.HookProfile,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	resp agentHookResponse,
) (output map[string]interface{}) {
	resp.Action, resp.RawAction, resp.AdditionalContext = "allow", "allow", ""
	defer func() {
		if recover() != nil {
			markHookPanicRecovered(ctx)
			output = failedCheckFallbackOutput(profile, req, "allow", "allow", resp.Reason, "")
		}
	}()
	return sandboxHookOutput(ctx, profile, req, rawBody, payload, nil, resp)
}

// failedCheckFallbackOutput is the native output of a failed check when the
// connector's response renderer failed as well. It calls no profile callback,
// and it renders the control the healthy answer carries for the event and the
// hook surface: Claude Code's and Codex's event-specific denials (a
// PermissionRequest denies through hookSpecificOutput.decision), the VS Code
// Local harness's own dialect (hookSpecificOutput.permissionDecision, and
// continue:false for a prompt), and the Copilot CLI hook file answering a VS
// Code Local tool. A block the agent would not read as a denial would let the
// call run while the audit records it enforced.
func failedCheckFallbackOutput(profile connector.HookProfile, req agentHookRequest, action, rawAction, reason, additional string) map[string]interface{} {
	switch {
	case req.ConnectorName == "claudecode":
		return claudeCodeOutput(claudeCodeHookRequest{HookEventName: req.HookEventName}, action, rawAction, reason, additional)
	case req.ConnectorName == "codex":
		return codexOutput(req.HookEventName, action, rawAction, reason, additional)
	case req.ConnectorName == "copilot" && profile.ContractID == connector.CopilotVSCodeLocalContractID:
		return connector.CopilotVSCodeLocalHookOutput(req.HookEventName, action,
			connectorReason(req.ConnectorName, action, req.ToolName, reason), additional)
	}
	return hookOutputFor(req, action, rawAction, reason, additional, profile.Capabilities)
}

// nativeFallbackOutput is the native output of an answer whose connector
// renderer panicked: the callback-free render of failedCheckFallbackOutput. A
// bare block without its native control reaches some agents as an allow
// while the audit records it enforced.
func nativeFallbackOutput(profile connector.HookProfile, connectorName string, req agentHookRequest, action, reason string) (output map[string]interface{}) {
	defer func() {
		if recover() != nil {
			output = nil
		}
	}()
	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	return failedCheckFallbackOutput(profile, req, action, "block", reason, "")
}

// handleHookPanic centralises the side-effects of a recovered hook panic. The
// stack remains local on stderr; generated v8 telemetry receives only the
// bounded panic counter and durable content-free health transition.
func (a *APIServer) handleHookPanic(ctx context.Context, connectorName, eventName string, recovered any) {
	markHookPanicRecovered(ctx)
	a.recordHookPanic(ctx, connectorName, eventName, recovered)
}

// recordHookPanic logs a recovered hook panic with its stack and counts it,
// without marking the hook's check failed: handleHookPanic does both.
func (a *APIServer) recordHookPanic(ctx context.Context, connectorName, eventName string, recovered any) {
	stack := debug.Stack()
	fmt.Fprintf(os.Stderr, "[gateway] PANIC recovered in hook evaluator connector=%s event=%s value=%v\n%s\n",
		connectorName, eventName, recovered, stack)
	if a != nil {
		metricRuntime, _ := a.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
		recordGatewayPanicV8(ctx, a.observabilityV8RuntimeEmitter(), metricRuntime)
	}
}

// hookPanicCaptureKey carries a hook request's recovered-panic record. Every
// recovery on the hook path reports through handleHookPanic (or, where it has
// no server, markHookPanicRecovered), so finalization knows that the hook's
// check failed wherever the panic was recovered: the evaluator, an additive
// check after it (artifact promotion, tool-call chains), a verdict decorator
// (the sandbox reason, the kernel-denial notice), a renderer or a
// finalization section (GAP-0900).
type hookPanicCaptureKey struct{}

type hookPanicCapture struct{ recovered atomic.Bool }

func withHookPanicCapture(ctx context.Context) context.Context {
	return context.WithValue(ctx, hookPanicCaptureKey{}, &hookPanicCapture{})
}

// markHookPanicRecovered records a recovered panic on ctx's hook request. It
// runs inside recovery paths, so it cannot panic itself.
func markHookPanicRecovered(ctx context.Context) {
	defer func() { _ = recover() }()
	if ctx == nil {
		return
	}
	if capture, _ := ctx.Value(hookPanicCaptureKey{}).(*hookPanicCapture); capture != nil {
		capture.recovered.Store(true)
	}
}

// hookPanicRecovered reports whether a panic was recovered while ctx's hook
// request was answered.
func hookPanicRecovered(ctx context.Context) (recovered bool) {
	defer func() {
		if recover() != nil {
			recovered = true
		}
	}()
	if ctx == nil {
		return false
	}
	capture, _ := ctx.Value(hookPanicCaptureKey{}).(*hookPanicCapture)
	return capture != nil && capture.recovered.Load()
}

// hookStagePanicHook is a test-only seam, like hookEvaluatorPanicHook: when
// non-nil it runs at the named stages of a hook answer (the additive checks
// and decorators after evaluation, the delivered and the finalized answer),
// so a test can inject a panic there. Production never sets it.
var hookStagePanicHook func(ctx context.Context, stage string)

func hookStageForTest(ctx context.Context, stage string) {
	if hookStagePanicHook != nil {
		hookStagePanicHook(ctx, stage)
	}
}

func enrichAgentHookContext(ctx context.Context, req agentHookRequest) context.Context {
	return withHookSessionRootAgent(enrichAgentHookContextOnly(ctx, req), req)
}

// enrichAgentHookContextOnly is enrichAgentHookContext without the session
// root agent: for a caller that names the session's agent itself, as the
// foreign-hook denial does from the live hook snapshot first (GAP-1903).
func enrichAgentHookContextOnly(ctx context.Context, req agentHookRequest) context.Context {
	ctx = ContextWithSessionID(ctx, req.SessionID)
	identity := agentIdentityForGenericHook(ctx, req)
	ctx = ContextWithAgentIdentity(ctx, identity)
	var auditSessionID string
	if strings.EqualFold(req.ConnectorName, "hermes") && req.SessionID == "" &&
		audit.EnvelopeFromContext(ctx).SessionID == "" &&
		req.HookEventName == "transform_terminal_output" && identity.IdentityVerified {
		if reg := SharedAgentRegistry(); reg != nil {
			if session, agent, instance := reg.hermesRecentSession(ctx, identity.IdentityID, time.Now()); session != "" {
				auditSessionID = session
				identity.AgentID = firstNonEmpty(identity.AgentID, agent)
				identity.AgentInstanceID = instance
				ctx = ContextWithAgentIdentity(ctx, identity)
			}
		}
	}
	// Refresh the audit correlation envelope with payload-derived
	// correlation. CorrelationMiddleware snapshots the envelope
	// from the HTTP headers BEFORE this handler runs; for hook
	// connectors the session_id / agent_id arrive in the JSON
	// body (the hook shell scripts don't set
	// X-DefenseClaw-Session-Id), so without this refresh every
	// audit row written by logConnectorHookAuditEnvelope would
	// land with session_id=NULL and agent_id=NULL — defeating
	// SIEM correlation between hook decisions and LLM events.
	//
	// MergeEnvelope's contract is "non-empty base fields always
	// win"; we override that by clearing matching fields when the
	// payload provides a more specific value, so a hook posted on
	// a different session than the inbound header takes precedence.
	ctx = refreshAuditEnvelopeFromHook(ctx, req, identity)
	if auditSessionID != "" {
		ctx = refreshAuditEnvelopeFromIdentity(ctx, auditSessionID, identity)
	}
	// Stamp the connector identity onto the audit envelope so every
	// downstream surface (audit rows, canonical records, and routed exports) can filter by
	// connector with the same identity. The hook payload's connector is
	// authoritative on multi-connector installs.
	//
	// The tool and turn IDs of the request go on the envelope here too, not
	// only once correlation is written (contextWithHookCorrelation): a hook
	// whose correlation failed (concurrent hooks of one session, a busy
	// store) still names its tool call on its connector-hook and
	// hook_decision records (GAP-0980).
	env := audit.EnvelopeFromContext(ctx)
	changed := false
	if conn := strings.TrimSpace(req.ConnectorName); conn != "" && env.Connector != conn {
		env.Connector, changed = conn, true
	}
	if req.ToolInvocationID != "" && env.ToolID != req.ToolInvocationID {
		env.ToolID, changed = req.ToolInvocationID, true
	}
	if req.TurnID != "" && env.TurnID != req.TurnID {
		env.TurnID, changed = req.TurnID, true
	}
	if changed {
		ctx = audit.ContextWithEnvelope(ctx, env)
	}
	return ctx
}

// withHookSessionRootAgent names the session's root agent on the audit
// envelope of a hook that reported no agent. The id is the one the hook's
// hook_decision, lifecycle and model records derive (hookLLMEventMeta) and the
// one correlation mints at the session's start, so it is the same on every
// gateway replica and needs no cross-replica lookup. Before, the envelope got
// an agent only from this replica's correlation cursor: a replica that saw an
// actor's session first on a tool hook, with the session's start on another
// replica, wrote its connector-hook rows with agent_id empty while the
// hook_decision rows of the same events named the agent (substrate-1:GAP-0422).
// A cursor's or the payload's agent still wins (contextWithHookCorrelation).
// The key is the hook's own session, as hookLLMEventMeta's. An agentless
// sub-agent start or stop is left alone: hookLLMEventMeta names a sub-agent
// node for it, not the root. Traffic with no agent identity, and Secure Client
// (UUIDv7 agents, issue #1092), keep the envelope as it was.
func withHookSessionRootAgent(ctx context.Context, req agentHookRequest) context.Context {
	env := audit.EnvelopeFromContext(ctx)
	connectorName, sessionID := strings.TrimSpace(req.ConnectorName), strings.TrimSpace(req.SessionID)
	if env.AgentID != "" || sessionID == "" || connectorName == "" || ManagedEnterpriseActive() {
		return ctx
	}
	switch canonicalHookLifecycleEvent(firstString(req.Payload,
		"hook_event_name", "hookEventName", "event_type", "eventType", "event_name", "eventName")) {
	case "subagent_start", "subagent_stop":
		return ctx
	}
	scope := agentIdentityIDForTraffic(ctx, AgentIdentityFromContext(ctx))
	if scope == "" {
		return ctx
	}
	env.AgentID = agentNodeID(scope, connectorName, sessionID, "root")
	return audit.ContextWithEnvelope(ctx, env)
}

// refreshAuditEnvelopeFromHook copies payload-derived correlation
// fields (session_id, agent_id, agent_name, agent_instance_id) onto
// the audit envelope stored in ctx, so every downstream
// logger.LogActionCtx call writes the right row.
//
// Why not just overwrite the envelope unconditionally? Because the
// middleware-set envelope may already carry tenant correlation the
// payload doesn't know about (RunID, TraceID, RequestID, PolicyID,
// DestinationApp). We refresh only the four hook-derived fields and
// leave the rest of the envelope intact.
//
// Empty payload fields are no-ops — a hook event without a session
// id still respects whatever the middleware resolved, so today's
// rows that DO have a session id (because the operator stuck a
// loadbalancer that injects the header) keep it.
func refreshAuditEnvelopeFromHook(ctx context.Context, req agentHookRequest, identity AgentIdentity) context.Context {
	return refreshAuditEnvelopeFromIdentity(ctx, req.SessionID, identity)
}

// refreshAuditEnvelopeFromIdentity is the type-agnostic core of the
// audit-envelope refresh contract. Every connector hook flows through
// handleAgentHook → enrichAgentHookContext → refreshAuditEnvelopeFromHook
// → this helper, so there is exactly one place where the audit
// correlation envelope gets payload-derived session_id / agent_id
// stitched on. The function is kept exported-by-package (lower-case
// first letter is fine; it's gateway-internal) so other unified
// paths can call it directly with an already-resolved AgentIdentity.
//
// History: an earlier iteration of this fix wired only the unified
// path; live Splunk verification then proved claudecode + codex hook
// rows landed with session_id=NULL because each owned a separate
// bespoke HTTP handler that never invoked the unified
// enrichAgentHookContext. Those bespoke handlers were subsequently
// deleted, and the profile-runtime registry now keeps every
// remaining connector-specific evaluator behind this single
// envelope-refresh choke point.
func refreshAuditEnvelopeFromIdentity(ctx context.Context, sessionID string, identity AgentIdentity) context.Context {
	env := audit.EnvelopeFromContext(ctx)
	changed := false
	if sid := strings.TrimSpace(sessionID); sid != "" && env.SessionID != sid {
		env.SessionID = sid
		changed = true
	}
	if aid := strings.TrimSpace(identity.AgentID); aid != "" && env.AgentID != aid {
		env.AgentID = aid
		changed = true
	}
	if name := strings.TrimSpace(identity.AgentName); name != "" && env.AgentName != name {
		env.AgentName = name
		changed = true
	}
	if instance := strings.TrimSpace(identity.AgentInstanceID); instance != "" && env.AgentInstanceID != instance {
		env.AgentInstanceID = instance
		changed = true
	}
	if !changed {
		return ctx
	}
	return audit.ContextWithEnvelope(ctx, env)
}

// doctorProbeSessionID is the session defenseclaw doctor sends through a
// connector's real hook transport to prove it reaches the gateway. The probe is
// not agent use, so it is not recorded as a session or activity of the
// agent identity.
const doctorProbeSessionID = "defenseclaw-doctor-probe"

func agentIdentityForGenericHook(ctx context.Context, req agentHookRequest) AgentIdentity {
	agentName := firstNonEmpty(req.AgentName, req.AgentType, req.ConnectorName)
	agentType := firstNonEmpty(req.AgentType, req.ConnectorName)
	user := resolveHookUser(ctx, req.Payload)
	identity := AgentIdentity{
		AgentID:   strings.TrimSpace(req.AgentID),
		AgentName: agentName,
		AgentType: agentType,
		UserID:    user.ID,
		UserName:  user.Name,
	}
	if identityFactsEnabled.Load() {
		// The hook's records read the user back from this identity: without
		// the kind every hook decision, lifecycle, model and tool record lost
		// defenseclaw.user.id_kind (GAP-0603). Secure Client keeps main's.
		identity.UserIDKind = user.IDKind
	}
	// The agent identity is derived from verified facts only (see
	// resolveHookAgentIdentity); it keys the session instance, so two users
	// who send the same session id get different instances.
	facts := resolveHookAgentIdentity(ctx, req)
	// A hook that names no config root (a sub-agent's, or a later hook of a
	// session) stays on the claimed root its session, or its parent session,
	// reported.
	if claimedInstallHint(req.Payload) == "" {
		parentSession := firstNonEmpty(
			firstString(req.Payload, "parent_session_id", "parentSessionId", "parentSessionID"),
			firstString(objectAt(req.Payload, "extra"), "parent_session_id", "parentSessionId", "parentSessionID"),
		)
		facts = sharedAgentIdentities.withSessionRoot(facts, req.SessionID, parentSession)
	}
	identity.IdentityID, identity.IdentityVerified = facts.ID, facts.Verified
	identity.InstallRoot = agentRootText(facts.InstallFP)
	identity.ClaimedRoot = facts.InstallHint
	newSession, subagentInstance := false, ""
	if reg := SharedAgentRegistry(); reg != nil {
		resolved, minted := reg.ResolveForAgentIdentity(ctx, facts.ID, req.SessionID, identity.AgentID)
		if strings.EqualFold(req.ConnectorName, "hermes") {
			// Hermes reports its logical id on a session's first events but
			// often omits it on later events of that same session.
			if id := reg.hermesAgentIDForSession(ctx, facts.ID, req.SessionID, identity.AgentID); identity.AgentID == "" && id != "" {
				resolved.AgentID = id
			}
		}
		if identity.AgentID == "" {
			identity.AgentID = resolved.AgentID
		}
		identity.AgentInstanceID = resolved.AgentInstanceID
		identity.SidecarInstanceID = resolved.SidecarInstanceID
		newSession = minted
		// A sub-agent that shares its parent's session gets an instance of
		// its own, derived from the parent's. Parent, root and depth
		// lineage stay on llmEventMeta.
		if facts.ID != "" && identity.AgentInstanceID != "" {
			if subagent := hookSubagentID(req); subagent != "" {
				identity.AgentInstanceID = agentidentity.SubagentInstanceID(identity.AgentInstanceID, subagent)
				subagentInstance = identity.AgentInstanceID
			}
		}
	}
	switch {
	case req.SessionID == doctorProbeSessionID:
	case codexTranscriptlessThread(req):
		// The helper thread names no config root, so it is left out of the
		// ledger: recorded under the default root it would list a root the
		// user never ran (or move its last-seen) whenever the chat beside it
		// runs from another CODEX_HOME. The chat records the identity.
	default:
		sharedAgentIdentities.observe(facts, req.SessionID, newSession)
		sharedAgentIdentities.observeSubagent(facts.ID, agentidentity.NormalizeInstallFP(facts.InstallHint), req.SessionID, subagentInstance, identity.AgentInstanceID)
	}
	return identity
}

// codexTranscriptlessThread reports a Codex hook from a thread Codex keeps no
// transcript for: its hooks carry "transcript_path": null. That is the short
// helper thread Codex runs next to each chat, which a managed install's
// requirements.toml hooks reach while per-user hooks do not, so it is not
// counted as a session of the agent identity (GAP-0258) and not recorded in
// the agent identity ledger at all. Its hooks are still evaluated and audited,
// and a Codex that omits the field counts as before.
func codexTranscriptlessThread(req agentHookRequest) bool {
	if req.ConnectorName != "codex" {
		return false
	}
	value, present := req.Payload["transcript_path"]
	return present && value == nil
}

func enrichAgentHookSpan(ctx context.Context, req agentHookRequest, resp agentHookResponse, elapsed time.Duration) {
	span := trace.SpanFromContext(ctx)
	if span == nil || !span.IsRecording() {
		return
	}
	reason := resp.Action
	if resp.WouldBlock {
		reason = "would_block"
	}
	reason = normalizeHookReasonLabel(reason, false)
	effectiveAction := normalizeHookActionLabel(resp.Action)
	rawAction := normalizeHookActionLabel(resp.RawAction)
	mode := hookDecisionV8Mode(resp.Mode)
	severity := observability.NormalizeSeverity(firstNonEmpty(resp.Severity, "NONE"))
	attrs := []attribute.KeyValue{
		attribute.String("defenseclaw.connector", req.ConnectorName),
		attribute.String("defenseclaw.connector.source", req.ConnectorName),
		attribute.String("defenseclaw.connector.signal", "hook"),
		attribute.String("defenseclaw.connector.result", "ok"),
		attribute.String("defenseclaw.hook.reason", reason),
		attribute.String("defenseclaw.telemetry.source", "hook"),
		attribute.String("defenseclaw.hook.event", normalizeHookEventLabel(req.HookEventName)),
		attribute.String("defenseclaw.tool.name", hookLogLabel(req.ToolName)),
		attribute.String("defenseclaw.decision", effectiveAction),
		attribute.String("defenseclaw.raw_action", rawAction),
		attribute.Bool("defenseclaw.would_block", resp.WouldBlock),
		attribute.String("defenseclaw.mode", hookLogLabel(resp.Mode)),
		attribute.Int64("defenseclaw.duration_ms", elapsed.Milliseconds()),
		// Canonical v8 names accompany the local-observability aliases above.
		// Only bounded metadata is attached here; the full reason, evaluation,
		// and rule identifiers stay in the centrally projected generated log.
		attribute.String("defenseclaw.guardrail.raw_action", rawAction),
		attribute.String("defenseclaw.guardrail.effective_action", effectiveAction),
		attribute.String("defenseclaw.guardrail.mode", mode),
		attribute.Bool("defenseclaw.guardrail.would_block", resp.WouldBlock),
		attribute.Bool("defenseclaw.guardrail.enforced", effectiveAction == "block"),
		attribute.String("defenseclaw.guardrail.reason", reason),
		attribute.Float64("defenseclaw.guardrail.latency_ms", max(float64(elapsed.Milliseconds()), 0)),
	}
	if severity.Valid && severity.Present {
		attrs = append(attrs, attribute.String("defenseclaw.security.severity", string(severity.Severity)))
	}
	if req.SessionID != "" {
		attrs = append(attrs, attribute.String("gen_ai.conversation.id", req.SessionID))
	}
	identity := AgentIdentityFromContext(ctx)
	if identity.AgentName != "" {
		attrs = append(attrs, attribute.String("gen_ai.agent.name", identity.AgentName))
	}
	if identity.AgentType != "" {
		attrs = append(attrs, attribute.String("gen_ai.agent.type", identity.AgentType))
	}
	if identity.AgentID != "" {
		attrs = append(attrs, attribute.String("gen_ai.agent.id", identity.AgentID))
	}
	if agentIdentityIDPattern.MatchString(identity.IdentityID) {
		attrs = append(attrs,
			attribute.String("defenseclaw.agent.identity.id", identity.IdentityID),
			attribute.Bool("defenseclaw.agent.identity.verified", identity.IdentityVerified),
		)
		if root := agentRootText(identity.InstallRoot); root != "" {
			attrs = append(attrs, attribute.String("defenseclaw.agent.install.root", root))
		}
		if claimed := agentRootText(identity.ClaimedRoot); claimed != "" {
			attrs = append(attrs, attribute.String("defenseclaw.agent.install.claimed_root", claimed))
		}
		if host := agentIdentityHostID(); host != "" {
			attrs = append(attrs, attribute.String("host.id", host))
		}
	}
	if req.TurnID != "" {
		attrs = append(attrs, attribute.String("gen_ai.operation.id", req.TurnID))
	}
	span.SetAttributes(attrs...)
	meta := hookLLMEventMeta(
		ctx,
		req.ConnectorName, req.SessionID, req.TurnID,
		firstString(req.Payload, "model", "model_name", "modelName"),
		req.ConnectorName, req.AgentID, req.AgentName, req.AgentType, req.Payload,
	)
	meta = applyHookEventMeta(meta, req.HookEventName, req.Payload)
	applyHookLifecycleSpanAttributes(span, meta)
}

func normalizeAgentHookRequest(connectorName string, payload map[string]interface{}) agentHookRequest {
	return normalizeAgentHookRequestWithCorrelationEvent(connectorName, payload, connector.DefaultCorrelationSpec(connectorName), "", "")
}

// normalizeAgentHookRequestWithCorrelationEvent also takes the agent identity
// (agt-) the request runs under, "" when it has none. It scopes the agent ids
// the request mints, so two users who send the same session id get different
// agents (GAP-0232).
func normalizeAgentHookRequestWithCorrelationEvent(connectorName string, payload map[string]interface{}, spec connector.CorrelationSpec, registeredEvent, agentIdentityID string) agentHookRequest {
	if spec.Connector == "" || len(spec.HookBindings) == 0 {
		spec = connector.ExplicitCanonicalCorrelationSpec(connectorName)
	}
	event := strings.TrimSpace(registeredEvent)
	if event == "" {
		event = firstString(payload,
			"hook_event_name",
			"hookEventName",
			"event_type",
			"eventType",
			"event_name",
			"eventName",
			"agent_action_name",
			"event",
		)
		if event == "" && connectorName == "hermes" {
			// Hermes releases also use `event` for the same hook event.
			// Keep this connector-scoped: other agents use that field for
			// unrelated content and its provenance is not a hook binding.
			event = firstString(payload, "event")
		}
	}
	values := make(map[connector.CorrelationTarget]connector.CorrelationValue)
	identifiers := spec.HookValues(payload)
	for _, target := range []connector.CorrelationTarget{
		connector.CorrelationTargetSemanticEvent,
		connector.CorrelationTargetSession,
		connector.CorrelationTargetThread,
		connector.CorrelationTargetTurn,
		connector.CorrelationTargetMessage,
		connector.CorrelationTargetAgent,
		connector.CorrelationTargetAgentName,
		connector.CorrelationTargetAgentType,
		connector.CorrelationTargetRootAgent,
		connector.CorrelationTargetParentAgent,
		connector.CorrelationTargetChildAgent,
		connector.CorrelationTargetRootSession,
		connector.CorrelationTargetParentSession,
		connector.CorrelationTargetChildSession,
		connector.CorrelationTargetTool,
		connector.CorrelationTargetModelRequest,
		connector.CorrelationTargetModelResponse,
		connector.CorrelationTargetSourceEvent,
		connector.CorrelationTargetSourceSeq,
		connector.CorrelationTargetSourceTime,
		connector.CorrelationTargetExecution,
		connector.CorrelationTargetStep,
	} {
		if value, ok := spec.HookValue(payload, target); ok {
			values[target] = value
		}
	}
	correlationValue := func(target connector.CorrelationTarget) string {
		return values[target].Value
	}
	agentID := correlationValue(connector.CorrelationTargetAgent)
	agentName := correlationValue(connector.CorrelationTargetAgentName)
	agentType := correlationValue(connector.CorrelationTargetAgentType)
	sessionID := correlationValue(connector.CorrelationTargetSession)
	rootAgentID := correlationValue(connector.CorrelationTargetRootAgent)
	parentAgentID := correlationValue(connector.CorrelationTargetParentAgent)
	childAgentID := correlationValue(connector.CorrelationTargetChildAgent)
	rootSessionID := correlationValue(connector.CorrelationTargetRootSession)
	parentSessionID := correlationValue(connector.CorrelationTargetParentSession)
	childSessionID := correlationValue(connector.CorrelationTargetChildSession)
	if canonicalEvent(event) == "subagentstart" || canonicalEvent(event) == "subagentstop" {
		parentSessionID = firstNonEmpty(parentSessionID, sessionID)
		if childSessionID != "" {
			payload["parent_session_id"] = parentSessionID
			sessionID = childSessionID
			child := values[connector.CorrelationTargetChildSession]
			child.Target = connector.CorrelationTargetSession
			values[connector.CorrelationTargetSession] = child
		}
		if childAgentID != "" {
			agentID = childAgentID
			child := values[connector.CorrelationTargetChildAgent]
			child.Target = connector.CorrelationTargetAgent
			values[connector.CorrelationTargetAgent] = child
		}
	}
	if agentID == "" && spec.Allows(connector.CorrelationInferenceSubagentIdentity) &&
		(canonicalEvent(event) == "subagentstart" || canonicalEvent(event) == "subagentstop") {
		childIdentity := firstNonEmpty(
			childAgentID,
			correlationValue(connector.CorrelationTargetTool),
			agentName,
			agentType,
			"subagent",
		)
		agentID = agentNodeID(agentIdentityID, connectorName, sessionID, "subagent", childIdentity)
		agentName = firstNonEmpty(agentName, childIdentity)
		values[connector.CorrelationTargetAgent] = connector.CorrelationValue{
			Target: connector.CorrelationTargetAgent, Value: agentID,
			Origin: connector.CorrelationOriginDerived, Namespace: connectorName, IDKind: "agent",
		}
	}
	if agentID == "" && spec.Allows(connector.CorrelationInferenceSubagentIdentity) && canonicalEvent(event) == "teammateidle" {
		teammate := firstNonEmpty(firstString(payload, "teammate_name", "teammateName"), "teammate")
		agentID = agentNodeID(agentIdentityID, connectorName, sessionID, "teammate", teammate)
		agentName = firstNonEmpty(agentName, teammate)
		payload["parent_agent_id"] = agentNodeID(agentIdentityID, connectorName, sessionID, "root")
		payload["agent_depth"] = 1
	}
	turnID := correlationValue(connector.CorrelationTargetTurn)
	cwd := firstString(payload, "cwd", "working_dir", "workingDir", "working_directory", "workingDirectory")
	if cwd == "" {
		if toolInfo := objectAt(payload, "tool_info"); toolInfo != nil {
			cwd = firstString(toolInfo, "cwd", "working_directory")
		}
	}

	toolName := firstString(payload, "tool_name", "toolName", "command_name", "name")
	if toolName == "" {
		if toolInfo := objectAt(payload, "tool_info"); toolInfo != nil {
			toolName = firstString(toolInfo, "mcp_tool_name", "tool_name", "command_name")
			if toolName == "" && firstString(toolInfo, "command_line", "command") != "" {
				toolName = "shell"
			}
		}
	}
	toolNameIsLabel := toolName == ""
	if toolName == "" {
		// Label-only mapping for lifecycle events that carry no tool:
		// session start/end → "session", subagent stop → "subagent",
		// model-response events → "message". Rule evaluation dispatches
		// on event classifiers, not ToolName, so this only improves
		// span/log/audit labels (precedent: the antigravity profile
		// already labels Stop as "session").
		switch canonicalEvent(event) {
		case "onsessionstart", "onsessionend", "sessionstart", "sessionend",
			"sessioncreated", "sessionupdated", "sessionstatus", "sessionidle",
			"sessioncompacted", "sessionerror", "sessiondeleted":
			toolName = "session"
		case "subagentstart", "subagentstop":
			toolName = "subagent"
		case "postllmcall":
			toolName = "message"
		default:
			if isPromptLikeEvent(event) {
				toolName = "message"
			} else {
				toolName = "tool"
			}
		}
	}

	if childAgentID == "" && spec.ProfileVersion == connector.CorrelationProfileClaudeCodeV1 &&
		event == "PostToolUse" && toolName == claudeCodeAgentTool && firstString(payload, "mcp_server_name") == "" {
		// Claude Code's PostToolUse for its own Agent tool names the subagent
		// the call ran, as tool_response.agentId: the agent_id every hook of
		// that subagent carries (measured on 2.1.156, #957). Any other tool's
		// response is that tool's output, so no binding reads this path.
		if childAgentID = firstHookIdentityString(objectAt(payload, "tool_response"), "agentId"); childAgentID != "" {
			values[connector.CorrelationTargetChildAgent] = connector.CorrelationValue{
				Target: connector.CorrelationTargetChildAgent, Value: childAgentID, Path: "tool_response.agentId",
				Origin: connector.CorrelationOriginReported, Namespace: connectorName, IDKind: "subagent",
			}
		}
	}

	args := firstValue(payload, "tool_input", "toolInput", "tool_args", "toolArgs", "args", "arguments")
	if args == nil {
		args = firstValue(payload, "tool_info", "toolInfo")
	}
	argsAreEnvelope := args == nil
	if args == nil {
		args = payload
	}
	argBytes, err := json.Marshal(args)
	if err != nil {
		argBytes = []byte(`{}`)
	}

	content := ""
	if canonicalEvent(event) == "userprompttransformed" {
		// The transformed content is the mutation-only event's actual
		// model-facing inspection surface. The original prompt remains in the
		// raw payload and audit evidence but must not shadow it here.
		content = firstString(payload, "transformedPrompt")
	}
	if content == "" {
		content = firstString(payload,
			"prompt",
			"user_prompt",
			"userPrompt",
			"message",
			"initial_prompt",
			"initialPrompt",
			"task",
			"description",
			"custom_instructions",
			"customInstructions",
		)
	}
	contentFromResult := false
	if content == "" {
		if toolInfo := objectAt(payload, "tool_info"); toolInfo != nil {
			content = firstString(toolInfo, "user_prompt", "content", "command_line", "command", "mcp_result", "response")
			contentFromResult = content != "" && firstString(toolInfo, "user_prompt") == ""
		}
	}
	if content == "" {
		content = stringifyHookValue(firstValue(payload, "tool_response", "toolResponse", "tool_result", "toolResult", "result", "error"))
		contentFromResult = content != ""
	}

	promptField := firstString(payload, "prompt", "user_prompt", "userPrompt", "initial_prompt", "initialPrompt")
	direction := "tool_call"
	switch {
	case isPromptLikeEvent(event):
		direction = "prompt"
	case isResultLikeEvent(event):
		direction = "tool_result"
	}

	origins := make(map[connector.CorrelationTarget]connector.CorrelationOrigin, len(values))
	for target, value := range values {
		origins[target] = value.Origin
	}
	source := values[connector.CorrelationTargetSourceEvent]
	return agentHookRequest{
		ConnectorName: connectorName,
		AgentID:       agentID, AgentName: agentName, AgentType: agentType,
		RootAgentID: rootAgentID, ParentAgentID: parentAgentID, ChildAgentID: childAgentID,
		HookEventName:          event,
		PromptField:            promptField,
		ContentFromResultField: contentFromResult,
		SemanticEventID:        correlationValue(connector.CorrelationTargetSemanticEvent),
		SessionID:              sessionID, TurnID: turnID, MessageID: correlationValue(connector.CorrelationTargetMessage),
		ThreadID:      correlationValue(connector.CorrelationTargetThread),
		RootSessionID: rootSessionID, ParentSessionID: parentSessionID, ChildSessionID: childSessionID,
		ToolInvocationID: correlationValue(connector.CorrelationTargetTool),
		ModelRequestID:   correlationValue(connector.CorrelationTargetModelRequest),
		ModelResponseID:  correlationValue(connector.CorrelationTargetModelResponse),
		SourceEventID:    source.Value, SourceSequence: correlationValue(connector.CorrelationTargetSourceSeq),
		SourceTimestamp: correlationValue(connector.CorrelationTargetSourceTime),
		SourceNamespace: source.Namespace, SourceIDKind: source.IDKind,
		ExecutionID: correlationValue(connector.CorrelationTargetExecution), StepID: correlationValue(connector.CorrelationTargetStep),
		CorrelationProfileVersion: spec.ProfileVersion, CorrelationCompleteness: spec.Completeness,
		CorrelationSurface: connector.CorrelationSurfaceHook, CorrelationOrigins: origins,
		CorrelationValues: values, CorrelationIdentifiers: identifiers,
		CWD: cwd, ToolName: toolName, ToolNameIsLabel: toolNameIsLabel, ToolArgs: json.RawMessage(argBytes),
		ToolArgsAreHookEnvelope: argsAreEnvelope,
		Content:                 content, Direction: direction, Payload: payload,
		AgentIdentityID: agentIdentityID,
	}
}

func normalizeAgentHookRequestWithProfile(connectorName string, payload map[string]interface{}, profile connector.HookProfile) agentHookRequest {
	return normalizeAgentHookRequestWithRawProfileEvent(connectorName, payload, nil, profile, "", "")
}

func normalizeAgentHookRequestWithProfileEvent(connectorName string, payload map[string]interface{}, profile connector.HookProfile, registeredEvent string) agentHookRequest {
	return normalizeAgentHookRequestWithRawProfileEvent(connectorName, payload, nil, profile, registeredEvent, "")
}

func normalizeAgentHookRequestWithRawProfile(connectorName string, payload map[string]interface{}, rawPayload []byte, profile connector.HookProfile) agentHookRequest {
	return normalizeAgentHookRequestWithRawProfileEvent(connectorName, payload, rawPayload, profile, "", "")
}

func normalizeAgentHookRequestWithRawProfileEvent(connectorName string, payload map[string]interface{}, rawPayload []byte, profile connector.HookProfile, registeredEvent, agentIdentityID string) agentHookRequest {
	spec := profile.Correlation
	if spec.Connector == "" || len(spec.HookBindings) == 0 {
		spec = connector.ExplicitCanonicalCorrelationSpec(connectorName)
	}
	req := normalizeAgentHookRequestWithCorrelationEvent(connectorName, payload, spec, registeredEvent, agentIdentityID)
	req.Content = applyContentEnvelopeFallback(req.Content, req.HookEventName, payload, profile.ContentEnvelope)
	if profile.Decode == nil {
		return req
	}
	decoded := profile.Decode(payload)
	// Decode is allowed to interpret content/wire shape, but identity remains
	// exclusively owned by the resolved CorrelationSpec above. In particular,
	// a decoder cannot project execution_id, stepIdx, message_id or any other
	// convenient vendor value onto TurnID, cannot supply a semantic-event ID,
	// and cannot override the authenticated connector namespace.
	if decoded.HookEventName != "" && strings.TrimSpace(registeredEvent) == "" {
		req.HookEventName = decoded.HookEventName
	}
	if decoded.CWD != "" {
		req.CWD = decoded.CWD
	}
	if decoded.ToolName != "" {
		req.ToolName = decoded.ToolName
		req.ToolNameIsLabel = decoded.ToolNameIsLabel
	}
	req.ToolCallUnparsed = decoded.ToolCallUnparsed
	if decoded.ToolArgsAuthoritative {
		req.ToolArgs = append(json.RawMessage(nil), decoded.ToolArgs...)
		req.ToolArgsProjectionUncertain = len(req.ToolArgs) == 0
		req.ToolArgsAreHookEnvelope = false
		if len(req.ToolArgs) == 0 {
			req.ToolArgs = json.RawMessage(`{}`)
		}
	} else if len(decoded.ToolArgs) != 0 {
		req.ToolArgs = append(json.RawMessage(nil), decoded.ToolArgs...)
		req.ToolArgsAreHookEnvelope = false
	}
	// The raw-payload decoder is the final authority for native tool arguments.
	// An empty result stays valid JSON but records parser uncertainty downstream.
	if profile.DecodeToolArgs != nil && len(rawPayload) != 0 {
		toolArgs := profile.DecodeToolArgs(rawPayload)
		req.ToolArgsProjectionUncertain = len(toolArgs) == 0
		req.ToolArgsAreHookEnvelope = false
		if len(toolArgs) == 0 {
			// A body the raw decoder rejects (a duplicate key, an alias
			// collision) is an unread tool call even when the map decode
			// found one: refuse it, never judge it as an empty call.
			req.ToolCallUnparsed = true
			toolArgs = json.RawMessage(`{}`)
		}
		req.ToolArgs = append(json.RawMessage(nil), toolArgs...)
	}
	if decoded.Content != "" || (strings.EqualFold(connectorName, "cursor") && decoded.Direction == "tool_result") {
		// Cursor's event-specific result field is authoritative even when it
		// is an empty string/array. Do not let a generic decoy `result` field
		// replace an explicitly empty tool_output/error/output/result_json/
		// edits/text/summary value.
		req.Content = decoded.Content
		req.ContentFromResultField = false
	}
	if decoded.Direction != "" {
		req.Direction = decoded.Direction
	}
	if decoded.Payload != nil {
		req.Payload = decoded.Payload
	}
	if strings.EqualFold(connectorName, "cursor") && canonicalEvent(req.HookEventName) == "beforemcpexecution" {
		probe := cursorMCPProbeFromPayload(req.Payload, req.ToolName)
		if probe.Matched {
			augmented := make(map[string]interface{}, len(req.Payload)+1)
			for key, value := range req.Payload {
				augmented[key] = value
			}
			augmented["mcp_server_name"] = probe.ServerName
			req.Payload = augmented
		}
	}
	return req
}

// applyContentEnvelopeFallback reads the content of a connector that puts
// it one level down, in the declared envelope object (Hermes: extra). It
// runs only after every top-level content lookup in
// normalizeAgentHookRequest missed, and it reads exactly the one field the
// connector's hook contract declares for the event, never a recursive scan
// or a shared key list: tool inputs and results carry attacker-influenced
// nested JSON, and a Hermes post_llm_call carries the prompt next to the
// model's response.
func applyContentEnvelopeFallback(content, event string, payload map[string]interface{}, envelope connector.ContentEnvelope) string {
	if content != "" {
		return content
	}
	field := envelope.Field(event)
	if field == "" {
		return content
	}
	env := objectAt(payload, envelope.Key)
	if env == nil {
		return content
	}
	return stringifyHookValue(firstValue(env, field))
}

func extractAgentIdentityFromHookPayload(payload map[string]interface{}) (agentID, agentName, agentType string) {
	agentID = firstHookIdentityString(payload,
		"agent_id", "agentId", "assistant_id", "assistantId", "client_agent_id", "clientAgentId",
		"subagent_id", "subagentId", "child_agent_id", "childAgentId",
	)
	agentName = firstHookIdentityString(payload, "agent_name", "agentName", "assistant_name", "assistantName", "agentName", "child_role")
	agentType = firstHookIdentityString(payload, "agent_type", "agentType", "agent_kind", "agentKind", "runtime", "runtime_name")
	if agentObj := objectAt(payload, "agent"); agentObj != nil {
		if agentID == "" {
			agentID = firstHookIdentityString(agentObj, "id", "agent_id", "agentId", "assistant_id", "assistantId")
		}
		if agentName == "" {
			agentName = firstHookIdentityString(agentObj, "name", "agent_name", "agentName", "display_name", "displayName")
		}
		if agentType == "" {
			agentType = firstHookIdentityString(agentObj, "type", "agent_type", "agentType", "kind", "runtime", "runtime_name")
		}
	}
	if extra := objectAt(payload, "extra"); extra != nil {
		if agentID == "" {
			agentID = firstHookIdentityString(extra,
				"child_subagent_id", "childSubagentId", "subagent_id", "subagentId",
				"child_agent_id", "childAgentId", "agent_id", "agentId",
			)
		}
		if agentName == "" {
			agentName = firstHookIdentityString(extra, "child_role", "agent_name", "agentName")
		}
		if agentType == "" {
			agentType = firstHookIdentityString(extra, "child_role", "agent_type", "agentType")
		}
	}
	if agentName == "" {
		agentName = firstHookIdentityString(payload, "agent")
	}
	return agentID, agentName, agentType
}

// hookEvaluatorPanicHook is a test-only seam: when non-nil it is
// invoked at the top of evaluateAgentHook, allowing
// agent_hook_panic_test.go to inject a controlled panic and verify
// safeEvaluateHook's recover path end-to-end through the HTTP layer.
//
// Production callers leave this nil; the nil-check on the hot path is
// one branch on a never-taken conditional and compiles to a single
// load + cmp + jz — sub-nanosecond, no allocation. It is intentionally
// NOT gated on a build tag so the test seam stays type-correct in the
// production binary (build-tagged seams have historically drifted out
// of sync with their callers, which is the failure mode this design
// avoids).
var hookEvaluatorPanicHook func()

// reportedToolInvocationID returns the id the agent itself reported, empty when
// the id was minted here. A minted id changes per evaluation and is not the
// agent's, so the AID tool call gets toolCallWireID's "dc-" id instead.
func reportedToolInvocationID(req agentHookRequest) string {
	if req.CorrelationOrigins[connector.CorrelationTargetTool] != connector.CorrelationOriginReported {
		return ""
	}
	return req.ToolInvocationID
}

func (a *APIServer) evaluateAgentHook(ctx context.Context, req agentHookRequest) agentHookResponse {
	if hookEvaluatorPanicHook != nil {
		hookEvaluatorPanicHook()
	}
	startup := a.applyInstructionStartup(ctx, req.ConnectorName, req.SessionID, req.HookEventName, "", req.CWD)
	ctx = a.withInstructionStartup(ctx, req.ConnectorName, req.SessionID, startup)
	// A hook authenticated through a sandbox binding is always evaluated and
	// enforced: DefenseClaw launched that harness itself, usually with its
	// own permission prompts off, and the host's connector selection and
	// guardrail mode say nothing about what runs inside a sandbox.
	mode := sandboxHookMode(ctx, req.ConnectorName, a.agentHookMode(ctx, req.ConnectorName))
	if a.scannerCfg != nil && !sandboxHookForConnector(ctx, req.ConnectorName) && !a.agentHookEnabled(ctx, req.ConnectorName) {
		return agentHookResponseFor(req, "allow", "allow", "NONE", "", nil, mode, false, connector.HookCapability{})
	}
	t0 := time.Now()
	ctx = withCascadeTrace(ctx, a.decisionConfig(ctx), req.ConnectorName)

	verdict := &ToolInspectVerdict{Action: "allow", Severity: "NONE", Findings: []string{}}
	var assetDecisions []runtimeAssetDecision
	profile := a.hookProfileForRequest(ctx, req.ConnectorName)
	// Resolve Kiro's veto surface from the hook config that invoked us. The
	// declared capability is the .kiro/hooks contract; a request from the CLI
	// 2.x agent-hook config narrows to what 2.x honors. Replacing the slice
	// on this local copy covers both consumers below -- the enforcement-
	// capable flag that gates the trusted-action proof, and
	// mapHookActionForProfile -- without mutating the registry's profile.
	if req.ConnectorName == "kiro" {
		profile.Capabilities.BlockEvents = connector.KiroBlockEventsForSurface(req.HookSurface)
	}
	toolCallRoute := profile.ToolCallLifecycle.RouteForEvent(req.HookEventName)
	structuredToolEvent := toolCallRoute == connector.ToolEventRouteStructuredAction ||
		(profile.ToolCallLifecycle.Version == 0 &&
			isGenericToolInspectionEvent(req.HookEventName))
	switch {
	case isPromptLikeEvent(req.HookEventName):
		// Keep only the connector's turn-start/user-intent boundary as
		// context for later tool-call judging. Other prompt-shaped surfaces
		// (for example BeforeModel, transformed prompts, and subagent
		// lifecycle events) can repeat or contain model-generated material;
		// letting them replace the user's task would make the judge trust the
		// very content it is meant to evaluate.
		intentEvent := isToolJudgeIntentEvent(req.HookEventName)
		verdict = a.inspectMessageContent(ctx, &ToolInspectRequest{Tool: "message", Content: req.Content, Direction: "prompt", Connector: req.ConnectorName})
		if intentEvent {
			// Only a declared prompt field names scope targets: the generic
			// fallback also reads descriptions, tool responses and results, and
			// Hermes and OpenClaw "user" text can come from a remote chat party.
			scopeText := req.PromptField
			if promptMayBeRemoteParty(req.ConnectorName) {
				scopeText = ""
			}
			intentText := req.Content
			if req.ContentFromResultField {
				intentText = ""
			}
			// Hermes says which platform the turn came from: a messaging
			// party's turn is never the task (GAP-1637).
			sender := hookTurnSender(req.ConnectorName, req.Payload)
			if sender == judgeTurnSenderRemote {
				intentText = ""
			}
			a.observeUserTurn(withJudgeTurnSender(ctx, req.ConnectorName, sender), intentText, scopeText, req.CWD, verdict)
			a.observeAlignmentTurn(ctx, req.ConnectorName, intentText, verdict)
		}
	case isResultLikeEvent(req.HookEventName):
		// The tool-result judges get the call this output answers (judge_packet.go):
		// a placeholder tool name or the whole hook envelope is no call.
		var callTool string
		var callArgs json.RawMessage
		if !req.ToolNameIsLabel {
			callTool = req.ToolName
		}
		if !req.ToolArgsAreHookEnvelope && !req.ToolArgsProjectionUncertain {
			callArgs = req.ToolArgs
		}
		resultCtx := withToolResultRemoteParty(withToolResultCall(ctx, callTool, callArgs), req.ConnectorName)
		verdict = a.inspectMessageContent(resultCtx, &ToolInspectRequest{Tool: req.ToolName, Content: req.Content, Direction: "tool_result", Connector: req.ConnectorName})
		// Asset policy still runs on result-shaped events so a
		// PostToolUse referencing an unregistered MCP server gets
		// captured in audit / would-block telemetry. mergeAssetDecision
		// handles the "non-enforceable event" case by downgrading to
		// would-block automatically.
		assetDecisions = a.collectAgentHookAssetDecisions(ctx, req)
	case structuredToolEvent && req.ToolCallUnparsed:
		// A tool call the connector's decoder cannot read is refused, not
		// judged as an empty call (fail closed, GAP-0337). The refusal is a
		// finding like any other block: its rule ID reaches the audit row,
		// the scan findings and the response.
		a.recordParserUncertaintyMetricV8(ctx, req.ConnectorName, 1)
		verdict = &ToolInspectVerdict{
			Action: "block", Severity: "HIGH", Confidence: 1.0,
			Reason:   unparsedToolCallReason(req.ConnectorName),
			Findings: []string{hookToolCallUnparsedRuleID},
			DetailedFindings: []RuleFinding{{
				RuleID: hookToolCallUnparsedRuleID, Title: "tool call in the hook payload could not be read",
				Severity: "HIGH", Confidence: 1.0, Tags: []string{"tool-arguments"},
			}},
		}
		if a.secureClientHookChecksFailOpen(ctx) {
			// Secure Client never fails closed: recorded, not refused.
			verdict.Action, verdict.Reason = "alert", secureClientUnparsedToolCallReason(req.ConnectorName)
		}
	case structuredToolEvent:
		if req.ToolArgsProjectionUncertain {
			a.recordParserUncertaintyMetricV8(ctx, req.ConnectorName, 1)
		}
		enforcementCapable := profile.Capabilities.CanBlock &&
			eventIn(req.HookEventName, profile.Capabilities.BlockEvents)
		verdict = a.inspectAgentHookToolCall(ctx, req, profile, enforcementCapable)
		assetDecisions = a.collectAgentHookAssetDecisions(ctx, req)
	}

	// Inject the cloud-controlled per-inspection redaction directive
	// onto the context so the downstream emit choke points and the OS
	// toast honor it (managed_enterprise only; no-op otherwise).
	// A link walk stopped at its size bound before it met a link is an alert
	// in the tool verdict, never an asset block (foldSkillWalkAlerts).
	verdict, assetDecisions = foldSkillWalkAlerts(verdict, assetDecisions, req.HookEventName)
	ctx = withRedactionDecision(ctx, verdict.RedactionEnabled)
	verdict = a.applyCascadeFinal(ctx, req.ConnectorName, hookCascadeSurface(req.HookEventName), req.HookEventName, req.ToolName, verdict)
	verdict = a.applyAlignmentLane(ctx, req.ConnectorName, req.HookEventName, req.ToolName, req.ToolInvocationID, string(req.ToolArgs), req.CWD, verdict)

	rawAction := hookRawActionForVerdict(verdict)
	rawActionBeforeAssets := rawAction
	effectiveRawAction := normalizeCodexAction(verdict.Action)
	caps := profile.Capabilities
	effectiveMode := mode
	if mode != "action" && a.hookActionMustEnforce(ctx, verdict) {
		effectiveMode = "action"
	}
	action, wouldBlock := mapHookActionForProfile(effectiveRawAction, effectiveMode, req.HookEventName, caps, profile, req.Payload)
	wouldBlock = wouldBlock || (rawAction == "block" && effectiveRawAction != "block")
	if effectiveRawAction == "confirm" {
		action = decisionConfirmWithoutAsk(verdict, action)
	}
	aiDefenseEnforced := verdict.aiDefenseBlock && action == "block"
	severity := verdict.Severity
	reason := verdict.Reason
	findings := verdict.Findings

	// Fold runtime asset-policy verdicts into the hook verdict.
	// mergeAssetDecision handles "this event is not enforceable"
	// by returning advisory-only changes (action stays allow,
	// rawAction promoted to block, wouldBlock=true). For events
	// the connector itself does not declare blockable, we further
	// downgrade through its capability map so we never tell the agent
	// to block on a surface it cannot honor.
	for _, asset := range assetDecisions {
		mergedAction, mergedRawAction, mergedSeverity, mergedReason, mergedFindings, assetWouldBlock := mergeAssetDecision(
			asset.decision, true, asset.targetType, req.HookEventName,
			action, rawAction, severity, reason, findings,
		)
		if mergedAction == "block" {
			capable, capableWouldBlock := mapAssetBlockForProfile(
				effectiveMode, req.HookEventName, caps, profile, req.Payload,
				a.scannerCfg != nil && a.scannerCfg.SecureClientIntegration(),
			)
			if capable != "block" {
				mergedAction = capable
				if capableWouldBlock {
					assetWouldBlock = true
				}
			}
		}
		action = mergedAction
		rawAction = mergedRawAction
		severity = mergedSeverity
		reason = mergedReason
		findings = mergedFindings
		if assetWouldBlock {
			wouldBlock = true
		}
	}

	// The managed OpenCode plugin can refuse an action after the gateway's
	// policy answer when a later plugin may mutate its arguments, or when
	// OpenCode cannot identify an MCP server uniquely. Fold that local
	// refusal into the verdict before the audit and hook_decision are emitted.
	// A missing authority claim is closed: the plugin starts unproven until
	// its config hook has checked the final plugin order.
	if a.scannerCfg != nil && a.scannerCfg.StandaloneEnterprise() &&
		req.ConnectorName == "opencode" && mode == "action" &&
		req.HookEventName == "tool.execute.before" && (action != "block" || rawAction != "block") {
		var localRefusal string
		if status, _ := req.Payload["mcp_identity_status"].(string); status == "ambiguous" {
			localRefusal = "DefenseClaw refused an OpenCode tool with ambiguous MCP server identity."
		} else if authoritative, _ := req.Payload["arguments_authoritative"].(bool); !authoritative {
			localRefusal = "DefenseClaw refused an OpenCode action because later plugin argument mutations are not observable."
		}
		if localRefusal != "" {
			action, rawAction, severity, reason, wouldBlock = "block", "block", "HIGH", localRefusal, false
		}
	}

	// Copilot's native prompt events cannot deny a prompt, but on every
	// profile an action-mode block replaces userPromptTransformed before the
	// model sees it (GAP-1730). Record that completed replacement as the
	// effective block; observe mode and every non-rewrite path keep their
	// mapped outcome. The mode is the enforced one, as for every other event
	// (GAP-1753).
	if copilotBlockedPromptRewrite(req, effectiveMode, rawAction) {
		action, wouldBlock = "block", false
		aiDefenseEnforced = verdict.aiDefenseBlock
	}
	if mode == "action" && rawAction == "block" && action == "allow" && wouldBlock &&
		isPromptLikeEvent(req.HookEventName) && !eventIn(req.HookEventName, profile.Capabilities.BlockEvents) &&
		(req.ConnectorName == "opencode" || req.ConnectorName == "copilot") {
		reason += "; prompt was allowed because this connector cannot block prompt events"
	}

	// Emit per-rule findings before finalization so the eventual notification,
	// audit row, and HTTP response share the same evaluation_id + rule_ids.
	evalCtx := a.emitHookRuleFindings(ctx, req.ConnectorName, req.HookEventName, verdict,
		hookTargetTypeForEvent(req.HookEventName), time.Since(t0))
	// A configured block message overrides the user-facing reason on block
	// verdicts only. The audit row and post-finalization notification keep the
	// original verdict reason, so telemetry retains the "why" while the agent
	// shows the operator's message. Resolved per connector.
	responseReason, responsePolicy := resolveHookBlockReasonForConfig(
		a.decisionConfig(ctx), req.ConnectorName, req.HookEventName, action, reason, evalCtx.RuleIDs,
		sinkPolicyFor(ctx, verdict.RedactionEnabled),
	)
	if action == "alert" {
		if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
			req.alertOnlySQLNotice = hasAlertOnlySQLFinding(findings)
		}
	}
	req.toolResultInjection = isToolResultDirection(req.Direction) && verdictHasPromptInjection(verdict)
	resp := agentHookResponseForProfile(
		profile, req, action, rawAction, severity, responseReason, findings, mode, wouldBlock, caps, responsePolicy,
	)
	resp.HookOutput = copilotBlockedPromptOutput(req, effectiveMode, rawAction, findings, resp.HookOutput)
	// Secure Client keeps the block message as the reason of the hook
	// records (issue #1092).
	if !a.managedAIDOnly() {
		resp.SourceReason = reason
	}
	// Stamp the unified-pipeline correlation keys so the HTTP
	// response, the audit envelope (HookAuditEnvelope.EvaluationID
	// / RuleIDs), and the scan_finding events all join on the same
	// evaluation_id.
	resp.EvaluationID = evalCtx.EvaluationID
	resp.RuleIDs = hookResponseRuleIDs(evalCtx.RuleIDs, rawActionBeforeAssets, assetDecisions)
	resp.RuleNames = hookResponseRuleNames(resp.RuleIDs, evalCtx)
	resp.RedactionEnabled = verdict.RedactionEnabled
	resp.agentInspectSSPResults = verdict.agentInspectSSPResults
	resp.laneVerdict = verdict.laneVerdict
	resp.SuppressNotification = hookNotificationCoveredByAssetPolicy(rawActionBeforeAssets, assetDecisions)
	resp.aiDefenseEnforced = aiDefenseEnforced && resp.Action == "block"
	return resp
}

// hookOversizeUninspectedRuleID is the finding of an oversized call, which
// its bounded review never carries whole (hookexec.OversizeUninspectedField).
const hookOversizeUninspectedRuleID = "HOOK-OVERSIZE-COMMAND-NOT-INSPECTED"

const oversizeUninspectedReason = "oversize, command not inspected: this hook payload is over DefenseClaw's size cap, " +
	"so the gateway could read only part of the call."

// contentCutReason is the reason of content cut at maxInspectContentLen.
const contentCutReason = "content over the 256 KiB inspect cap: only the first 256 KiB were inspected"

// oversizeUninspectedPayload reports a bounded review of an oversized call.
// Every bounded review lacks part of the call (hookexec.OversizeUninspectedField),
// so bounded_prefix_review alone marks it too: a sender that drops the
// marker cannot turn a partial review into an allow in action mode.
func oversizeUninspectedPayload(payload map[string]any) bool {
	return payload[hookexec.OversizeUninspectedField] == true || payload["bounded_prefix_review"] == true
}

// oversizeUninspectedHookResponse answers such a call like an unparsed one,
// in the connector's mode: observe warns and audits, action blocks. A
// would-block finding the gateway made on the bounded review (observe mode)
// stays in the answer and the audit row next to it.
// The caller suppresses Hermes display text for verified Secure Client and
// sandbox routes, which keep their existing response contracts.
func oversizeUninspectedHookResponse(profile connector.HookProfile, req agentHookRequest, mode string, prior agentHookResponse, suppressDisplayText ...bool) agentHookResponse {
	action, wouldBlock := mapHookActionForProfile("block", mode, req.HookEventName, profile.Capabilities, profile, req.Payload)
	findings, ruleIDs := []string{hookOversizeUninspectedRuleID}, []string{hookOversizeUninspectedRuleID}
	if prior.WouldBlock || prior.RawAction == "block" {
		findings = append(findings, prior.Findings...)
		ruleIDs = append(ruleIDs, prior.RuleIDs...)
	}
	resp := agentHookResponseForProfile(profile, req, action, "block", "HIGH", oversizeUninspectedReason,
		findings, mode, wouldBlock, profile.Capabilities)
	resp.RuleIDs = ruleIDs
	if len(suppressDisplayText) > 0 && suppressDisplayText[0] {
		return resp
	}
	return hermesBlockText(req, resp)
}

// hermesWireBlockText changes only the native model-facing field. The
// canonical verdict reason remains the one used by audit and accounting.
func (a *APIServer) hermesWireBlockText(ctx context.Context, connectorName string, req agentHookRequest, resp agentHookResponse) agentHookResponse {
	if sandboxHookForConnector(ctx, connectorName) {
		return resp
	}
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		return resp
	}
	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	return hermesBlockText(req, resp)
}

// hermesBlockText gives every blocked Hermes tool-call answer the same
// model-facing reason, including blocks produced after the main evaluator.
func hermesBlockText(req agentHookRequest, resp agentHookResponse) agentHookResponse {
	if req.ConnectorName != "hermes" || canonicalEvent(req.HookEventName) != "pretoolcall" || resp.Action != "block" {
		return resp
	}
	rule := "policy"
	for _, id := range resp.RuleIDs {
		if agentRuleIDPattern.MatchString(id) {
			rule = id
			break
		}
	}
	if rule == "policy" {
		source := resp.SourceReason
		if source == "" {
			source = resp.Reason
		}
		matched := strings.TrimPrefix(agentMatchedRules(source), "rule ")
		matched = strings.TrimPrefix(matched, "rules ")
		candidate, _, _ := strings.Cut(matched, ",")
		candidate, _, _ = strings.Cut(candidate, ":")
		if agentRuleIDPattern.MatchString(candidate) {
			rule = candidate
		}
	}
	field := "reason"
	if resp.HookOutput["action"] == "block" {
		field = "message"
	}
	message := resp.Reason
	if native, ok := resp.HookOutput[field].(string); ok && native != "" {
		message = native
	}
	if !strings.HasPrefix(message, "DefenseClaw blocked this call: ") {
		message = "DefenseClaw blocked this call: " + rule + ": " + message
	}
	if resp.HookOutput != nil {
		output := make(map[string]interface{}, len(resp.HookOutput)+1)
		for key, value := range resp.HookOutput {
			output[key] = value
		}
		output[field] = message
		resp.HookOutput = output
	}
	return resp
}

// hookToolCallUnparsedRuleID is the finding of a tool call whose hook
// payload the connector's decoder cannot read: DefenseClaw blocks it.
const hookToolCallUnparsedRuleID = "HOOK-TOOL-CALL-UNPARSED"

const (
	unparsedToolCallReasonPrefix = "DefenseClaw could not read the tool call in this "
	unparsedToolCallReasonSuffix = " hook payload, so it cannot show the call is safe and blocks it. " +
		"Update DefenseClaw and the agent if this repeats."
)

// unparsedToolCallReasonConnector is the connector name the reason may hold:
// a registry name from the hook route, never payload text.
var unparsedToolCallReasonConnector = lazyregexp.New(`^[a-z][a-z0-9-]{0,31}$`)

// unparsedToolCallReason is the reason of the hookToolCallUnparsedRuleID
// block for connectorName.
func unparsedToolCallReason(connectorName string) string {
	return unparsedToolCallReasonPrefix + connectorName + unparsedToolCallReasonSuffix
}

// trustedUnparsedToolCallReason reports whether reason is exactly an
// unparsedToolCallReason or oversizeUninspectedReason: gateway text and a
// connector name, nothing from the payload, so the agent is shown it as
// written.
func trustedUnparsedToolCallReason(reason string) bool {
	if reason == oversizeUninspectedReason || reason == copilotObserveUnparsedReason ||
		reason == copilotObserveProtectedUnparsedReason {
		return true
	}
	if secureClientUnparsedReason(strings.TrimPrefix(reason,
		"rule "+unparsedProtectedPatchRuleID+": SSH authorized keys mutation; ")) {
		return true
	}
	name, ok := strings.CutPrefix(reason, unparsedToolCallReasonPrefix)
	if !ok {
		return false
	}
	name, ok = strings.CutSuffix(name, unparsedToolCallReasonSuffix)
	return ok && unparsedToolCallReasonConnector.MatchString(name)
}

// selectWindowsShellDialectReading selects a complete grammar for a native Windows
// shell call. Codex names its shell tool Bash everywhere, but on Windows it
// runs the command in PowerShell, so a command such as
// `Add-Content -Path $HOME\.ssh\authorized_keys -Value k` was parsed as POSIX
// and ran with no finding (GAP-0912), and so was the POSIX-looking
// `echo k >> $HOME\.ssh\authorized_keys` (GAP-1134). A complete PowerShell
// reading therefore decides. The PowerShell model leaves an unqualified
// native program such as curl incomplete, because Windows PowerShell aliases
// it; such a command keeps its inferred grammar, as before GAP-1134, so its
// POSIX reading can still enforce instead of every finding turning into
// detection-only. CMD grammar decides only a command line that is one whole
// cmd /c call with one literal quoted body (soleCMDInvocation): a later
// PowerShell statement, pipeline, redirect or expansion is PowerShell code,
// and reading the whole line as CMD would hide its write. An exact
// cmd /d /c wrapper that PowerShell cannot read may still use CMD grammar.
//
// For a call it places in no dialect it also returns the PowerShell reading it
// made of the call, which the Windows hook readings reuse instead of parsing
// the call again (windowsReadingTwinRequests).
func selectWindowsShellDialectReading(tool, command string, input actionfacts.Input) (actionfacts.Dialect, *windowsHintedReading) {
	dialect, reading, _ := selectWindowsShellDialectPlacement(tool, command, input)
	return dialect, reading
}

// selectWindowsShellDialectPlacement is selectWindowsShellDialectReading that
// also reports when PowerShell placement came solely from PowerShellGrammarOnly
// so callers keep rule proofs and parse-failure alerts from the earlier
// unhinted reading (grammarPlacementTwinRequest, GAP-1986).
func selectWindowsShellDialectPlacement(tool, command string, input actionfacts.Input) (actionfacts.Dialect, *windowsHintedReading, bool) {
	tool = strings.ToLower(strings.TrimSpace(tool))
	if !windowsShellToolName(tool) {
		return "", nil, false
	}
	if command == "" {
		return "", nil, false
	}
	if v2LooksUnmistakablePOSIXOrZsh(command) ||
		(tool == "bash" && v2CommandChangedDirIntoExistingSubdir(command, input.CWD) && !v2LooksNativePowerShellCommand(command) && !v2HasDriveBackslash(command)) ||
		(runtime.GOOS == "windows" && windowsShapedPath(input.ActiveHome) && explicitPOSIXPathForHome(input.CWD, input.ActiveHome) && !v2HasDriveBackslash(command) && !v2LooksNativePowerShellCommand(command) && !soleCMDInvocation(command)) {
		return "", nil, false
	}
	if soleCMDInvocation(command) {
		return actionfacts.DialectCMD, nil, false
	}
	input.DialectHint = actionfacts.DialectPowerShell
	powerShell := actionfacts.Analyze(input)
	powerShellInput := input
	if powerShell.Authoritative() ||
		actionfacts.InferredRawCommandDialect(command) == actionfacts.DialectPowerShell && !powerShellRejectsHereDocument(command, powerShell) {
		return actionfacts.DialectPowerShell, nil, false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(command)), "cmd /d /c ") {
		input.DialectHint = actionfacts.DialectCMD
		if actionfacts.Analyze(input).Authoritative() {
			return actionfacts.DialectCMD, nil, false
		}
	}
	if cappedPowerShellReading(powerShell) {
		return actionfacts.DialectPowerShell, nil, false
	}
	// Straight-line text that only the PowerShell grammar reads (or that
	// assigns a PowerShell variable/member) is PowerShell code even when the
	// legacy model leaves it partial (rel-1-0-10:GAP-2411, GAP-2394).
	if effects.PowerShellGrammarOnly(command) {
		return actionfacts.DialectPowerShell, nil, true
	}
	return "", &windowsHintedReading{input: powerShellInput, facts: powerShell}, false
}

func windowsShellToolName(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "exec_command", "shell_command", "shell", "powershell", "execute_command", "run_command", "terminal",
		"exec", "execute", "run_shell", "run_shell_command", "runshellcommand", "shell_exec", "run_terminal_cmd", "async_shell_command":
		return true
	default:
		return false
	}
}

// powerShellRejectsHereDocument reports a call PowerShell cannot read (its
// reading is invalid) that a POSIX shell reads with a here-document: the <<
// operator is reserved in PowerShell, so only a POSIX shell (Git Bash) runs
// the call, and its text alone (a PowerShell alias such as tee, a Windows
// path operand) does not make it PowerShell code. Read as PowerShell, a
// bare tee FILE <<'EOF' on a Windows host lost the shell-write reading the
// same write with a redirect keeps (rel-1-0-10:GAP-2307).
func powerShellRejectsHereDocument(command string, powerShell actionfacts.Facts) bool {
	if powerShell.Parse.Status != actionfacts.StatusInvalid || !strings.Contains(command, "<<") {
		return false
	}
	file, parsed := shellparse.Parse(command)
	if !parsed {
		if !strings.Contains(command, "<<<") {
			return false
		}
		var err error
		file, err = shellparse.ParseBashErr(command)
		if err != nil || file == nil {
			return false
		}
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if redirect, ok := node.(*syntax.Redirect); ok &&
			(redirect.Op == syntax.Hdoc || redirect.Op == syntax.DashHdoc || redirect.Op == syntax.WordHdoc) {
			found = true
		}
		return !found
	})
	return found
}

// cappedPowerShellReading reports a PowerShell reading that stopped at its
// command cap: PowerShell read the call up to the cap, so the call is
// PowerShell code, judged truncated in that dialect. The selection read only a
// complete reading as PowerShell, so a script of `$o = & git rev-parse HEAD`
// lines (two commands a statement, the cap at about 64 statements) fell to the
// inferred POSIX reading on the Codex Windows hook, where & is a background
// operator, and was judged as POSIX statements no shell runs there, while the
// same text on the PowerShell tool was a PowerShell reading
// (rel-1-0-10:GAP-0590).
func cappedPowerShellReading(facts actionfacts.Facts) bool {
	return facts.Parse.Dialect == actionfacts.DialectPowerShell && facts.Parse.Status == actionfacts.StatusLimitExceeded
}

// agentHookWindowsShellDialect reads only the server-projected shell arguments.
// A payload-supplied dialect field cannot choose the parser grammar.
func agentHookWindowsShellDialect(input actionfacts.Input) actionfacts.Dialect {
	dialect, _ := agentHookWindowsShellDialectReading(input)
	return dialect
}

// agentHookWindowsShellDialectReading is agentHookWindowsShellDialect with the
// PowerShell reading the selection made of a call it placed in no dialect
// (selectWindowsShellDialectReading).
func agentHookWindowsShellDialectReading(input actionfacts.Input) (actionfacts.Dialect, *windowsHintedReading) {
	dialect, reading, _ := agentHookWindowsShellPlacement(input)
	return dialect, reading
}

func agentHookWindowsShellPlacement(input actionfacts.Input) (actionfacts.Dialect, *windowsHintedReading, bool) {
	command, ok := actionfacts.ShellCommandArgument(input.Args)
	if !ok {
		return "", nil, false
	}
	return selectWindowsShellDialectPlacement(input.Tool, command, input)
}

// withWindowsShellDialect gives a structured shell call the Windows hook's
// dialect reading when enabled (a Windows host, outside a sandbox and Secure
// Client): its dialect is inferred from its command, PowerShell when the
// PowerShell reading holds, never POSIX by default. The hook routes,
// /inspect/tool and the LLM proxy's tool-call route all use it, so the same
// PowerShell text is read as PowerShell on every route (rel-1-0-10:GAP-0784).
func withWindowsShellDialect(action *trustedActionRequest, enabled bool) {
	if !enabled {
		return
	}
	if !windowsShellToolName(action.Input.Tool) && !v2IsShellTool(action.Input.Tool) &&
		!trustedBashExecutionTool(action.Input.Tool) && !trustedPowerShellExecutionTool(action.Input.Tool) &&
		!connector.IsShellTool(action.Connector, action.Input.Tool) {
		action.Input.WindowsPowerShellShell = false
		return
	}
	cmdText, _ := trustedBashCommandInput(action.Input)
	if runtime.GOOS == "windows" && windowsShapedPath(action.Input.ActiveHome) &&
		explicitPOSIXPathForHome(action.Input.CWD, action.Input.ActiveHome) &&
		!v2HasDriveBackslash(cmdText) && !v2LooksNativePowerShellCommand(cmdText) && !soleCMDInvocation(cmdText) {
		action.Input.WindowsPowerShellShell = false
		return
	}
	if v2LooksUnmistakablePOSIXOrZsh(cmdText) {
		action.Input.WindowsPowerShellShell = false
		action.windowsDialectReadings = true
		return
	}
	action.Input.WindowsPowerShellShell = action.Input.WindowsPowerShellShell ||
		windowsToolRunsPowerShell(action.Connector, action.Input.Tool)
	action.Input.DialectHint, action.windowsPowerShellReading, action.grammarPlacementTwin = agentHookWindowsShellPlacement(action.Input)
	action.windowsShellDialect, action.windowsDialectReadings = true, true
}

// The tool and connector are gateway-projected, never supplied by command text.
// Claude Code's Bash tool runs Git Bash on Windows; Codex and OpenClaw shell
// tools run PowerShell there even when their names say Bash or exec.
func windowsToolRunsPowerShell(connectorName, tool string) bool {
	if !windowsShellToolName(tool) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(connectorName)) {
	case "claudecode":
		return strings.EqualFold(strings.TrimSpace(tool), "powershell")
	case "codex", "openclaw":
		return true
	default:
		return false
	}
}

// inspectAgentHookToolCall judges one structured tool call as the trusted
// action it performs: the connector's tool and argument projections, the
// working directory, the Windows shell dialect, the strict and managed tiers,
// and the rule packs, protected targets and effects behind
// inspectTrustedToolPolicyCtx. enforcementCapable says whether the surface
// that carried the call can refuse it. The ACP route judges the tool calls
// an ACP frame performs through it as well (acpFrameToolCall), so one action
// gets one verdict whichever surface carries it (rel-1-0-10:GAP-0176).
func (a *APIServer) inspectAgentHookToolCall(
	ctx context.Context, req agentHookRequest, profile connector.HookProfile, enforcementCapable bool,
) *ToolInspectVerdict {
	fallbackTool := agentHookTrustedActionTool(
		req.ConnectorName, req.ToolName, runtime.GOOS,
	)
	if req.ConnectorName == "copilot" && (req.HookSurface == connector.CopilotHookSurfaceVSCodeLocal ||
		copilotargs.LocalTool(req.ToolName)) {
		fallbackTool = copilotargs.LocalActionTool(req.ToolName)
	}
	actionTool, resourceIdentity := trustedToolActionFromContext(
		ctx, req.ConnectorName, req.ToolName, fallbackTool,
	)
	toolRequest := &ToolInspectRequest{
		Tool:                    req.ToolName,
		Args:                    req.ToolArgs,
		Direction:               "tool_call",
		Connector:               req.ConnectorName,
		MCPServerName:           payloadString(req.Payload, "mcp_server_name"),
		callerCWD:               req.CWD,
		toolUseID:               reportedToolInvocationID(req),
		toolArgsAreHookEnvelope: req.ToolArgsAreHookEnvelope,
		aidToolCallDeclared:     connector.HookProfileCarriesAIDToolCall(profile),
		toolNameIsLabel:         req.ToolNameIsLabel,
		hookEvent:               req.HookEventName,
	}
	trustedArgs, toolCWD := agentHookTrustedActionArgs(req.ConnectorName, req.ToolName, req.ToolArgs)
	shellProjectedArgs := trustedArgs
	if strings.EqualFold(strings.TrimSpace(req.ConnectorName), "cursor") {
		// beforeShellExecution names no tool: its payload is the shell
		// command (see connector.CursorTrustedShellArgs).
		if args, dir, ok := connector.CursorTrustedShellArgs(req.HookEventName, req.ToolArgs); ok {
			actionTool, trustedArgs, toolCWD = "shell", args, dir
		} else if args, ok := connector.CursorTrustedReadArgs(req.HookEventName, req.ToolArgs); ok {
			// beforeReadFile names no tool either: its payload names the
			// file read (rel-1-0-10:GAP-0781).
			actionTool, trustedArgs = "Read", args
		}
	}
	var hermesWriteViews []connector.HermesWriteView
	if strings.EqualFold(strings.TrimSpace(req.ConnectorName), "hermes") && actionTool == fallbackTool {
		// Hermes' native file writes (patch in both modes, write_file)
		// are judged as one reviewed single-target write per file they
		// change: the first here, the others with it
		// (inspectHermesWriteToolPolicyCtx, GAP-0667).
		if views, ok := connector.HermesTrustedWriteViews(req.ToolName, req.ToolArgs); ok {
			actionTool, trustedArgs, hermesWriteViews = views[0].Tool, views[0].Args, views
		}
	}
	hermesV4APatch := false
	if strings.EqualFold(req.ConnectorName, "hermes") && req.ToolName == "patch" && len(hermesWriteViews) > 0 {
		var mode struct {
			Mode string `json:"mode"`
		}
		hermesV4APatch = json.Unmarshal(req.ToolArgs, &mode) == nil && mode.Mode == "patch"
	}
	if strings.EqualFold(strings.TrimSpace(req.ConnectorName), "kiro") && actionTool == fallbackTool {
		// Kiro native file writes (fs_write in the kiro-cli and IDE
		// shapes, fs_append, str_replace) are judged as the reviewed
		// write_file and edit contracts (GAP-0688).
		if tool, args, ok := connector.KiroTrustedWriteArgs(req.ToolName, req.ToolArgs); ok {
			actionTool, trustedArgs = tool, args
		}
	}
	if actionTool == fallbackTool {
		actionTool, trustedArgs = agentHookNativeFileView(actionTool, trustedArgs)
	}
	// A sandbox shell call is also judged on its command alone when its
	// other arguments leave the parse partial.
	command, commandTool := sandboxShellCommand(ctx, req.ConnectorName, req.HookEventName, req.ToolName, actionTool, req.ToolArgs)
	actionInput := actionfacts.Input{
		Tool:                     actionTool,
		Args:                     trustedArgs,
		CWD:                      agentHookTrustedActionCWDReported(ctx, req.ConnectorName, req.CWD, req.ReportedCWD, toolCWD),
		ActiveHome:               hookActiveHome(ctx),
		WindowsHookHost:          windowsHookHost() && !isSandboxHookRequest(ctx),
		CurrentWindowsDrive:      reportedWindowsDrive(req.ReportedCWD),
		ToolResourceIdentity:     resourceIdentity,
		CredentialLineageHMACKey: activeToolValueLineageProcessKey.material,
	}
	dialectHint := a.agentHookWindowsDialectHint(ctx)
	actionInput.WindowsPowerShellShell = dialectHint && windowsToolRunsPowerShell(req.ConnectorName, req.ToolName)
	hookTier, hookTiers := configTierTable(a.decisionConfig(ctx), req.ConnectorName)
	var conflictSource *conflictingToolArgumentSource
	if bytes.Equal(trustedArgs, shellProjectedArgs) {
		// The conflicting-keys check reads the arguments as the call
		// carried them and projects each candidate as above (GAP-0678).
		conflictSource = agentHookConflictSource(ctx, req, actionInput, dialectHint)
	}
	guestCWD := sandboxHookGuestCWD(ctx, req.ReportedCWD, toolCWD)
	action := trustedActionRequest{
		Input:                   actionInput,
		LegacyText:              string(req.ToolArgs),
		conflictSource:          conflictSource,
		Connector:               req.ConnectorName,
		ActionMode:              sandboxHookMode(ctx, req.ConnectorName, a.agentHookMode(ctx, req.ConnectorName)) == "action",
		PromptCanBlock:          hookProfilePromptCanBlock(profile),
		PinnedOpenCodePatch:     pinnedOpenCodePatchProfile(profile),
		sessionID:               req.SessionID,
		CopilotSharedLocalFile:  copilotSharedLocalFileCall(ctx, req),
		EnforcementCapable:      enforcementCapable,
		StrictPolicy:            a.strictPolicyTierForHook(ctx, req.ConnectorName),
		PolicyTier:              hookTier,
		Tiers:                   hookTiers,
		ManagedInstall:          a.managedInstallForHook(ctx),
		ManagedHookOverflowHold: managedWindowsHookOverflowHold(ctx, a.scannerCfg, req.ConnectorName, runtime.GOOS),
		ResolvedWriteTargets:    resolvedWritesFromContext(ctx),
		ShellStartup:            shellStartupFromContext(ctx),
		patchTarget:             hermesV4APatch,
		strictPatchLinks:        hermesV4APatch && a.strictPolicyTierForHook(ctx, req.ConnectorName),
		SandboxGuestCWD:         guestCWD,
		guestToolCWDUnresolved:  isSandboxHookRequest(ctx) && filepath.IsAbs(req.ReportedCWD) && strings.TrimSpace(toolCWD) != "" && guestCWD == "",
		record:                  toolChainRecorder(ctx, req.ConnectorName, req.toolChain),
	}
	withWindowsShellDialect(&action, dialectHint)
	action.posixReadingTwin = dialectHint && agentHookShellToolNamesNoShell(req.ConnectorName, actionTool)
	return a.inspectHermesWriteToolPolicyCtx(ctx, toolRequest, action, command, commandTool, hermesWriteViews)
}

// agentHookShellToolNamesNoShell reports a shell tool whose name says
// nothing of the shell that runs its command: agy's run_command (also as
// send_command_input). On a Windows host its command gets the Windows
// dialect reading (GAP-0784) and also the POSIX one it had before, as the
// proxy judges a model reply's call (rel-1-0-10:GAP-0850). A tool that names
// its shell (Bash for Git Bash, powershell, execute_pwsh) keeps one reading:
// a call read as the other shell gains findings the shell that runs it never
// has (windowsReadingTwinRequests).
func agentHookShellToolNamesNoShell(connectorName, actionTool string) bool {
	return strings.EqualFold(strings.TrimSpace(connectorName), "antigravity") &&
		strings.EqualFold(strings.TrimSpace(actionTool), "run_command")
}

// This range is the reviewed V2 patch contract. A missing or newer version
// keeps the conservative all-candidate reading because its tool schema is
// unpinned. The version comes from the hook contract, not tool arguments.
func pinnedOpenCodePatchProfile(profile connector.HookProfile) bool {
	if profile.ContractID != "opencode-hooks-v2" {
		return false
	}
	version := profile.NormalizedAgentVersion
	return strings.HasPrefix(version, "2.0.") || strings.HasPrefix(version, "2.1.") ||
		strings.HasPrefix(version, "2.2.")
}

// agentHookTrustedActionTool preserves the official connector tool label for
// policy and telemetry while selecting the parser used for trusted action
// facts. OpenCode V2's native patch tool uses the reviewed apply_patch envelope.
// Copilot calls its Windows shell surface "powershell" even for ordinary native
// executables such as az.cmd; its generic shell label lets dialect inference
// recognize exact PowerShell/CMD syntax and bare native commands. Both mappings
// belong at this server-owned boundary, without trusting a payload-supplied
// dialect hint or changing the recorded tool identity.
func agentHookTrustedActionTool(connectorName, toolName, platformName string) string {
	// The hook client describes the call under the same name (GAP-0073).
	if mapped := hookpaths.ConnectorActionTool(connectorName, toolName); mapped != toolName {
		return mapped
	}
	if strings.EqualFold(strings.TrimSpace(platformName), "windows") {
		connectorName = strings.TrimSpace(connectorName)
		toolName = strings.TrimSpace(toolName)
		if strings.EqualFold(connectorName, "copilot") &&
			strings.EqualFold(toolName, "powershell") {
			return "shell"
		}
	}
	// Kiro names its shell tool execute_bash (kiro.dev/docs/hooks/types:
	// built-ins are fs_read, fs_write, execute_bash, use_aws, and "shell" is
	// a documented alias). ActionFacts recognizes bash / powershell / shell
	// and the generic execution names, so an unmapped execute_bash parsed to
	// no command facts at all: every command rule stayed an unproven
	// candidate and a CRITICAL finding still returned raw_action=allow on
	// every platform. This is a name alias, not a capability grant -- the
	// argument schema is the same {"command": "..."} shell shape. On
	// Windows the kiro-cli --v3 engine (2.35.1) names the same tool
	// execute_pwsh and runs its command in PowerShell; unmapped, the call
	// had no command facts and a command-fact block rule was detection-only
	// (rel-1-0-6:GAP-0589). As shell, the Windows dialect selection reads
	// it as PowerShell when that reading is complete, as for Copilot's
	// powershell tool.
	if strings.EqualFold(strings.TrimSpace(connectorName), "kiro") {
		switch strings.ToLower(strings.TrimSpace(toolName)) {
		case "execute_bash", "execute_pwsh":
			return "shell"
		}
	}
	// Text sent to a running process is judged as shell input (see
	// agentHookTrustedActionArgs): Hermes' process tool (write, submit) as a
	// shell command, agy's send_command_input as run_command input
	// (hookpaths.ConnectorActionTool, above).
	if strings.EqualFold(strings.TrimSpace(connectorName), "hermes") &&
		strings.EqualFold(strings.TrimSpace(toolName), "process") {
		return "shell"
	}
	return toolName
}

// agentHookTrustedActionArgs selects the arguments the trusted-action parser
// sees. agy's run_command reports execution controls and model labels next
// to the command; connector.AntigravityTrustedShellArgs projects them onto
// the plain shell shape when that is exact (as
// connector.AmpBashTrustedShellArgs does for Amp's Bash "cmd"), and
// connector.TrustedShellArgs takes the working directory and control
// arguments out of the other harnesses' shell tools. Text a tool sends to a
// running process (agy send_command_input, Hermes
// process write and submit) is projected the same way, so it is judged as
// shell input rather than not at all. The recorded ToolArgs never change.
//
// cwd is the directory the tool call names for its command (agy's Cwd, and
// the working-directory argument of the shell tools that have one, also
// when the projection refuses the call: connector.ShellCommandCWD), or "".
// It is the command's working directory, so the caller uses it in place of
// the session's; left in the arguments, any directory other than the
// workspace conflicted with the request's working directory and the parse
// was ambiguous.
func agentHookTrustedActionArgs(connectorName, toolName string, args json.RawMessage) (projected json.RawMessage, cwd string) {
	switch strings.ToLower(strings.TrimSpace(connectorName)) {
	case "antigravity":
		if out, dir, ok := connector.AntigravityTrustedShellArgs(toolName, args); ok {
			return out, dir
		}
	case "hermes":
		if out, ok := connector.HermesTrustedShellArgs(toolName, args); ok {
			return out, ""
		}
	case "amp":
		if out, dir, ok := connector.AmpBashTrustedShellArgs(toolName, args); ok {
			return out, dir
		}
	case "copilot":
		// The Copilot CLI edit and create tools carry a display-only
		// description or file mode beside their reviewed fields; judged
		// with it, the call stayed partial and named no target for the
		// path rules and the hook's write evidence.
		if out, ok := copilotargs.WriteArgsWithoutMetadata(copilotargs.LocalActionTool(toolName), args); ok {
			return out, ""
		}
	}
	if out, dir, ok := connector.TrustedShellArgs(connectorName, toolName, args); ok {
		return out, dir
	}
	// A shell call whose projection was refused (an extra or mistyped
	// argument) still runs its command in the directory it names; judged
	// in the session's, the command alone could miss a rule (GAP-0694).
	return args, connector.ShellCommandCWD(connectorName, toolName, args)
}

// agentHookNativeFileView is a native file write, edit or read tool call as
// the Claude Code Write, Edit or Read it performs
// (connector.NativeFileToolView), so it gets the same file facts, protected
// paths and content scan on every route; any other call is unchanged.
func agentHookNativeFileView(tool string, args json.RawMessage) (string, json.RawMessage) {
	if view, projected, ok := connector.NativeFileToolView(tool, args); ok {
		return view, projected
	}
	return tool, args
}

// agentHookWindowsDialectHint reports whether a structured tool call's
// shell dialect is inferred from its command (agentHookWindowsShellDialect):
// on a Windows host, outside a sandbox and Secure Client.
func (a *APIServer) agentHookWindowsDialectHint(ctx context.Context) bool {
	if !windowsHookHost() || isSandboxHookRequest(ctx) {
		return false
	}
	cfg := a.decisionConfig(ctx)
	return cfg == nil || !cfg.SecureClientIntegration()
}

// windowsHookHost reports whether the gateway runs on a Windows host. It is a
// variable so that a test can judge a call as the Windows hook does on any OS.
var windowsHookHost = func() bool { return runtime.GOOS == "windows" }

func managedWindowsHookOverflowHold(ctx context.Context, cfg *config.Config, connector, goos string) bool {
	return goos == "windows" && cfg != nil && cfg.StandaloneEnterprise() &&
		!cfg.SecureClientIntegration() && !isSandboxHookRequest(ctx) &&
		authenticatedHookConnector(ctx) == canonicalConnectorRulePackKey(connector)
}

// agentHookConflictSource is a structured tool call's arguments as the call
// carried them (req.ToolArgs), and how a candidate of them is projected as
// base was: agentHookTrustedActionArgs, its working directory, and the
// shell dialect when dialectHint is set.
func agentHookConflictSource(
	ctx context.Context,
	req agentHookRequest,
	base actionfacts.Input,
	dialectHint bool,
) *conflictingToolArgumentSource {
	return &conflictingToolArgumentSource{
		raw: req.ToolArgs,
		project: func(raw json.RawMessage) actionfacts.Input {
			candidate := base
			args, toolCWD := agentHookTrustedActionArgs(req.ConnectorName, req.ToolName, raw)
			candidate.Args = args
			candidate.CWD = agentHookTrustedActionCWDReported(ctx, req.ConnectorName, req.CWD, req.ReportedCWD, toolCWD)
			if dialectHint {
				candidate.DialectHint = agentHookWindowsShellDialect(candidate)
			}
			return candidate
		},
	}
}

// agentHookTrustedActionCWDReported is the working directory of a structured
// tool call: the one the call names, mapped like the request cwd
// (host-sanitized, or to the host directory a sandbox path is mounted from,
// "" when it has none), else the request cwd. A relative directory is
// resolved against the session cwd first; one the gateway cannot place ("~"
// or no session directory) is none. reportedCWD is the directory the hook
// payload reported (before the gateway resolved it), for a managed peer whose
// directory the service account cannot resolve.
func agentHookTrustedActionCWDReported(ctx context.Context, connectorName, requestCWD, reportedCWD, toolCWD string) string {
	toolCWD = agentCleanedToolCWD(ctx, connectorName, requestCWD, reportedCWD, toolCWD)
	if toolCWD == "" && requestCWD != "" {
		return requestCWD
	}
	if toolCWD != "" {
		if cwd := agentHookToolCWD(ctx, requestCWD, toolCWD); cwd != "" {
			return cwd
		}
	}
	base := requestCWD
	if base == "" {
		base = reportedCWD
	}
	return managedPeerLexicalCWD(ctx, base, toolCWD)
}

// agentCleanedToolCWD is the directory a tool call starts in when its agent
// cleans the directory it was given as text before it starts the process:
// Codex exec_command resolves workdir "lnk/.." to the folder that holds lnk,
// whatever lnk is (observed on Codex 0.159, GAP-0903 review 1). The call is
// then placed there, not in the folder the file system reaches through lnk;
// a directory whose agent hands it to the system unchanged keeps its spelling
// and is read by the file system (agentHookToolCWD). A directory the text
// join cannot place (no absolute base, or a base that itself has a parent
// step) is returned as given.
func agentCleanedToolCWD(ctx context.Context, connectorName, requestCWD, reportedCWD, toolCWD string) string {
	if !hookpaths.WorkdirCleanedByAgent(connectorName) || toolCWD == "" || strings.HasPrefix(toolCWD, "~") {
		return toolCWD
	}
	if _, sandboxed := sandboxHookView(ctx); sandboxed {
		return toolCWD
	}
	base := requestCWD
	if base == "" {
		base = reportedCWD
	}
	if !filepath.IsAbs(toolCWD) && (!filepath.IsAbs(base) || hasParentElement(base)) {
		return toolCWD
	}
	return hookpaths.CleanedDirectory(base, toolCWD)
}

// managedPeerLexicalCWD is the directory a managed hook peer's tool call
// names, kept lexically when the gateway service cannot resolve it: the
// service account has no access to the enrolled user's home, so
// sanitizeHookCWD returned "" for every directory there and a command's
// relative operands (cat id_rsa with Cwd ~/.ssh, cat ../.ssh/id_rsa from
// the project) were judged without a directory. The per-user gateway and
// the managed Claude Code route judged the same reads as the key file
// (rel-1-0-2:GAP-0694, managed Antigravity parity). Only a clean absolute
// directory that is the peer's verified home or inside it is kept, as
// serviceAccountCallerCWD does on Windows; the directory only ever adds a
// verdict (relative operands are resolved against it).
func managedPeerLexicalCWD(ctx context.Context, requestCWD, toolCWD string) string {
	peer, ok := managedHookPeerFromContext(ctx)
	if !ok || peer.Home == "" || isSandboxHookRequest(ctx) {
		return ""
	}
	dir := strings.TrimSpace(toolCWD)
	if strings.HasPrefix(dir, "~") {
		return ""
	}
	if dir == "" {
		dir = strings.TrimSpace(requestCWD)
	}
	// The gateway cannot follow links in the home, so a directory with a
	// parent step (project/lnk/.. is the folder lnk points out of) is not
	// placed here: the hook client resolved it as the user and keyed its
	// evidence there (hookpaths.CWDKey).
	if hasParentElement(dir) {
		return ""
	}
	if toolCWD = strings.TrimSpace(toolCWD); toolCWD != "" && !filepath.IsAbs(dir) {
		base := strings.TrimSpace(requestCWD)
		if base == "" || !filepath.IsAbs(base) || hasParentElement(base) {
			return ""
		}
		dir = filepath.Join(base, dir)
	}
	if !filepath.IsAbs(dir) || strings.HasPrefix(dir, "~") {
		return ""
	}
	dir = filepath.Clean(dir)
	if dir != filepath.Clean(peer.Home) && !insideHome(peer.Home, dir) {
		return ""
	}
	return dir
}

func agentHookToolCWD(ctx context.Context, requestCWD, toolCWD string) string {
	if strings.HasPrefix(toolCWD, "~") {
		return ""
	}
	if !filepath.IsAbs(toolCWD) && !path.IsAbs(toolCWD) {
		if requestCWD == "" {
			return ""
		}
		if view, ok := sandboxHookView(ctx); ok {
			// requestCWD is already mapped to the host: join in the
			// sandbox's namespace and map the result like any other.
			sandboxCWD, mapped := view.SandboxPath(requestCWD)
			if !mapped {
				return ""
			}
			return hookCWDForContext(ctx, path.Join(sandboxCWD, toolCWD))
		}
		toolCWD = hookpaths.JoinDirectoryText(requestCWD, toolCWD)
	}
	return hookCWDForContext(ctx, toolCWD)
}

// collectAgentHookAssetDecisions runs the runtime asset-policy
// evaluators (MCP + skill) for a hook-only-connector event and
// returns the matched blocking verdicts. Non-blocking matches and
// non-matches return as zero entries; the caller folds the results
// into the hook decision via mergeAssetDecision.
//
// The MCP and skill probes are derived from the same payload —
// req.Payload, req.ToolName, req.ToolArgs — that the upstream event
// log already covers, so no additional information leaves the
// process. tool_input is derived from ToolArgs lazily because the
// asset probes need a typed map view (ServerName / Command / args)
// that the raw json.RawMessage does not provide directly.
func (a *APIServer) collectAgentHookAssetDecisions(ctx context.Context, req agentHookRequest) []runtimeAssetDecision {
	var out []runtimeAssetDecision
	if decision, matched := a.agentHookMCPAssetDecision(ctx, req); matched {
		out = append(out, runtimeAssetDecision{targetType: "mcp", decision: decision})
	}
	if decision, matched := a.agentHookSkillAssetDecision(ctx, req); matched {
		out = append(out, runtimeAssetDecision{targetType: "skill", decision: decision})
	}
	return out
}

func (a *APIServer) agentHookMCPAssetDecision(ctx context.Context, req agentHookRequest) (config.AssetPolicyDecision, bool) {
	toolInput := decodeAgentHookToolInput(req.ToolArgs)
	if strings.EqualFold(req.ConnectorName, "cursor") && canonicalEvent(req.HookEventName) == "beforemcpexecution" {
		probe := cursorMCPProbeFromPayload(req.Payload, req.ToolName)
		probe.SessionID = req.SessionID
		return a.evaluateRuntimeMCPAssetPolicy(ctx, req.ConnectorName, req.HookEventName, probe)
	}
	probe := mcpProbeFromFields(payloadString(req.Payload, "mcp_server_name"), req.ToolName, toolInput)
	probe.WorkspaceDir = req.CWD
	probe.SessionID = req.SessionID
	// Kiro's servers on a managed Windows gateway are known only from the
	// record the hook enumerator publishes: they are read again before a
	// call about to run is decided, and a changed one waits for its own
	// scan, as for Claude Code, never decided on the definition admitted
	// before (GAP-0216). A refresh that fails refuses the call.
	published := mcpasuser.PublishedConnector(req.ConnectorName) && agentHookMCPFromEnrolledSpool(a.liveConfig())
	if published {
		if decision, refused := a.mcpDefinitionRefreshDecision(ctx, req.ConnectorName, req.HookEventName, probe); refused {
			return decision, true
		}
	}
	if decision, refused := a.mcpStateUnreadableDecision(ctx, req.ConnectorName, req.HookEventName, probe); refused {
		return decision, true
	}
	if published {
		return a.mcpAdmissionAndAssetDecision(ctx, req.ConnectorName, req.HookEventName, probe)
	}
	return a.evaluateRuntimeMCPAssetPolicy(ctx, req.ConnectorName, req.HookEventName, probe)
}

// agentHookMCPFromEnrolledSpool reports a gateway that knows its enrolled
// users' MCP servers only from the hook enumerator's records
// (watcherUsesEnrolledUserDirs); tests replace it.
var agentHookMCPFromEnrolledSpool = watcherUsesEnrolledUserDirs

func (a *APIServer) agentHookSkillAssetDecision(ctx context.Context, req agentHookRequest) (config.AssetPolicyDecision, bool) {
	toolInput := decodeAgentHookToolInput(req.ToolArgs)
	probe := skillProbeFromFields(req.ToolName, toolInput, req.Payload)
	// Secure Client keeps main's probe (issue #1092): the connector's own
	// skill loader and a read of a denied skill's folder are matched only on
	// standalone and per-user gateways.
	if cfg := a.liveConfig(); !probe.Matched && cfg != nil && !cfg.SecureClientIntegration() {
		if probe = nativeSkillToolProbe(req.ConnectorName, req.ToolName, toolInput); !probe.Matched {
			// Cursor, Kiro and the others read a skill as a file: refuse
			// a tool call that reaches into a denied skill's folder, as
			// for Claude Code and Codex (GAP-0569, GAP-1234).
			return a.skillFolderAccessDecision(ctx, req.ConnectorName, req.HookEventName, req.CWD, req.ToolName, toolInput)
		}
	}
	return a.evaluateRuntimeSkillAssetPolicy(ctx, req.ConnectorName, req.HookEventName, probe)
}

// decodeAgentHookToolInput decodes ToolArgs into a generic map so
// the asset-policy probe helpers can pull command / arguments /
// nested fields. Returns nil on malformed JSON; callers tolerate
// a nil map (the probe falls back to tool-name / payload heuristics).
func decodeAgentHookToolInput(raw json.RawMessage) map[string]interface{} {
	if len(raw) == 0 {
		return nil
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// dispatchAgentHookNotification mirrors dispatchClaudeCodeHookNotification
// / dispatchCodexHookNotification but for the five generic hook-only
// connectors. Routing contract:
//
//   - action=="block"                              → OnBlock        (enforced)
//   - rawAction=="block" + (wouldBlock||!block)    → OnWouldBlock   (observe-block)
//   - action=="confirm"                            → OnApprovalPending (real native ask)
//   - rawAction=="confirm" && action!="confirm"    → OnWouldBlock(WouldAsk=true)
//
// The last case is the "would have asked but did not" bucket and
// covers two concrete scenarios:
//
//   - observe mode for any connector — mapHookAction returns
//     ("allow", false) so the response carries permission=allow and
//     no chat ask is issued.
//   - cursor beforeReadFile (and any other event missing from
//     caps.AskEvents) — confirm gets demoted to alert so, again, no
//     chat ask is issued.
//
// Both belong in the would-block category, NOT in OnApprovalPending,
// because OnApprovalPending implies "the user has a chat reply box
// open right now". By collapsing them onto OnWouldBlock with
// WouldAsk=true, a single `notifications.block_would_block: false`
// switch silences every observe-mode hook notification (would-block
// and would-ask alike) — which is the right knob for users running
// connectors in pure observe mode and wanting a quiet desktop.
//
// Reason is run through redaction.ForSinkReason before display so a
// regex-match verdict carrying echoed user content (PII / secrets)
// does not land verbatim on the OS toast. Connector is taken from
// req.ConnectorName so the subtitle reads e.g. "DefenseClaw hermes
// PreToolUse" — operators paging through toasts can attribute each
// one to a specific framework without opening the audit log.
func (a *APIServer) dispatchAgentHookNotification(ctx context.Context, req agentHookRequest, action, rawAction, severity, reason string, wouldBlock bool, evalCtx hookEvaluationContext, policy ...redaction.SinkPolicy) {
	if action == "block" {
		a.dispatchHookBlockWebhook(ctx, req.ConnectorName, req.ToolName, req.HookEventName, severity, reason, evalCtx.RuleIDs)
	}
	if a == nil || a.notifier == nil {
		return
	}
	target := strings.TrimSpace(req.ToolName)
	if target == "" {
		target = req.HookEventName
	}
	// Honor the cloud-controlled per-inspection redaction policy
	// (all-sinks scope, managed_enterprise only) when a caller passes
	// one; otherwise keep compatibility redaction while allowing exact
	// compiled-in rule metadata through for operator triage.
	safeReason := notificationDisplayReason(reason, notificationSinkPolicy(policy))
	base := notifier.BlockEvent{
		Source:       notifier.SourceHook,
		Target:       target,
		Reason:       safeReason,
		Severity:     severity,
		Connector:    req.ConnectorName,
		Event:        req.HookEventName,
		EvaluationID: evalCtx.EvaluationID,
		RuleIDs:      evalCtx.RuleIDs,
	}
	switch {
	case action == "block":
		a.notifier.OnBlock(base)
	case rawAction == "block" && (wouldBlock || action != "block"):
		a.notifier.OnWouldBlock(base)
	case action == "confirm":
		// Native chat-side ask actually issued — only path that
		// belongs in the approvals category.
		a.notifier.OnApprovalPending(notifier.ApprovalEvent{
			Subject:      fmt.Sprintf("%s (%s)", target, req.HookEventName),
			Reason:       safeReason,
			Severity:     severity,
			Source:       notifier.SourceHook,
			Connector:    req.ConnectorName,
			Event:        req.HookEventName,
			EvaluationID: evalCtx.EvaluationID,
			RuleIDs:      evalCtx.RuleIDs,
		})
	case rawAction == "confirm":
		// Verdict was confirm but the user will not see a chat ask
		// (observe mode, or event not in caps.AskEvents). Route
		// through the would-block category so a single
		// block_would_block=false silences all observe-mode noise.
		evt := base
		evt.WouldAsk = true
		a.notifier.OnWouldBlock(evt)
	}
}

// agentHookEnabled reports whether connector name's hook requests are
// evaluated. It reads the live generation's configuration, as the decision
// does: a connector a hot reload added (or disabled) is evaluated (or not)
// from that reload on. With the start-time configuration a connector added
// by `enterprise ... ensure` was answered allow without a scan until the
// gateway restarted, so a CRITICAL tool call matched no rule (GAP-0968).
// Secure Client keeps the start-time configuration (issue #1092).
func (a *APIServer) agentHookEnabled(ctx context.Context, name string) bool {
	cfg := a.hookEnablementConfig(ctx)
	if cfg == nil {
		return false
	}
	// Per-connector explicit disable wins over every enable signal below:
	// `guardrail disable --connector <name>` yields allow-without-scan even
	// though the connector stays in guardrail.connectors (policy retained
	// for re-enable). Defense-in-depth alongside the boot-loop teardown.
	// EffectiveEnabled defaults to true ⇒ no-op for single-connector
	// installs and any connector never explicitly disabled.
	if cfg.ConnectorDisabled(name) {
		return false
	}
	if cfg.ConnectorHookConfig(name).Enabled {
		return true
	}
	// The agent-gateway route exists only while connectors.agent_gateway is
	// on (agent_gateway_hook.go); every call that reaches it is evaluated.
	if name == connector.AgentGatewayConnectorName && cfg.Connectors.AgentGateway.Enabled && !cfg.SecureClientIntegration() {
		return true
	}
	if a.health != nil && a.health.HasConnectorSource(name, "automatic") && cfg.ApplicationProtection.EffectiveEnabled(name) {
		return true
	}
	// Multi-connector: every member of guardrail.connectors is active
	// and opted into evaluation. Without this, a secondary connector
	// (not the singular guardrail.connector primary, and with no
	// explicit connector_hooks flag) would fall through to allow-
	// without-scan. No-op for single-connector installs (empty map).
	if cfg.Guardrail.HasConnector(name) {
		return true
	}
	return cfg.Guardrail.NamesConnector(name)
}

// hookEnablementConfig is the configuration agentHookEnabled reads: the
// request's pinned generation, else the live one, else a.scannerCfg. Secure
// Client keeps a.scannerCfg.
func (a *APIServer) hookEnablementConfig(ctx context.Context) *config.Config {
	if a == nil {
		return nil
	}
	if a.scannerCfg == nil || a.scannerCfg.SecureClientIntegration() {
		return a.scannerCfg
	}
	if g := a.decisionGeneration(ctx); g != nil && g.Config != nil {
		return g.Config
	}
	return a.scannerCfg
}

// agentHookMode returns the hook mode for a request: the request's guardrail
// profile, when one applies, else the start-time configuration.
func (a *APIServer) agentHookMode(ctx context.Context, name string) string {
	if a == nil {
		return "observe"
	}
	return a.decisionConfig(ctx).HookModeForConnector(name)
}

// isRelayedSandboxRequest reports whether ctx is a sandbox call the managed
// gateway took over its hook socket from the sandbox owner's daemon and
// rebuilt from a live registration of the kernel-verified caller
// (sandbox_relay.go). Only the relay handler marks a request so, and only
// with the relay-verified registration of the request's peer
// (isRelayVerifiedSandboxRequest, the marker profileRequestSubject reads); a
// sandbox call to a local ingress and every host call are not relayed.
func isRelayedSandboxRequest(ctx context.Context) bool {
	return isSandboxHookRequest(ctx) && sandboxRelayStateFrom(ctx) != nil && isRelayVerifiedSandboxRequest(ctx)
}

// Hook ingress surfaces: where a hook request entered the gateway. The
// listener that authenticated a request decides it (hookIngressSurface);
// nothing the request carries does.
const (
	// hookIngressHost: the gateway's API or the managed hook socket.
	hookIngressHost = "host"
	// hookIngressOpenShell: an OpenShell sandbox ingress (binding token),
	// or the managed relay of one.
	hookIngressOpenShell = "openshell"
	// hookIngressSubstrate: the Agent Substrate actor listener, for a
	// request whose actor token the gateway verified (substrateActor).
	hookIngressSubstrate = "substrate"
)

// substrateActor is the verified caller of an actor-listener request: the
// claims of the actor token the gateway verified, with an actor UID it
// found live. Only the actor listener builds one, after that verification
// (withSubstrateActor); a request body, header or session ID never fills it.
type substrateActor struct {
	// Atespace, Name and UID are the token's actor.ate.dev claims.
	Atespace string
	Name     string
	UID      string
	// Subject is the token's sub (actor/<atespace>/<name>).
	Subject string
	// RegistrationKey is the actor's registration
	// (sandboxreg.SubstrateKey(Atespace, UID)).
	RegistrationKey string
	// verified is set only by verifiedSubstrateActor, from an actor token
	// the JWT verifier accepted and a registration the gateway found. A
	// substrateActor built any other way is not an actor (the require-
	// sandbox gate and the sandbox scope trust it).
	verified *substrateVerification
}

// substrateVerification seals a substrateActor that came from the token
// verifier; substrateVerified is its only instance.
type substrateVerification struct{}

var substrateVerified = &substrateVerification{}

// verifiedSubstrateActor builds the actor of a verified token whose
// registration the gateway found. Only the actor listener (after
// identity.ActorVerifier accepted the token) and the callout route (after
// the control API named the live UID and its registration) call it.
func verifiedSubstrateActor(atespace, name, uid, subject, registrationKey string) substrateActor {
	return substrateActor{Atespace: atespace, Name: name, UID: uid, Subject: subject,
		RegistrationKey: registrationKey, verified: substrateVerified}
}

// substrateActorKey carries a substrateActor in a request context.
type substrateActorKey struct{}

// withSubstrateActor puts actor on ctx. It counts as an actor request only
// when actor is a verifiedSubstrateActor whose fields agree.
func withSubstrateActor(ctx context.Context, actor substrateActor) context.Context {
	return context.WithValue(ctx, substrateActorKey{}, actor)
}

// substrateActorFrom returns the verified actor of ctx, if it is an
// actor-listener request. An actor the verifier path did not seal, or one
// that is not whole (wellFormed), never counts: a listener that set it
// before checking every claim gets a host
// request, which the require-sandbox gate still judges.
func substrateActorFrom(ctx context.Context) (substrateActor, bool) {
	if ctx == nil {
		return substrateActor{}, false
	}
	actor, ok := ctx.Value(substrateActorKey{}).(substrateActor)
	return actor, ok && actor.verified == substrateVerified && actor.wellFormed()
}

// wellFormed reports an actor whose fields agree with each other the way a
// verified actor token's do: a DNS-label atespace, a canonical UUID, the
// subject actor/<atespace>/<name> and the registration key of that atespace
// and UID.
func (actor substrateActor) wellFormed() bool {
	key, err := sandboxreg.SubstrateKey(actor.Atespace, actor.UID)
	return err == nil && actor.Name != "" && !strings.ContainsAny(actor.Name, "/\x00") &&
		actor.Subject == "actor/"+actor.Atespace+"/"+actor.Name && actor.RegistrationKey == key
}

// isSubstrateActorRequest reports a request of a verified Agent Substrate
// actor.
func isSubstrateActorRequest(ctx context.Context) bool {
	_, ok := substrateActorFrom(ctx)
	return ok
}

// hookIngressSurface names where the request of ctx entered the gateway:
// the Substrate actor listener, an OpenShell sandbox ingress, or the host.
func hookIngressSurface(ctx context.Context) string {
	switch {
	case isSubstrateActorRequest(ctx):
		return hookIngressSubstrate
	case isSandboxHookRequest(ctx):
		return hookIngressOpenShell
	}
	return hookIngressHost
}

func (a *APIServer) configDataDir() string {
	if a != nil && a.scannerCfg != nil {
		return a.scannerCfg.DataDir
	}
	return ""
}

func (a *APIServer) connectorWorkspaceDir() string {
	if a != nil && a.scannerCfg != nil {
		return a.scannerCfg.ConnectorWorkspaceDir()
	}
	return currentWorkingDir()
}

func (a *APIServer) apiAddrForCapabilities() string {
	if a != nil && strings.TrimSpace(a.addr) != "" {
		return strings.TrimSpace(a.addr)
	}
	return "127.0.0.1:18970"
}

func currentWorkingDir() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return cwd
}

func mapHookAction(rawAction, mode, event string, caps connector.HookCapability) (string, bool) {
	return mapHookActionForProfile(rawAction, mode, event, caps, connector.HookProfile{}, nil)
}

// provenActiveStateMutation is the one observe-mode hard-block exception for
// DefenseClaw's own state. A rule ID, path mention, or wire finding alone is
// insufficient: the trusted ActionFacts owner must have proved a mutation of
// the resolved active target. Secure Client keeps its existing hook mapping.
func (a *APIServer) provenActiveStateMutation(ctx context.Context, verdict *ToolInspectVerdict) bool {
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		return false
	}
	if verdict == nil || normalizeCodexAction(verdict.Action) != "block" {
		return false
	}
	for _, finding := range verdict.DetailedFindings {
		if strings.EqualFold(finding.RuleID, "tamper.detector_state_write") &&
			finding.contributesToEnforcement() && finding.proof.authorizes(finding.RuleID) &&
			(finding.proof.kind == findingProofActionFactsSemantic ||
				finding.proof.kind == findingProofActionFactsSubgraph ||
				finding.proof.kind == findingProofActiveStateMutation ||
				finding.proof.kind == findingProofEffect) {
			return true
		}
	}
	return false
}

// A holder-uncertain OSS fallback keeps ordinary work on the profile selected
// by proven facts. It cannot turn a code-proven action finding into an
// observe-only result while a possible account assignment would enforce it.
func (a *APIServer) provenHookActionMustEnforce(ctx context.Context, verdict *ToolInspectVerdict) bool {
	if a.provenActiveStateMutation(ctx, verdict) {
		return true
	}
	resolved := resolvedGuardrailProfileFrom(ctx)
	if resolved == nil || !resolved.decision.holderFallback || verdict == nil ||
		normalizeCodexAction(verdict.Action) != "block" {
		return false
	}
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.SecureClientIntegration() {
		return false
	}
	for _, finding := range verdict.DetailedFindings {
		if !finding.contributesToEnforcement() || !finding.proof.authorizes(finding.RuleID) {
			continue
		}
		switch finding.proof.kind {
		case findingProofActionFactsSemantic, findingProofActionFactsSubgraph,
			findingProofExactFallback, findingProofResolvedTarget, findingProofActiveStateMutation,
			findingProofEffect:
			return true
		}
	}
	return false
}

// hookActionMustEnforce is provenHookActionMustEnforce on a hook route, where
// observe mode also enforces a call the evaluation failed on: the hook
// recovery's failed-check answer was a block in every mode, and the
// contained fault keeps that answer (rel-1-0-10:GAP-0486).
//
// The observe-mode asymmetry is deliberate (1.0.10 lead, 2026-11-14): a hook
// route in observe mode BLOCKS a call the evaluation failed on, while
// /api/v1/inspect/tool and ACP in observe mode answer would_block on a normal
// 200 verdict. The hook routes already blocked such a call in every mode on
// rel, and a fix is never weaker than rel; /inspect/tool and ACP crashed on
// rel, so there is no block to keep and they follow observe mode like any
// other block. Do not drop evaluationFaultMustEnforce here to make the routes
// match: that makes the hook routes weaker than rel.
func (a *APIServer) hookActionMustEnforce(ctx context.Context, verdict *ToolInspectVerdict) bool {
	return a.provenHookActionMustEnforce(ctx, verdict) || a.evaluationFaultMustEnforce(ctx, verdict)
}

func mapHookActionForProfile(rawAction, mode, event string, caps connector.HookCapability, profile connector.HookProfile, payload map[string]interface{}) (string, bool) {
	if profile.MapVerdict != nil {
		out := profile.MapVerdict(connector.HookVerdictInput{
			RawAction: rawAction,
			Event:     event,
			Mode:      mode,
			Caps:      caps,
			Payload:   payload,
		})
		if out.Action == "alert" && confirmWithoutAskAgent(profile.Name, rawAction, mode, event) != "" {
			return "block", false
		}
		return out.Action, out.WouldBlock
	}
	rawAction = normalizeCodexAction(rawAction)
	if rawAction == "" {
		rawAction = "allow"
	}
	if mode != "action" {
		return "allow", rawAction == "block"
	}
	switch rawAction {
	case "block":
		if caps.CanBlock && eventIn(event, caps.BlockEvents) {
			return "block", false
		}
		return "allow", true
	case "confirm":
		if caps.CanAskNative && eventIn(event, caps.AskEvents) {
			return "confirm", false
		}
		return "alert", false
	default:
		return rawAction, false
	}
}

// confirmWithoutAskAgent names the agent when the standalone enterprise
// profile blocks a confirmation instead of downgrading it to an alert: a tool
// call on Hermes, whose hooks can neither ask the user nor show
// a notice while the call runs, so the call would run unseen although the
// organization's rule asked for a person's approval. It returns "" otherwise.
func confirmWithoutAskAgent(connectorName, rawAction, mode, event string) string {
	if !standaloneEnterpriseActive.Load() || mode != "action" || normalizeCodexAction(rawAction) != "confirm" {
		return ""
	}
	switch {
	case connectorName == "hermes" && canonicalEvent(event) == "pretoolcall":
		return "Hermes"
	}
	return ""
}

func agentHookResponseFor(req agentHookRequest, action, rawAction, severity, reason string, findings []string, mode string, wouldBlock bool, caps connector.HookCapability, policy ...redaction.SinkPolicy) agentHookResponse {
	return agentHookResponseForProfile(connector.HookProfile{}, req, action, rawAction, severity, reason, findings, mode, wouldBlock, caps, policy...)
}

func agentHookResponseForProfile(profile connector.HookProfile, req agentHookRequest, action, rawAction, severity, reason string, findings []string, mode string, wouldBlock bool, caps connector.HookCapability, policy ...redaction.SinkPolicy) agentHookResponse {
	if severity == "" {
		severity = "NONE"
	}
	if action == "" {
		action = "allow"
	}
	if rawAction == "" {
		rawAction = action
	}
	safeReason := agentDisplayReason(reason, notificationSinkPolicy(policy))
	verdictAction := action
	if action == "alert" && rawAction == "confirm" {
		verdictAction = agentReviewAction
	}
	safeReason = agentVerdictReason(verdictAction, reason, safeReason, notificationSinkPolicy(policy))
	safeReason = agentObservedReason(verdictAction, reason, safeReason, notificationSinkPolicy(policy))
	additional := genericHookAdditionalContext(req.ConnectorName, req.HookEventName, mode, rawAction, severity, safeReason, wouldBlock)
	if req.alertOnlySQLNotice {
		additional += sqlAlertOnlyHookNotice
	}
	if additional != "" && isToolResultDirection(req.Direction) {
		if req.toolResultInjection {
			additional = connector.WithToolResultInjectionGuidance(additional)
		}
		// An agent with no tool-result block form says so in the note, in
		// every posture: strict cannot block here (GAP-0605).
		if !caps.CanBlock || !eventIn(req.HookEventName, caps.BlockEvents) {
			additional = toolResultAlertOnlyNotice(additional, req.ConnectorName)
		}
	}
	if agent := confirmWithoutAskAgent(req.ConnectorName, rawAction, mode, req.HookEventName); action == "block" && agent != "" {
		safeReason = agentConfirmUnavailableReason(agent, reason, agentDisplayReason(reason, notificationSinkPolicy(policy)), notificationSinkPolicy(policy))
	}
	if profile.Name == "copilot" && profile.ContractID != connector.CopilotVSCodeLocalContractID &&
		action == "block" && rawAction == "confirm" && canonicalEvent(req.HookEventName) == "pretooluse" {
		safeReason += " DefenseClaw cannot verify that Copilot CLI can show an approval prompt; this call was denied."
	}
	resp := agentHookResponse{
		Action:            action,
		RawAction:         rawAction,
		Severity:          severity,
		Reason:            safeReason,
		Findings:          findings,
		Mode:              mode,
		WouldBlock:        wouldBlock,
		AdditionalContext: additional,
		SourceReason:      reason,
	}
	if profile.Respond != nil {
		out := profile.Respond(connector.HookRespondInput{
			Req:               hookProfileRequestFromAgentHook(req),
			Action:            action,
			RawAction:         rawAction,
			Reason:            safeReason,
			AdditionalContext: additional,
			Caps:              caps,
		})
		if out.FieldName != "" && profile.ResponseFieldName == "" {
			profile.ResponseFieldName = out.FieldName
		}
		resp.HookOutput = out.Output
	} else {
		resp.HookOutput = hookOutputFor(req, action, rawAction, safeReason, additional, caps)
	}
	return resp
}

func hookProfileRequestFromAgentHook(req agentHookRequest) connector.HookProfileRequest {
	return connector.HookProfileRequest{
		ConnectorName: req.ConnectorName, HookEventName: req.HookEventName,
		SemanticEventID: req.SemanticEventID, LogicalEventID: req.LogicalEventID,
		ConnectorInstanceID: req.ConnectorInstanceID, SessionID: req.SessionID, ThreadID: req.ThreadID,
		TurnID: req.TurnID, MessageID: req.MessageID,
		AgentID: req.AgentID, AgentName: req.AgentName, AgentType: req.AgentType,
		RootAgentID: req.RootAgentID, ParentAgentID: req.ParentAgentID, ChildAgentID: req.ChildAgentID,
		RootSessionID: req.RootSessionID, ParentSessionID: req.ParentSessionID, ChildSessionID: req.ChildSessionID,
		ToolInvocationID: req.ToolInvocationID, ModelRequestID: req.ModelRequestID,
		ModelResponseID: req.ModelResponseID, SourceEventID: req.SourceEventID,
		SourceSequence: req.SourceSequence, SourceTimestamp: req.SourceTimestamp,
		SourceNamespace: req.SourceNamespace, SourceIDKind: req.SourceIDKind,
		ExecutionID: req.ExecutionID, StepID: req.StepID,
		CorrelationProfileVersion: req.CorrelationProfileVersion,
		CorrelationCompleteness:   req.CorrelationCompleteness, CorrelationSurface: req.CorrelationSurface,
		CorrelationOrigins: req.CorrelationOrigins, CorrelationValues: req.CorrelationValues,
		CorrelationIdentifiers:  req.CorrelationIdentifiers,
		SuppressCorrelationEmit: req.SuppressCorrelationEmit,
		CWD:                     req.CWD, ToolName: req.ToolName, Content: req.Content, Direction: req.Direction,
		Payload: req.Payload, ManagedWatch: req.managedWatch, WatchHome: req.watchHome, WatchCWD: req.managedWatchCWD(),
	}
}

// withManagedWatchHome binds the watch paths of a managed (service-account)
// gateway answer to the verified caller's home, as claudeCodeHookRequest
// withWatchHome does for the Claude Code evaluator: the gateway's own
// environment is the service account's (GAP-0066).
func (req agentHookRequest) withManagedWatchHome(ctx context.Context) agentHookRequest {
	if !managedCallerWatchContext(ctx) {
		return req
	}
	req.managedWatch = true
	if home := trustedActiveHome(ctx); home != unresolvedCallerHome {
		req.watchHome = home
	}
	return req
}

// managedWatchCWD is the project a managed caller's Claude Code watches. The
// gateway service account cannot resolve a directory in another user's home
// (sanitizeHookCWD returns ""), so the reported directory is kept lexically
// when it lies in the verified caller's home. It only names watch paths;
// policy reads still use the resolved CWD (GAP-0066).
func (req agentHookRequest) managedWatchCWD() string {
	if !req.managedWatch || req.watchHome == "" {
		return ""
	}
	if req.CWD != "" {
		return req.CWD
	}
	if insideHome(req.watchHome, req.ReportedCWD) {
		return filepath.Clean(strings.TrimSpace(req.ReportedCWD))
	}
	return ""
}

func hookOutputFor(req agentHookRequest, action, rawAction, reason, additional string, caps connector.HookCapability) map[string]interface{} {
	reason = connectorReason(req.ConnectorName, action, req.ToolName, reason)
	// Keep these native denial shapes independent of profile.Respond: this
	// function is also the fallback when that callback panics.
	switch req.ConnectorName {
	case "hermes":
		if action == "block" {
			return map[string]interface{}{"decision": "block", "reason": reason}
		}
		if action == "continue" && canonicalEvent(req.HookEventName) == "preverify" {
			// Hermes' bounded verification control, as the profile renders it.
			return map[string]interface{}{"action": "continue", "message": reason}
		}
		if req.HookEventName == "pre_llm_call" && additional != "" {
			return map[string]interface{}{"context": additional}
		}
	case "cursor":
		return connector.CursorHookOutput(req.HookEventName, action, reason, additional)
	case "devin":
		if action == "block" {
			return map[string]interface{}{"decision": "block", "reason": reason}
		}
		switch canonicalEvent(req.HookEventName) {
		case "userpromptsubmit", "sessionstart", "posttooluse":
			if additional != "" {
				return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
					"hookEventName": req.HookEventName, "additionalContext": additional,
				}}
			}
		}
	case "copilot":
		output := copilotHookOutput(req.HookEventName, action, rawAction, reason, additional)
		if decision, ok := output["permissionDecision"]; ok && copilotargs.LocalTool(req.ToolName) {
			// The VS Code Local harness running the CLI hook file reads its
			// own decision shape (GAP-1903), as the profile renders it.
			output["hookSpecificOutput"] = map[string]interface{}{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       decision,
				"permissionDecisionReason": reason,
			}
		}
		return output
	case "opencode":
		if action == "block" {
			return map[string]interface{}{"decision": "deny", "reason": reason}
		}
	case "antigravity":
		if action == "block" && canonicalEvent(req.HookEventName) == "pretooluse" {
			return map[string]interface{}{"decision": "deny", "reason": reason}
		}
		if action == "confirm" && canonicalEvent(req.HookEventName) == "pretooluse" {
			return map[string]interface{}{"decision": "force_ask", "reason": reason}
		}
	case "kiro":
		if action == "block" {
			return map[string]interface{}{"decision": "block", "reason": reason}
		}
	}
	if rawAction == "confirm" && additional != "" && !caps.CanAskNative {
		return map[string]interface{}{"systemMessage": additional}
	}
	return nil
}

func copilotHookOutput(event, action, rawAction, reason, additional string) map[string]interface{} {
	switch canonicalEvent(event) {
	case "pretooluse":
		switch action {
		case "confirm":
			return map[string]interface{}{"permissionDecision": "ask", "permissionDecisionReason": reason}
		case "block":
			return map[string]interface{}{"permissionDecision": "deny", "permissionDecisionReason": reason}
		}
	case "permissionrequest":
		if action == "block" {
			return map[string]interface{}{"behavior": "deny", "message": reason}
		}
	case "agentstop", "stop", "subagentstop":
		if action == "block" {
			return map[string]interface{}{"decision": "block", "reason": reason}
		}
	case "sessionstart", "subagentstart", "posttooluse", "posttoolusefailure", "notification":
		if additional != "" {
			return map[string]interface{}{"additionalContext": additional}
		}
	case "userprompttransformed":
		return map[string]interface{}{}
	}
	return nil
}

func genericHookAdditionalContext(connectorName, event, mode, rawAction, severity, reason string, wouldBlock bool) string {
	if rawAction == "allow" || rawAction == "" {
		return ""
	}
	// Every branch keeps the "a <SEVERITY> <connector> hook finding"
	// phrase so telemetry consumers that grep on that prefix (T5.9
	// finding: earlier revision dropped the "a" from the block path
	// and consumers keyed on "a HIGH" / "a CRITICAL" stopped matching)
	// continue to match any shape. The lead clause differs to keep
	// the block-mode intent unambiguous ("would block ..." reads
	// distinctly from "observed ...").
	lead := "DefenseClaw observed"
	switch {
	case wouldBlock && mode == "action" && promptNoticeOnlyEvent(connectorName, event):
		// Amp (agent.start) and Hermes (pre_llm_call) cannot block a
		// prompt, so in action mode this notice is what DefenseClaw does
		// about a blocking rule. Saying it "would block this in action
		// mode" read as observe mode; tell the model the request is
		// blocked and must not be carried out instead.
		lead = "This request matched a DefenseClaw blocking rule and must not be carried out:"
	case wouldBlock:
		lead = "DefenseClaw would block this in action mode:"
	}
	finding := fmt.Sprintf("a %s %s hook finding", severity, connectorName)
	if reason == "" {
		return fmt.Sprintf("%s %s.", lead, finding)
	}
	return fmt.Sprintf("%s %s: %s", lead, finding, reason)
}

// promptNoticeOnlyEvent reports a prompt event whose only DefenseClaw
// response is a notice added to the model's context: the agent has no
// prompt veto there.
func promptNoticeOnlyEvent(connectorName, event string) bool {
	switch connectorName {
	case "amp":
		return canonicalEvent(event) == "agentstart"
	case "hermes":
		return canonicalEvent(event) == "prellmcall"
	}
	return false
}

// connectorReason renders the user-facing reason string surfaced by
// the per-connector hook_output JSON. Cursor and Copilot pass the
// "permission.user_message" / "permissionDecisionReason" verbatim
// to the operator (chat surface or modal), so a bare upstream reason
// like "matched policy: deny-rm-rf" is too terse to be actionable.
//
// When the upstream verdict already provides a sentence-shape reason
// we pass it through unchanged — operators have invested effort in
// crafting their policy reasons and we should not paper over them.
// We only synthesize a default when reason is empty, and the default
// is action-aware:
//
//   - block:                "DefenseClaw blocked <tool>. Run 'defenseclaw mcp list' / 'skill list' to review approved assets."
//   - confirm (ask):        "DefenseClaw needs your approval before <tool> can run."
//   - alert/allow_with_warn:"DefenseClaw flagged <tool> with a warning."
//   - allow / fallback:     "Allowed by DefenseClaw <connector> policy."
//
// The wording is short on purpose — "permissionDecisionReason"
// renders inside an OS-level approval prompt where long sentences
// get truncated. tool may be empty (e.g. UserPromptSubmit-class
// events); in that case we fall back to a tool-agnostic phrase.
// resolveHookBlockReasonForConfig returns the agent-facing reason and sink
// policy for a hook verdict. On a block, a configured block message replaces
// the verdict reason, resolved for the request's guardrail profile, then
// guardrail.connectors.<c>.block_message, then guardrail.block_message, as
// the proxy's blockMessage() does. The message is operator-authored, not
// scanned content, so the default projection shows it verbatim; an explicit
// managed redaction directive still applies. Other actions, and a block with
// no configured message, keep the verdict reason and policy. A block on an
// event that fires after the tool ran (PostToolUse and its kin) did not stop
// the call, so it gets postToolBlockReason instead of a message that says it
// did (GAP-1344).
func resolveHookBlockReasonForConfig(
	cfg *config.Config, connector, event, action, reason string, ruleIDs []string, policy redaction.SinkPolicy,
) (string, redaction.SinkPolicy) {
	if action != "block" || cfg == nil {
		return reason, policy
	}
	// Secure Client keeps the verdict reason and its sink policy (issue #1092).
	if toolAlreadyRanEvent(event) && !cfg.SecureClientIntegration() {
		if policy == redaction.SinkPolicyDefault {
			policy = redaction.SinkPolicyRaw
		}
		return postToolBlockReason(ruleIDs), policy
	}
	custom := strings.TrimSpace(cfg.EffectiveBlockMessageForConnector(connector))
	if custom == "" {
		return reason, policy
	}
	// Secure Client keeps the sink policy of the verdict (issue #1092).
	if policy == redaction.SinkPolicyDefault && !cfg.SecureClientIntegration() {
		policy = redaction.SinkPolicyRaw
	}
	return custom, policy
}

// toolAlreadyRanEvent reports a hook event that fires after the tool ran: a
// block there can hold its result back from the agent, not stop the call.
func toolAlreadyRanEvent(event string) bool {
	switch canonicalEvent(event) {
	case "posttooluse", "posttoolusefailure", "posttoolbatch", "aftertool", "posttoolcall",
		"postreadcode", "postwritecode", "postruncommand", "postmcptooluse",
		"aftershellexecution", "aftermcpexecution", "afterfileedit", "aftertabfileedit",
		"toolexecuteafter", "toolresult":
		return true
	}
	return false
}

// postToolBlockReason is the agent-facing reason of a block after the tool
// ran: it names the rules (at most five) and says the call was not stopped.
func postToolBlockReason(ruleIDs []string) string {
	var ids []string
	for _, id := range ruleIDs {
		if agentRuleIDPattern.MatchString(id) && !slices.Contains(ids, id) && len(ids) < 5 {
			ids = append(ids, id)
		}
	}
	rules := ""
	switch len(ids) {
	case 0:
	case 1:
		rules = " (rule " + ids[0] + ")"
	default:
		rules = " (rules " + strings.Join(ids, ", ") + ")"
	}
	return "DefenseClaw flagged the result of this tool call after it ran" + rules +
		". The call itself was not stopped; check what it did."
}

func connectorReason(connectorName, action, tool, reason string) string {
	if r := strings.TrimSpace(reason); r != "" {
		return r
	}
	tool = strings.TrimSpace(tool)
	switch action {
	case "block":
		if tool == "" {
			return "DefenseClaw blocked this action. Run `defenseclaw mcp list` or `skill list` to review approved assets."
		}
		return fmt.Sprintf("DefenseClaw blocked %s. Run `defenseclaw mcp list` or `skill list` to review approved assets.", tool)
	case "confirm":
		if tool == "" {
			return "DefenseClaw needs your approval before this action can run."
		}
		return fmt.Sprintf("DefenseClaw needs your approval before %s can run.", tool)
	case "alert", "allow_with_warning":
		if tool == "" {
			return "DefenseClaw flagged this action with a warning."
		}
		return fmt.Sprintf("DefenseClaw flagged %s with a warning.", tool)
	default:
		if connectorName != "" {
			return fmt.Sprintf("Allowed by DefenseClaw %s policy.", connectorName)
		}
		return "Allowed by DefenseClaw policy."
	}
}

func eventIn(event string, events []string) bool {
	canon := canonicalEvent(event)
	for _, candidate := range events {
		if canonicalEvent(candidate) == canon {
			return true
		}
	}
	return false
}

func canonicalEvent(event string) string {
	event = strings.ToLower(strings.TrimSpace(event))
	event = strings.ReplaceAll(event, "_", "")
	event = strings.ReplaceAll(event, "-", "")
	// Strip dots so dotted plugin-hook names (opencode's
	// "tool.execute.before") collapse to the same equality class as the
	// flat/snake/camel variants other agents use. Mirrors
	// canonicalHookEvent in the connector package.
	event = strings.ReplaceAll(event, ".", "")
	return event
}

func isGenericToolInspectionEvent(event string) bool {
	switch canonicalEvent(event) {
	case "pretooluse", "beforetool", "pretoolcall", "permissionrequest",
		"beforeshellexecution", "beforemcpexecution", "beforereadfile", "beforetabfileread",
		"prereadcode", "prewritecode", "preruncommand", "premcptooluse",
		// opencode plugin hook: tool.execute.before fires before a tool
		// runs; the DefenseClaw bridge plugin throws to abort it. Routes
		// through inspectToolPolicy so tool-call rules can block.
		"toolexecutebefore",
		// Amp's documented synchronous pre-execution plugin request.
		"toolcall":
		return true
	default:
		return false
	}
}

func isPromptLikeEvent(event string) bool {
	switch canonicalEvent(event) {
	case "userpromptsubmit", "userpromptsubmitted", "userprompttransformed", "beforesubmitprompt", "preuserprompt", "subagentstart",
		"prellmcall", "beforeagent", "beforemodel", "agentstart", "sessionprompt":
		return true
	default:
		return false
	}
}

func hookProfilePromptCanBlock(profile connector.HookProfile) bool {
	for _, event := range profile.SupportedEvents {
		if isPromptLikeEvent(event) && eventIn(event, profile.Capabilities.BlockEvents) {
			return true
		}
	}
	return false
}

// isToolJudgeIntentEvent identifies the prompt-bearing turn-start event in
// each supported connector contract. The spellings intentionally mirror the
// contract-owned correlation lifecycle bindings. Connectors without prompt
// text on a trusted turn boundary (currently Antigravity, and OpenCode 1.x)
// receive tool-call context only; DefenseClaw must not invent user intent from
// model or tool output. OpenCode 2.x reports the user's own turn of a root
// session as session.prompt (GAP-0032).
func isToolJudgeIntentEvent(event string) bool {
	switch canonicalEvent(event) {
	case "userpromptsubmit", "userpromptsubmitted", "beforesubmitprompt",
		"beforeagent", "preuserprompt", "prellmcall", "agentstart", "sessionprompt":
		return true
	default:
		return false
	}
}

func isToolJudgeSessionBoundaryEvent(event string) bool {
	switch canonicalEvent(event) {
	case "sessionstart", "sessionend", "sessioncreated", "sessiondeleted",
		"onsessionstart", "onsessionend", "onsessionfinalize", "onsessionreset":
		return true
	default:
		return false
	}
}

// shouldResetToolJudgeSession distinguishes a genuine lifecycle boundary from
// Claude Code's SessionStart(source=compact), which continues the same turn and
// may not be followed by another UserPromptSubmit event.
func shouldResetToolJudgeSession(req agentHookRequest) bool {
	if !isToolJudgeSessionBoundaryEvent(req.HookEventName) {
		return false
	}
	return canonicalEvent(req.HookEventName) != "sessionstart" ||
		canonicalEvent(firstString(req.Payload, "source")) != "compact"
}

func isResultLikeEvent(event string) bool {
	switch canonicalEvent(event) {
	case "posttooluse", "posttoolusefailure", "permissiondenied", "aftertool", "posttoolcall",
		"postreadcode", "postwritecode", "postruncommand", "postmcptooluse",
		"aftershellexecution", "aftermcpexecution", "afterfileedit", "aftertabfileedit",
		"afteragentresponse", "afteragentthought", "afteragent", "aftermodel",
		// hermes post_llm_call carries the model's final response
		// (extra.assistant_response); classifying it result-like routes
		// it through tool_result inspection. It stays non-blockable: it
		// is absent from hermes BlockEvents, so verdicts demote to
		// would_block.
		"postllmcall",
		// opencode plugin hook: tool.execute.after fires after a tool
		// returns; observe-only telemetry routed as a tool_result.
		"toolexecuteafter", "toolresult", "agentend":
		return true
	default:
		return false
	}
}

func firstString(obj map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if s := stringifyHookValue(obj[key]); strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func firstHookIdentityString(obj map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value, ok := obj[key]
		if !ok || value == nil {
			continue
		}
		switch v := value.(type) {
		case string:
			if s := sanitizeHookIdentityValue(v); s != "" {
				return s
			}
		case json.Number:
			if s := sanitizeHookIdentityValue(v.String()); s != "" {
				return s
			}
		case float64:
			if s := sanitizeHookIdentityValue(strconv.FormatFloat(v, 'f', -1, 64)); s != "" {
				return s
			}
		case bool:
			if s := sanitizeHookIdentityValue(strconv.FormatBool(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

func sanitizeHookIdentityValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	runes := []rune(value)
	if len(runes) > 128 {
		value = string(runes[:128])
	}
	return value
}

func firstValue(obj map[string]interface{}, keys ...string) interface{} {
	for _, key := range keys {
		if value, ok := obj[key]; ok && value != nil {
			return value
		}
	}
	return nil
}

func objectAt(obj map[string]interface{}, key string) map[string]interface{} {
	if child, ok := obj[key].(map[string]interface{}); ok {
		return child
	}
	return nil
}

func stringifyHookValue(value interface{}) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprint(v)
		}
		return string(b)
	}
}

// hookAuditUnavailableBody is the 503 answer of a call whose delivery journal
// could not be written. A write the disk had no room for carries
// cause=disk_full, so a per-user hook can say that the disk is full and what
// to do (rel-1-0-10:GAP-1222); the call stays refused either way.
func hookAuditUnavailableBody(err error) map[string]string {
	body := map[string]string{"error": "hook audit is unavailable"}
	if audit.IsStoreFullError(err) {
		body["cause"] = hookexec.HookAuditCauseDiskFull
	}
	return body
}
