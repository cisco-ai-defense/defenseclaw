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

// Verdict cache metrics + LLM judge spans are implemented in llm_judge.go and
// internal/guardrail/verdict_cache.go (judge verdict cache).

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/asciifold"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/paymentcard"
	"github.com/defenseclaw/defenseclaw/internal/policy"
	"go.opentelemetry.io/otel/trace"
)

// currentStderrWriter resolves os.Stderr for every write. The Windows service
// host redirects os.Stderr only after package initialization, so retaining the
// *os.File value observed here would strand later diagnostics on the original
// process handle instead of the protected service log. Keeping this proxy
// stateless also preserves the existing test seam: focused tests may still
// replace defaultLogWriter or ciscoInspectStructuredLogWriter with a buffer.
type currentStderrWriter struct{}

func (currentStderrWriter) Write(data []byte) (int, error) {
	stderr := os.Stderr
	if stderr == nil {
		return 0, os.ErrInvalid
	}
	return stderr.Write(data)
}

// defaultLogWriter is the destination for guardrail diagnostic messages.
var defaultLogWriter io.Writer = currentStderrWriter{}

// ScanVerdict is the result of a guardrail inspection.
type ScanVerdict struct {
	agentInspectSSPResults string   // Optional AO evidence. Never serialized as a gateway verdict.
	Action                 string   `json:"action"`
	Severity               string   `json:"severity"`
	Reason                 string   `json:"reason"`
	Findings               []string `json:"findings"`
	EntityCount            int      `json:"entity_count,omitempty"`
	Scanner                string   `json:"scanner,omitempty"`
	ScannerSources         []string `json:"scanner_sources,omitempty"`
	CiscoElapsedMs         float64  `json:"cisco_elapsed_ms,omitempty"`
	JudgeFailed            bool     `json:"-"`
	// judgeDegraded is set when some, not all, of the judges merged into
	// the verdict failed (mergeJudgeVerdicts); the inspection is degraded
	// (GAP-0255). In-process only.
	judgeDegraded bool
	// EvaluationID + RuleIDs are populated by the guardrail Inspect
	// runtime emitter so downstream observers (recordTelemetry,
	// EventVerdict, BlockEvent) can join this verdict to the
	// per-finding scan_findings rows it produced. Not serialized on
	// the wire; for in-process correlation only.
	EvaluationID string   `json:"-"`
	ScanID       string   `json:"-"`
	RuleIDs      []string `json:"-"`
	// findingNames is index-aligned with Findings and carries bounded display
	// labels for stable rule identities such as hashed AI Defense custom rules.
	findingNames []string
	// RedactionEnabled is the cloud-controlled per-inspection
	// redaction directive from the managed Cisco AI Defense inspect
	// response (is_redaction_enabled). Tri-state: nil = no directive
	// (fall through to local privacy config), true = force redact,
	// false = store raw. Only populated on managed_enterprise
	// responses; never serialized (in-process control metadata that
	// rides the verdict to the sink choke points).
	RedactionEnabled *bool   `json:"-"`
	Confidence       float64 `json:"-"`
	// GeneratedTraceOwned is sticky once the v8 inspector accepted ownership,
	// including normal collection or sampling decline. TraceContext is the
	// exact ended apply span used to correlate later durable logs and metrics.
	GeneratedTraceOwned bool              `json:"-"`
	TraceContext        trace.SpanContext `json:"-"`
	EnforcementID       string            `json:"-"`
	FindingsEmitted     bool              `json:"-"`
	// findingProfiles parallels Findings for a profile meet. It is retained
	// for the audit emitter and never exposed to the caller.
	findingProfiles   []string
	findingSeverities []string
	// findingSeverity is the severity of the judge that reported each
	// finding of a verdict merged from several judges (mergeJudgeVerdicts),
	// whose own severity is the strictest one. In-process only.
	findingSeverity map[string]string
	// decisionConfirm marks a decision-model confirm made without the LLM
	// judge (cascade 2): the hook lane maps it with the ask armed
	// (decisionModelConfirmAction). In-process only.
	decisionConfirm bool
	// reviewOnly marks a tool-judge verdict whose only finding is one
	// needs_review category (MEDIUM, nothing actionable): audit-only in the
	// default pack when the rules did not flag the call (judgeReviewOnlyAudit).
	reviewOnly bool
	// systemOneBlocked marks a judge-lane verdict on a call System One
	// confidently blocked (guardrail.cascade.judge.block_needs_system_one).
	systemOneBlocked bool
	// cascadeFixed marks a verdict whose action guardrail.cascade set (an
	// on_unsure or no_verdict answer): the hook lane does not map it by
	// severity again. In-process only.
	cascadeFixed bool
	// decisionFloorOnly marks a verdict that is only the decision model's
	// confident-block floor because the LLM judge gave no verdict (failed,
	// late, busy, no budget). It is not a judge answer: a closed-mode
	// refusal of an escalated CRITICAL call still applies. In-process only.
	decisionFloorOnly bool
	// decisionAbstain marks the decision model's no-answer in cascade 2 (the
	// flow guard took the confidence away from an allow): an allow that is
	// not a verdict, so the rule verdict stands and a closed-mode refusal
	// still applies. In-process only.
	decisionAbstain bool
}

func allowVerdict(scanner string) *ScanVerdict {
	return &ScanVerdict{
		Action:   "allow",
		Severity: "NONE",
		Scanner:  scanner,
	}
}

func guardrailFallbackActionForSeverity(severity string) string {
	return guardrailFallbackActionForProfile(severity, "default")
}

// guardrailFallbackActionForProfile maps a severity with a rule-pack
// posture's default levels and no human confirmation.
func guardrailFallbackActionForProfile(severity, profile string) string {
	blockThreshold, alertThreshold := guardrailProfileThresholds(strings.ToLower(strings.TrimSpace(profile)))
	return guardrailActionForRank(guardrailSeverityRank(severity), blockThreshold, alertThreshold, false, 0)
}

// fallbackGuardrailVerdictForThresholds applies the resolved thresholds to a
// verdict when no OPA policy decides. It follows the same order as
// guardrail.rego, so one config decides the same with or without the module:
// an advisory Cisco block downgrades to alert, a Cisco verdict at trust level
// none counts for nothing, and a confirm needs HILT. Observe mode is not
// applied here: callers report this raw action and apply the mode after it.
func fallbackGuardrailVerdictForThresholds(v, cisco *ScanVerdict, thresholds policy.ThresholdsInput, mode string, hilt *policy.GuardrailHILTInput) *ScanVerdict {
	if v == nil {
		v = allowVerdict("fallback")
	}
	out := *v
	localRank := guardrailSeverityRank(v.Severity)
	ciscoRank := 0
	if cisco != nil && thresholds.CiscoTrustLevel != "none" {
		ciscoRank = guardrailSeverityRank(cisco.Severity)
	}
	rank := max(localRank, ciscoRank)
	switch {
	case rank <= severityNone:
		out.Action = guardrailActionAllow
	case thresholds.CiscoTrustLevel == "advisory" && ciscoRank >= thresholds.Block && localRank < thresholds.Alert:
		out.Action = guardrailActionAlert
	default:
		confirm := mode == "action" && hilt != nil && hilt.Enabled
		hiltMin := severityHigh
		if confirm {
			hiltMin = guardrailSeverityRank(hilt.MinSeverity)
		}
		out.Action = guardrailActionForRank(rank, thresholds.Block, thresholds.Alert, confirm, hiltMin)
	}
	return &out
}

// fallbackVerdict is the verdict without a Rego module: merged with the
// action the thresholds give the local verdict and AI Defense's, the way
// guardrail.rego weighs them, with the HILT settings of the guardrail
// profile of ctx (hiltInputFor). Secure Client keeps the 1.0 threshold-only
// answer on the merged verdict (issue #1092): no Cisco trust level and no
// HILT confirm.
func (g *GuardrailInspector) fallbackVerdict(ctx context.Context, local, merged, cisco *ScanVerdict, thresholds policy.ThresholdsInput, mode string) *ScanVerdict {
	if secureClientGeneration() {
		return fallbackGuardrailVerdictForThresholds(merged, nil, thresholds, "", nil)
	}
	if merged == nil {
		return allowVerdict("fallback")
	}
	if local == nil {
		local = allowVerdict("fallback")
	}
	trusted := merged
	if thresholds.CiscoTrustLevel == "none" {
		trusted = local
	}
	out := *trusted
	out.Action = fallbackGuardrailVerdictForThresholds(local, cisco, thresholds, mode, g.hiltInputFor(ctx)).Action
	return &out
}

// secureClientGeneration reports a live generation on the Secure Client
// profile.
func secureClientGeneration() bool {
	gen := currentGeneration()
	return gen != nil && gen.Config != nil && gen.Config.SecureClientIntegration()
}

func errorVerdict(scanner string) *ScanVerdict {
	return &ScanVerdict{
		Action:      "allow",
		Severity:    "NONE",
		Scanner:     scanner,
		JudgeFailed: true,
	}
}

// TriageSignal is a finding from the regex triage layer. Unlike ScanVerdict,
// signals carry a classification level that determines whether the finding
// should block immediately, be adjudicated by the LLM judge, or just logged.
type TriageSignal struct {
	Level      string // "HIGH_SIGNAL", "NEEDS_REVIEW", "LOW_SIGNAL"
	FindingID  string
	Category   string // "injection", "pii", "secret", "exfil"
	Pattern    string // what matched
	Evidence   string // ~200-char context window around match
	Confidence float64
}

// guardrailSpanEmitter is the callback surface the inspector
// uses to open and close generated spans for each stage. Callback ownership
// keeps the inspector independent from the process runtime graph.
//
// A nil emitter (or either nil field) is valid — every call
// site guards before invoking, so tests and non-telemetry consumers
// opt out by just not calling SetTracer.
//
// `start` opens the root evaluation span and records its strategy
// (regex_only / regex_judge / judge_first). `startPhase` opens child spans
// (regex, cisco_ai_defense, judge.prompt_injection, judge.pii,
// opa, finalize) so operators can drill past stage-level latency
// into the exact phase that dominated the budget.
type guardrailSpanEmitter struct {
	start       func(ctx context.Context, stage, direction, model, mode string) (context.Context, func(verdict *ScanVerdict, latency time.Duration))
	startPhase  func(ctx context.Context, phase string) (context.Context, func(action, severity string, latency time.Duration))
	recordPanic func(ctx context.Context)
}

// GuardrailInspector orchestrates local pattern scanning, Cisco AI Defense,
// the LLM judge, and OPA policy evaluation.
type GuardrailInspector struct {
	scannerMode string
	// ciscoClient is the remote AI Defense inspector (nil disables the
	// remote lane). Its concrete implementation is chosen at boot:
	// *CiscoInspectClient for opensource / BYO-key installs, or
	// *CiscoDefenseClawInspectClient for managed_enterprise installs.
	// See internal/gateway/inspector.go for the interface contract,
	// and the picker in sidecar.go for the selection logic.
	ciscoClient Inspector
	ciscoMu     sync.RWMutex
	// managedMode is true when the process is running under
	// deployment_mode = managed_enterprise. It switches the merge
	// dispatch (mergeVerdict) to use mergeVerdictsManaged, giving the
	// cloud verdict tie-breaking and allow-authoritative behavior.
	// Toggled by NewGuardrailProxy via SetManagedMode; defaults to
	// false so existing tests and opensource callers see the exact
	// pre-change behavior.
	managedMode bool
	// fixedThresholds, when set (SetPosture), replaces per-request
	// threshold resolution.
	fixedThresholds atomic.Pointer[policy.ThresholdsInput]
	// judgeMu guards judge, which a configuration generation replaces.
	judgeMu           sync.RWMutex
	judge             *LLMJudge
	detectionStrategy string
	strategyPrompt    string
	strategyComplete  string
	strategyToolCall  string
	judgeSweep        bool

	// hiltMu guards hilt — set by SetHILTConfig() at proxy boot and on
	// every guardrail-config reload, read by finalize() under load. The
	// guarded value is a small struct, so a sync.RWMutex would actually
	// be slower than a plain Mutex; we use Mutex to keep the read path
	// allocation-free (atomic.Value would force a heap pointer per write).
	hiltMu sync.Mutex
	hilt   policy.GuardrailHILTInput
	// hiltSet records whether SetHILTConfig() has ever been called.
	// When false, finalize() leaves input.HILT == nil so the Rego
	// policy continues to read `data.guardrail.hilt` — preserving the
	// behavior of older inspector callers (api.go, tests) that don't
	// wire config.HILT. New gateway boots set this to true so config.yaml
	// becomes the single source of truth for prompt-side verdicts.
	hiltSet bool

	// tracer is set from the sidecar wiring layer once the process-owned v8
	// runtime is available.
	tracer *guardrailSpanEmitter
	// managedAIDFailOpenRecorder owns the canonical availability/diagnostic occurrence for
	// managed AID fail-open branches. It is bound with the generation-owned v8
	// runtime and never falls back to the retired process-global writer.
	managedAIDFailOpenMu       sync.RWMutex
	managedAIDFailOpenRecorder func(context.Context, string, string)
}

// NewGuardrailInspector creates an inspector from config parameters.
//
// The cisco arg is typed *CiscoInspectClient (not the Inspector
// interface) because a typed-nil concrete pointer wrapped in an
// interface becomes a non-nil interface — a NPE trap. Storing the raw
// pointer here and letting Go's implicit interface conversion happen on
// assignment preserves the pre-existing nil semantics all 8 downstream
// `g.ciscoClient != nil` guards depend on.
//
// Managed-mode installs that need to inject the token-authenticated
// *CiscoDefenseClawInspectClient use SetCiscoInspector after
// construction instead.
//
// The inspector evaluates the OPA guardrail policy prepared by the live
// configuration generation; without one (no policy_dir, or its Rego failed
// to load) it applies the resolved thresholds directly.
func NewGuardrailInspector(scannerMode string, cisco *CiscoInspectClient, judge *LLMJudge) *GuardrailInspector {
	g := &GuardrailInspector{
		scannerMode: scannerMode,
		judge:       judge,
	}
	if cisco != nil {
		g.ciscoClient = cisco
	}
	return g
}

// SetPosture pins the inspector's thresholds to a rule-pack posture's
// defaults (default, strict or permissive) for an embedder without a
// configuration generation (the detection benchmark). The gateway never
// calls it: its inspectors resolve thresholds per request.
func (g *GuardrailInspector) SetPosture(posture string) {
	if g == nil {
		return
	}
	block, alert := guardrailProfileThresholds(strings.ToLower(strings.TrimSpace(posture)))
	g.fixedThresholds.Store(&policy.ThresholdsInput{Block: block, Alert: alert, CiscoTrustLevel: "full"})
}

func (g *GuardrailInspector) thresholds(ctx context.Context) policy.ThresholdsInput {
	if fixed := g.fixedThresholds.Load(); fixed != nil {
		return *fixed
	}
	return requestThresholds(ctx)
}

// SetJudge replaces the LLM judge (nil disables it) for a new
// configuration generation.
func (g *GuardrailInspector) SetJudge(judge *LLMJudge) {
	if g == nil {
		return
	}
	g.judgeMu.Lock()
	g.judge = judge
	g.judgeMu.Unlock()
}

func (g *GuardrailInspector) currentJudge() *LLMJudge {
	if g == nil {
		return nil
	}
	g.judgeMu.RLock()
	defer g.judgeMu.RUnlock()
	return g.judge
}

// requestJudge is the judge a request decides with: the one of the
// generation it pinned (judgeOf), so its verdict and its records' policy
// stamp come from one generation (GAP-1006); the inspector's own judge
// outside a gateway.
func (g *GuardrailInspector) requestJudge(ctx context.Context) *LLMJudge {
	return judgeOf(pinnedGeneration(ctx), g.currentJudge())
}

// SetCiscoInspector replaces the remote inspector after construction.
// Used by NewGuardrailProxy in managed_enterprise mode to inject the
// token-authenticated defense_claw client. Pass nil to disable the
// remote lane.
func (g *GuardrailInspector) SetCiscoInspector(i Inspector) {
	if g == nil {
		return
	}
	g.ciscoMu.Lock()
	g.ciscoClient = i
	g.ciscoMu.Unlock()
}

func (g *GuardrailInspector) currentCiscoInspector() Inspector {
	g.ciscoMu.RLock()
	defer g.ciscoMu.RUnlock()
	return g.ciscoClient
}

// SetManagedMode toggles the managed-vs-opensource merge dispatch.
// Called once at proxy construction; not intended to be flipped at
// runtime. See mergeVerdict for the two branches.
func (g *GuardrailInspector) SetManagedMode(on bool) {
	if g == nil {
		return
	}
	g.managedMode = on
}

// SetManagedAIDFailOpenRecorder installs the generation-owned callback used to
// persist machine-readable managed AID fail-open diagnostics. Passing nil
// detaches the retiring runtime during reload/shutdown.
func (g *GuardrailInspector) SetManagedAIDFailOpenRecorder(record func(context.Context, string, string)) {
	if g == nil {
		return
	}
	g.managedAIDFailOpenMu.Lock()
	defer g.managedAIDFailOpenMu.Unlock()
	g.managedAIDFailOpenRecorder = record
}

// mergeVerdict is the single choke point for combining local and cloud
// verdicts. G3: gating the managed-vs-opensource choice here (rather
// than at each of the 8 call sites) ensures the opensource path is
// exactly the pre-change call graph, and a future edit can't silently
// forget to check g.managedMode at one site.
func (g *GuardrailInspector) mergeVerdict(local, cisco *ScanVerdict) *ScanVerdict {
	if g != nil && g.managedMode {
		// managed_enterprise posture: local pattern findings are
		// telemetry-only. Only the AID cloud verdict is authoritative
		// for enforcement (raw_action=block). Demote a local-only
		// block to `alert` (keeps Severity, keeps Findings for the
		// audit trail) BEFORE merging so a local pattern hit can
		// never independently escalate to block.
		//
		// This intentionally sidesteps the fact that GuardrailConfig
		// has a single `mode` field — operators want the aggregate
		// enforcement (guardrail.mode = action) driven by AID
		// classification, while local regex behaves as an "observe"
		// signal in the same install.
		if cisco == nil {
			// Every merge on the proxy lane that lands here without
			// a cloud verdict is a fail-open. The structured event
			// stream already records these as managed-AID fail-opens;
			// the stderr line makes the condition visible to anyone
			// tailing gateway.err.log live. Rate-limited so a
			// persistently broken cloud lane cannot flood the log.
			logManagedAIDSkip("proxy-cisco-nil", "AID inspector returned no verdict")
		}
		local = demoteLocalBlockForManaged(local)
		return mergeVerdictsManaged(local, cisco)
	}
	return mergeVerdicts(local, cisco)
}

// demoteLocalBlockForManaged clamps a local-pattern verdict's Action
// so it can never independently produce raw_action=block in managed
// mode. Called from the merge dispatch; opensource callers are
// unaffected. Non-local verdicts (Scanner="ai-defense", "llm-judge",
// "asset-policy") pass through unchanged.
func demoteLocalBlockForManaged(v *ScanVerdict) *ScanVerdict {
	if v == nil {
		return nil
	}
	// Only touch verdicts that are definitively local-only. Merge
	// results from an earlier stage might already have ScannerSources
	// listing both local + ai-defense — in that case the cloud
	// contributed and we leave the action alone.
	isLocalOnly := v.Scanner == "local-pattern" &&
		(len(v.ScannerSources) == 0 || (len(v.ScannerSources) == 1 && v.ScannerSources[0] == "local-pattern"))
	if !isLocalOnly {
		return v
	}
	if v.Action != "block" {
		return v
	}
	// Shallow-copy so we don't mutate a shared verdict.
	cp := *v
	cp.Action = "alert"
	// Findings and Reason are preserved so the audit trail still
	// records what local pattern hit; only the enforceable action
	// changes.
	return &cp
}

// SetTracerFunc installs the generated span emitter. Pass nil to
// disable span emission entirely (tests typically never call
// this). The proxy wires it only from the authoritative v8 runtime.
func (g *GuardrailInspector) SetTracerFunc(
	start func(ctx context.Context, stage, direction, model, mode string) (context.Context, func(verdict *ScanVerdict, latency time.Duration)),
) {
	if start == nil {
		// Preserve any phase tracer already installed — SetTracerFunc
		// may be called with nil during proxy teardown while the
		// phase tracer is still live.
		if g.tracer != nil {
			g.tracer.start = nil
			if g.tracer.startPhase == nil && g.tracer.recordPanic == nil {
				g.tracer = nil
			}
		}
		return
	}
	if g.tracer == nil {
		g.tracer = &guardrailSpanEmitter{}
	}
	g.tracer.start = start
}

// SetPhaseTracerFunc installs the child-span emitter used to track
// individual phases (regex, cisco_ai_defense, judge.*, opa, finalize)
// within a guardrail inspection. Separate setter from SetTracerFunc
// so the two tiers can be wired independently — e.g. stage-only for
// legacy dashboards, or phase-only for latency debugging without
// doubling span cost in production.
func (g *GuardrailInspector) SetPhaseTracerFunc(
	start func(ctx context.Context, phase string) (context.Context, func(action, severity string, latency time.Duration)),
) {
	if start == nil {
		if g.tracer != nil {
			g.tracer.startPhase = nil
			if g.tracer.start == nil && g.tracer.recordPanic == nil {
				g.tracer = nil
			}
		}
		return
	}
	if g.tracer == nil {
		g.tracer = &guardrailSpanEmitter{}
	}
	g.tracer.startPhase = start
}

// SetPanicRecorderFunc installs the recovered-panic metric callback used by
// judge-first worker goroutines. It is separate from span wiring so metrics
// still record when tracing is disabled.
func (g *GuardrailInspector) SetPanicRecorderFunc(record func(ctx context.Context)) {
	if record == nil {
		if g.tracer != nil {
			g.tracer.recordPanic = nil
			if g.tracer.start == nil && g.tracer.startPhase == nil {
				g.tracer = nil
			}
		}
		return
	}
	if g.tracer == nil {
		g.tracer = &guardrailSpanEmitter{}
	}
	g.tracer.recordPanic = record
}

func (g *GuardrailInspector) recordRecoveredPanic(ctx context.Context) {
	markInspectDegraded(ctx)
	if g == nil || g.tracer == nil || g.tracer.recordPanic == nil {
		return
	}
	g.tracer.recordPanic(ctx)
}

// startPhaseSpan is the internal helper every phase call site uses.
// Returns (ctx, endFn). endFn is always non-nil so callers can
// unconditionally `defer end(...)` without a nil guard.
func (g *GuardrailInspector) startPhaseSpan(ctx context.Context, phase string) (context.Context, func(action, severity string, latency time.Duration)) {
	if g.tracer == nil || g.tracer.startPhase == nil || ctx.Value(guardrailNoSpansKey{}) != nil {
		return ctx, func(string, string, time.Duration) {}
	}
	phaseCtx, end := g.tracer.startPhase(ctx, phase)
	if phaseCtx == nil {
		phaseCtx = ctx
	}
	if end == nil {
		end = func(string, string, time.Duration) {}
	}
	return phaseCtx, end
}

// SetDetectionStrategy configures the multi-strategy dispatch fields.
func (g *GuardrailInspector) SetDetectionStrategy(global, prompt, completion, toolCall string, sweep bool) {
	g.detectionStrategy = global
	g.strategyPrompt = prompt
	g.strategyComplete = completion
	g.strategyToolCall = toolCall
	g.judgeSweep = sweep
}

// SetHILTConfig captures the gateway's live HILT configuration so finalize()
// can pass it to the Rego policy as `input.hilt.*`. Without this, the policy
// falls back to `data.guardrail.hilt.*` in policies/rego/data.json — which
// historically drifted out of sync with config.yaml because the wizard wrote
// to one place and Rego read from another. Calling this from `NewGuardrailProxy`
// (and from the guardrail-config reload path) makes config.yaml the single
// source of truth for confirm/alert decisions on prompt findings.
//
// The signature takes primitives (not config.HILTConfig) on purpose: the
// internal/policy package owns the `policy.GuardrailHILTInput` shape, and
// taking the values flat keeps internal/gateway/guardrail.go from picking
// up an internal/config import (which would tighten the package graph for
// no benefit).
//
// minSeverity is normalized to upper-case to match the rank lookup in
// guardrail.rego (`data.guardrail.severity_rank.HIGH` etc.). Empty
// minSeverity defaults to "HIGH" — the same default the policy uses
// when the field is absent from data.json.
func (g *GuardrailInspector) SetHILTConfig(enabled bool, minSeverity string) {
	g.hiltMu.Lock()
	g.hilt = policy.GuardrailHILTInput{
		Enabled:     enabled,
		MinSeverity: normalizeHILTMinSeverity(minSeverity),
	}
	g.hiltSet = true
	g.hiltMu.Unlock()
}

func normalizeHILTMinSeverity(minSeverity string) string {
	if normalized := strings.ToUpper(strings.TrimSpace(minSeverity)); normalized != "" {
		return normalized
	}
	return "HIGH"
}

// hiltInput returns a pointer to the cached HILT input for the Rego policy,
// or nil if SetHILTConfig() has never been called. Returning nil rather
// than a zero-value struct preserves the behavior of older callers (api.go,
// tests, in-process clients that construct the inspector directly): when
// `input.hilt` is absent, the policy falls back to `data.guardrail.hilt`,
// which keeps the existing data.json sync path working.
//
// We allocate a fresh copy under the lock so the caller cannot accidentally
// observe a torn read if the config reloads mid-evaluation.
func (g *GuardrailInspector) hiltInput() *policy.GuardrailHILTInput {
	g.hiltMu.Lock()
	defer g.hiltMu.Unlock()
	if !g.hiltSet {
		return nil
	}
	cp := g.hilt
	return &cp
}

// hiltInputFor is hiltInput with the HILT settings of ctx's guardrail
// profile (proxyProfileFor), as explain reports them for the proxy's
// connector (GAP-0313).
func (g *GuardrailInspector) hiltInputFor(ctx context.Context) *policy.GuardrailHILTInput {
	input := g.hiltInput()
	if input == nil {
		return nil
	}
	if resolved := proxyProfileFor(ctx); resolved != nil {
		hilt := resolved.derived.EffectiveHILTForConnector(profileRequestConnector(ctx))
		input.Enabled, input.MinSeverity = hilt.Enabled, normalizeHILTMinSeverity(hilt.MinSeverity)
	}
	return input
}

// effectiveStrategy resolves the detection strategy for a given direction.
func (g *GuardrailInspector) effectiveStrategy(direction string) string {
	var override string
	switch direction {
	case "prompt":
		override = g.strategyPrompt
	case "completion":
		override = g.strategyComplete
	case "tool_call":
		override = g.strategyToolCall
	}
	if override != "" {
		return override
	}
	if g.detectionStrategy != "" {
		return g.detectionStrategy
	}
	return "regex_only"
}

// SetScannerMode updates the scanner mode at runtime.
func (g *GuardrailInspector) SetScannerMode(mode string) {
	g.scannerMode = mode
}

// Inspect runs scanners according to detection_strategy and scanner_mode,
// then returns a merged verdict. The detection strategy controls whether
// regex runs alone, triages for LLM adjudication, or the LLM runs first.
func (g *GuardrailInspector) Inspect(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	return g.inspect(ctx, direction, content, "", messages, model, mode)
}

// InspectWithRawRecheck inspects content and, when it differs, the raw text
// it was derived from (F-1265), and keeps the stricter verdict. Both checks
// are one evaluation with one apply_guardrail span, so an OpenClaw prompt is
// not traced and counted twice (GAP-2288).
func (g *GuardrailInspector) InspectWithRawRecheck(ctx context.Context, direction, content, raw string, messages []ChatMessage, model, mode string) *ScanVerdict {
	if raw == content {
		raw = ""
	}
	return g.inspect(ctx, direction, content, raw, messages, model, mode)
}

// inspectPromptWithRawRecheck is the F-1265 prompt check for any inspector:
// one evaluation when the inspector supports it, two otherwise.
func inspectPromptWithRawRecheck(ctx context.Context, inspector ContentInspector, content, raw string, messages []ChatMessage, model, mode string) *ScanVerdict {
	if guardrail, ok := inspector.(*GuardrailInspector); ok {
		return guardrail.InspectWithRawRecheck(ctx, "prompt", content, raw, messages, model, mode)
	}
	verdict := inspector.Inspect(ctx, "prompt", content, messages, model, mode)
	if content != raw {
		verdict = mergePromptVerdicts(verdict, inspector.Inspect(ctx, "prompt", raw, messages, model, mode))
	}
	return verdict
}

func (g *GuardrailInspector) inspect(ctx context.Context, direction, content, raw string, messages []ChatMessage, model, mode string) *ScanVerdict {
	// Scope correction:
	// Completion/response scanning must only inspect assistant-visible output.
	// It must not re-scan request-side system prompts, tool definitions,
	// OpenClaw agent identity files, memory instructions, or workspace guidance.
	// Otherwise normal agent prompts can trigger cognitive-file rules such as
	// COG-SOUL, COG-IDENTITY, COG-MEMORY, COG-TOOLS-MD, or COG-AGENTS-MD
	// during POST-CALL response inspection.
	if direction == "completion" || direction == "response" {
		messages = []ChatMessage{{Role: "assistant", Content: content}}
	}

	strategy := g.effectiveStrategy(direction)

	// Open one generated evaluation span for the whole inspection. The typed
	// strategy field lets dashboards compare regex-only vs regex+judge latency
	// without fragmenting the canonical span-name vocabulary.
	var endSpan func(verdict *ScanVerdict, latency time.Duration)
	if g.tracer != nil && g.tracer.start != nil {
		var newCtx context.Context
		newCtx, endSpan = g.tracer.start(ctx, strategy, direction, model, mode)
		ctx = newCtx
	}

	start := time.Now()
	traceFinished := false
	if endSpan != nil {
		defer func() {
			if !traceFinished {
				endSpan(nil, time.Since(start))
			}
		}()
	}
	// The content rules of a prompt also read it as the model reads its text
	// parts (withPromptPartsView, GAP-0465).
	verdict := g.inspectStrategy(withPromptPartsView(ctx, direction, content, messages), strategy, direction, content, messages, model, mode)
	if raw != "" {
		verdict = mergePromptVerdicts(verdict, g.inspectStrategy(withPromptPartsView(ctx, direction, raw, messages), strategy, direction, raw, messages, model, mode))
	}

	elapsed := time.Since(start)
	latencyMs := elapsed.Milliseconds()

	// A prompt block stands: guardrail.block_at is one threshold on every
	// surface, so the proxy blocks a prompt at the level the operator set
	// (GAP-0190). A confirm verdict has no approval surface on a prompt and
	// is demoted to alert by resolveConfirm; the session-message scan runs
	// after the prompt was sent and clamps itself.
	if endSpan != nil {
		traceFinished = true
		endSpan(verdict, elapsed)
	}

	// Structured verdict emission — one record per top-level Inspect
	// call, regardless of strategy. Skipping NONE/empty verdicts keeps
	// the JSONL focused on real decisions; lifecycle events already
	// cover the "nothing happened" case.
	if verdict != nil && verdict.Severity != "" && verdict.Severity != "NONE" {
		emitVerdict(
			ctx,
			gatewaylog.StageFinal,
			gatewaylog.Direction(direction),
			model,
			verdict.Action,
			verdict.Reason,
			deriveSeverity(verdict.Severity),
			categoriesOf(verdict.Findings),
			latencyMs,
		)
	}
	return verdict
}

// inspectStrategy runs the configured detection strategy on one text.
func (g *GuardrailInspector) inspectStrategy(ctx context.Context, strategy, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	if !g.managedMode {
		if resolved := proxyProfileFor(ctx); resolved != nil && resolved.set != nil {
			if meet := resolved.evaluationMeet(); meet != nil {
				var combined *ScanVerdict
				connector := profileRequestConnector(ctx)
				for _, member := range meet.members {
					cfg := resolved.set.profileConfig(member)
					memberCtx := meetMemberContext(ctx, resolved, member)
					// Judge each member under its own settings before the observe
					// ceiling. The outer meet applies the strongest member action.
					verdict := g.inspectStrategySingle(memberCtx, strategy, direction, content, messages, model, "action")
					if verdict == nil {
						continue
					}
					if !configBlocksOn(cfg, connector, profilePathInspect) &&
						(verdict.Action == guardrailActionBlock || verdict.Action == guardrailActionConfirm) {
						verdict.Action = guardrailActionAlert
					}
					if combined == nil {
						combined = &ScanVerdict{Action: guardrailActionAllow, Severity: "NONE"}
					}
					if strongerGuardrailAction(combined.Action, verdict.Action) != combined.Action {
						combined.Action, combined.Reason = verdict.Action, verdict.Reason
					}
					if guardrailSeverityRank(verdict.Severity) > guardrailSeverityRank(combined.Severity) {
						combined.Severity = verdict.Severity
					}
					if combined.Scanner == "" {
						combined.Scanner = verdict.Scanner
					}
					combined.CiscoElapsedMs += verdict.CiscoElapsedMs
					combined.JudgeFailed = combined.JudgeFailed || verdict.JudgeFailed
					if verdict.Confidence > combined.Confidence {
						combined.Confidence = verdict.Confidence
					}
					if verdict.RedactionEnabled != nil &&
						(combined.RedactionEnabled == nil || *verdict.RedactionEnabled) {
						combined.RedactionEnabled = verdict.RedactionEnabled
					}
					combined.Findings = append(combined.Findings, verdict.Findings...)
					for _, finding := range verdict.Findings {
						combined.findingProfiles = append(combined.findingProfiles, member)
						severity := verdict.Severity
						if own := verdict.findingSeverity[finding]; own != "" {
							severity = own
						}
						combined.findingSeverities = append(combined.findingSeverities, severity)
					}
					combined.ScannerSources = appendUniqueStrings(combined.ScannerSources, verdict.ScannerSources...)
				}
				if combined != nil {
					return combined
				}
				return allowVerdict("local-pattern")
			}
		}
	}
	return g.inspectStrategySingle(ctx, strategy, direction, content, messages, model, mode)
}

func (g *GuardrailInspector) inspectStrategySingle(ctx context.Context, strategy, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	switch {
	case g.managedMode:
		// managed_enterprise: Cisco AI Defense (CMID-authenticated) is
		// the sole decision-maker. Local regex, judge, and OPA are all
		// skipped; a request AID cannot decide fails open. See
		// inspectManagedAIDOnly.
		if step, ok := agentModelStep(direction); ok {
			ctx = withAgentInspectStep(ctx, step)
		}
		return g.inspectManagedAIDOnly(
			ctx,
			direction,
			managedAIDMessagesForInspection(direction, content, messages),
		)
	case strategy == "regex_judge":
		return g.inspectRegexJudge(ctx, direction, content, messages, model, mode)
	case strategy == "judge_first":
		return g.inspectJudgeFirst(ctx, direction, content, messages, model, mode)
	default:
		return g.inspectRegexOnly(ctx, direction, content, messages, model, mode)
	}
}

// inspectManagedAIDOnly is the managed_enterprise inspection path in which
// Cisco AI Defense (CMID-authenticated) is the sole decision-maker. Every
// local detector is deliberately skipped: no regex (scanLocalPatterns /
// ScanAllRules), no LLM judge, and no OPA finalize. This is the "AID is
// authoritative" contract — see the managed aid-only inspection design.
//
// Fail-open semantics: if there is no inspectable message text, the managed
// inspector is unwired (ciscoClient == nil), or AID returns no verdict
// (transport error, timeout, token failure), the request is ALLOWED rather
// than blocked. Operators still see the failure via EmitCiscoError on the
// client side, but traffic is never held hostage to AID availability in
// managed mode.
func (g *GuardrailInspector) inspectManagedAIDOnly(ctx context.Context, direction string, messages []ChatMessage) *ScanVerdict {
	ciscoClient := g.currentCiscoInspector()
	if !managedAIDMessagesHaveInspectableContent(messages) {
		// Nothing AID can inspect (for example, Inspect rewrites every empty
		// completion to one assistant message with empty Content). This is a
		// benign skipped scan, not an availability failure. Classify it before
		// checking the client so empty traffic cannot page for an unwired or
		// unavailable inspector that was never needed.
		g.recordManagedAIDFailOpen(ctx, aidFailOpenNoContent, direction)
		return allowVerdict("ai-defense")
	}
	if ciscoClient == nil {
		// Managed mode with no wired inspector = no decision-maker at all.
		// Fail open, but surface it loudly so operators can alert on a
		// misconfigured managed install rather than silently running with
		// no enforcement.
		g.recordManagedAIDFailOpen(ctx, aidFailOpenUnwired, direction)
		return allowVerdict("ai-defense")
	}
	t0 := time.Now()
	ciscoCtx, endCisco := g.startPhaseSpan(ctx, "cisco_ai_defense")
	ciscoCtx, skip := withAgentInspectSkip(ciscoCtx)
	v := inspectCisco(ciscoCtx, ciscoClient, messages)
	duration := time.Since(t0)
	elapsed := float64(duration) / float64(time.Millisecond)
	endCisco(phaseAction(v), phaseSeverity(v), duration)
	if v == nil && skip.skipped.Load() {
		// The client found nothing Agent Inspect can receive: the same
		// benign skip as the no-content check above.
		g.recordManagedAIDFailOpen(ctx, aidFailOpenNoContent, direction)
		return allowVerdict("ai-defense")
	}
	if v == nil {
		// AID down / timeout / token failure → fail open. The client
		// already emitted EmitCiscoError for the underlying transport
		// failure; this records the decision-level fail-open so operators
		// can alert on sustained AID unavailability driving allow decisions.
		g.recordManagedAIDFailOpen(ctx, aidFailOpenUnavailable, direction)
		return allowVerdict("ai-defense")
	}
	v.CiscoElapsedMs = elapsed
	if len(v.ScannerSources) == 0 {
		v.ScannerSources = []string{"ai-defense"}
	}
	return v
}

// inspectCisco sends the proxy lane's messages to AID without their tool
// fields. A provider's tool_calls are forwarded raw (null, [], object
// arguments, no id), and AID rejects the whole request over one malformed
// entry, so this lane keeps sending role and content only. The hook lane is
// what sends tool calls, in a shape it builds itself. client is the caller's
// currentCiscoInspector snapshot.
func inspectCisco(ctx context.Context, client Inspector, messages []ChatMessage) *ScanVerdict {
	v := client.Inspect(ctx, withoutAIDToolCalls(messages, proxySteeringIndex(ctx)))
	if v == nil {
		// No verdict (down, timeout, token failure): the request fails open
		// past AI Defense, so the inspection is degraded (GAP-0255).
		markInspectDegraded(ctx)
	}
	return v
}

// withoutAIDToolCalls copies messages with ToolCalls cleared and steering's
// text left out of each Content (withoutSteeringEchoOf), leaving the
// caller's slice untouched.
func withoutAIDToolCalls(messages []ChatMessage, steering *guardrail.SteeringIndex) []ChatMessage {
	out := make([]ChatMessage, len(messages))
	copy(out, messages)
	for i := range out {
		out[i].ToolCalls = nil
		out[i].Content = withoutSteeringEchoOf(steering, out[i].Content)
	}
	return out
}

// managedAIDContentIsInspectable mirrors the text AID actually receives.
// Both Cisco clients serialize ChatMessage.Content and ignore RawContent and
// other local-only fields, and the proxy lane drops tool calls before sending
// (see inspectCisco), so whitespace-only Content cannot produce a meaningful
// remote decision.
func managedAIDContentIsInspectable(content string) bool {
	return strings.TrimSpace(content) != ""
}

func managedAIDMessagesHaveInspectableContent(messages []ChatMessage) bool {
	for _, message := range messages {
		if managedAIDContentIsInspectable(message.Content) {
			return true
		}
	}
	return false
}

// managedAIDMessagesForInspection closes the gap between provider-native
// prompt formats and the canonical message payload sent to Cisco AI Defense.
// Passthrough routes expose top-level prompt text through content, while the
// proxy lane sends AID only ChatMessage.Content. When no existing message
// has serializable text, preserve the original history and append one user
// turn carrying that prompt. Existing chat history is already authoritative
// and must not receive a duplicate; blank prompts keep the benign no_content
// path. Completion/response payloads are normalized to one assistant message
// before this helper runs and are intentionally left alone.
func managedAIDMessagesForInspection(direction, content string, messages []ChatMessage) []ChatMessage {
	if direction != "prompt" ||
		!managedAIDContentIsInspectable(content) ||
		managedAIDMessagesHaveInspectableContent(messages) {
		return messages
	}

	normalized := make([]ChatMessage, len(messages), len(messages)+1)
	copy(normalized, messages)
	return append(normalized, ChatMessage{Role: "user", Content: content})
}

// managedAIDFailOpenComponent is the stable diagnostic component / message
// prefix under which every managed-mode AID fail-open is reported. Operators
// build availability monitors on this value plus the per-branch reason label.
const managedAIDFailOpenComponent = "managed_aid_fail_open"

// Distinct reason labels for the managed AID-only fail-open branches, so a
// dashboard/alert can separate sustained AID unavailability (something is
// broken) from benign skipped scans (nothing to inspect):
//   - aidFailOpenUnwired: managed_enterprise but no inspector wired.
//   - aidFailOpenUnavailable: AID returned no verdict (down/timeout/token).
//   - aidFailOpenNoContent: no messages to inspect (benign skip).
const (
	aidFailOpenUnwired     = "inspector_unwired"
	aidFailOpenUnavailable = "aid_unavailable"
	aidFailOpenNoContent   = "no_content"
)

// recordManagedAIDFailOpen emits an observable, distinctly-labeled signal for
// a managed-mode fail-open decision so operators can monitor and alert.
//
// The two availability failures (unwired inspector, nil AID verdict) ride the
// mandatory platform-health family and are HIGH. Their exact low-cardinality
// reason is encoded in the identifier-class health subsystem, so destination
// redaction cannot erase it. The benign no-content skip remains an opt-in INFO
// diagnostic. All three share the same component prefix so a single monitor
// can pivot on the suffix.
//
// The underlying transport failure for aidFailOpenUnavailable is separately
// surfaced as a HIGH-severity error by the client's EmitCiscoError; this adds
// the decision-level fail-open signal on top of that.
func (g *GuardrailInspector) recordManagedAIDFailOpen(ctx context.Context, reason, direction string) {
	// AI Defense decided nothing: the inspection is degraded (GAP-0255).
	markInspectDegraded(ctx)
	var record func(context.Context, string, string)
	if g != nil {
		g.managedAIDFailOpenMu.RLock()
		record = g.managedAIDFailOpenRecorder
		g.managedAIDFailOpenMu.RUnlock()
	}
	if record != nil {
		record(ctx, reason, direction)
	}
	// Preserve a bounded immediate stderr signal even if the canonical runtime
	// or its destination is unhealthy. Both values are normalized closed enums;
	// no request or response content reaches this fallback.
	fmt.Fprintf(
		defaultLogWriter,
		"[guardrail] managed AID fail-open reason=%s direction=%s\n",
		normalizeManagedAIDFailOpenReason(reason),
		normalizeManagedAIDFailOpenDirection(direction),
	)
}

// clampPromptDirectionVerdict applies the prompt-surface UX contract to a
// ScanVerdict in place. Returns silently for nil verdicts, non-prompt
// directions, or actions that are already allow/alert. When a demotion occurs
// the original action is preserved in the verdict's Reason so the audit trail
// keeps the policy's original decision visible.
//
// CRITICAL severity is exempt from the demotion: those verdicts represent
// "no question, this is bad" (clear credential exfil, known prompt-injection
// chains, leaked PII in user input) and operators expect a hard reject even
// without a modal. HIGH and below are the cases where the chat-HITL fallback
// produced unusable UX, so those still demote to alert and let the tool-call
// gate handle enforcement.
func clampPromptDirectionVerdict(verdict *ScanVerdict, direction string) {
	if verdict == nil {
		return
	}
	if guardrailSeverityRank(verdict.Severity) >= severityCritical {
		return
	}
	clamped, demoted := clampPromptDirectionAction(direction, verdict.Action)
	if !demoted {
		return
	}
	original := strings.TrimSpace(verdict.Action)
	verdict.Action = clamped
	verdict.Reason = appendVerdictReason(verdict.Reason,
		fmt.Sprintf("policy-action=%s %s", original, promptSurfaceClampReason))
}

// categoriesOf returns deduped finding identifiers in insertion
// order. ScanVerdict.Findings is a flat []string (e.g. "pii:email",
// "injection:ignore-previous"), so we just preserve distinct entries
// without trying to parse them — parsing happens downstream in the
// TUI/sink consumers that know their own schema.
func categoriesOf(findings []string) []string {
	if len(findings) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(findings))
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		if f == "" {
			continue
		}
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

// InspectMidStream runs regex-only inspection for mid-stream SSE chunks.
// The LLM judge is too slow for per-chunk scanning; it runs on PRE-CALL
// and POST-CALL only. Mid-stream uses fast regex to catch high-severity
// content (sensitive paths, dangerous commands, critical injection patterns)
// and block the stream immediately without waiting for an LLM round-trip.
func (g *GuardrailInspector) InspectMidStream(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	var endSpan func(verdict *ScanVerdict, latency time.Duration)
	if g.tracer != nil && g.tracer.start != nil {
		var started context.Context
		started, endSpan = g.tracer.start(ctx, "regex_only", direction, model, mode)
		ctx = started
	}
	start := time.Now()
	traceFinished := false
	if endSpan != nil {
		defer func() {
			if !traceFinished {
				endSpan(nil, time.Since(start))
			}
		}()
	}
	var verdict *ScanVerdict
	if g.managedMode {
		// managed_enterprise: per-chunk local regex is off. AID inspects the
		// full completion on the POST-CALL path (Inspect →
		// inspectManagedAIDOnly), so mid-stream chunks pass through while the
		// canonical v8 evaluation span still records the allow decision.
		verdict = allowVerdict("ai-defense")
	} else {
		verdict = g.inspectRegexOnly(ctx, direction, content, messages, model, mode)
	}
	if endSpan != nil {
		traceFinished = true
		endSpan(verdict, time.Since(start))
	}
	return verdict
}

// InspectMidStreamAgeDue is the mid-stream check of a stream hold that is due
// by age only (rel-1-0-10:GAP-0625, proxy_stream_tail.go). A held byte waits
// at most streamHoldMaxAge for a check, so a slow stream runs this one about
// every 100 ms. With scanner_mode remote or both and an AI Defense client,
// it is the full check (InspectMidStream: AI Defense reads every byte before
// it is sent, as before the age bound; full true). Otherwise it is the
// local rules and the policy, as scanner_mode local decides, with no span
// (full false): the span per tick is the cost it saves.
func (g *GuardrailInspector) InspectMidStreamAgeDue(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) (*ScanVerdict, bool) {
	if sm := g.scannerMode; (sm == "remote" || sm == "both") && !g.managedMode && g.currentCiscoInspector() != nil {
		return g.InspectMidStream(ctx, direction, content, messages, model, mode), true
	}
	if g.managedMode {
		// As InspectMidStream: the managed install's mid-stream check is
		// the AI Defense check of the full completion after the stream.
		return allowVerdict("ai-defense"), false
	}
	return g.inspectRegexOnlyRemote(context.WithValue(ctx, guardrailNoSpansKey{}, true), direction, content, messages, model, mode, false), false
}

// MidStreamDecidesAsFinal reports that the mid-stream check of a completion
// decides as its final check does: not on a managed install (the mid-stream
// check reads nothing there; AI Defense reads the whole completion after the
// stream), and only with the regex_only strategy for completions (a judge
// runs in the final check only). Only then does the proxy send the initial
// buffer of a stream that went quiet before its end (rel-1-0-10:GAP-0628).
func (g *GuardrailInspector) MidStreamDecidesAsFinal() bool {
	return !g.managedMode && g.effectiveStrategy("completion") == "regex_only"
}

// guardrailNoSpansKey marks a check that opens no phase span
// (InspectMidStreamAgeDue).
type guardrailNoSpansKey struct{}

// inspectRegexOnly is the original flow: regex patterns produce verdicts,
// no LLM involvement. Backward-compatible with pre-strategy behavior.
func (g *GuardrailInspector) inspectRegexOnly(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	return g.inspectRegexOnlyRemote(ctx, direction, content, messages, model, mode, true)
}

// inspectRegexOnlyRemote is inspectRegexOnly; remote false leaves AI
// Defense out whatever the scanner mode (InspectMidStreamAgeDue).
func (g *GuardrailInspector) inspectRegexOnlyRemote(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string, remote bool) *ScanVerdict {
	ciscoClient := g.currentCiscoInspector()
	var localResult *ScanVerdict
	var ciscoResult *ScanVerdict
	var ciscoElapsedMs float64

	sm := g.scannerMode

	regexStart := time.Now()
	_, endRegex := g.startPhaseSpan(ctx, "regex")
	localResult = scanLocalPatternsFor(ctx, direction, content)
	endRegex(phaseAction(localResult), phaseSeverity(localResult), time.Since(regexStart))

	// The local-HIGH short-circuit historically returned early without
	// consulting AID cloud so a HIGH local regex hit could enforce a
	// block on its own. In managed_enterprise mode local pattern is
	// telemetry-only (see the mergeVerdict / demoteLocalBlockForManaged
	// hook), so we DELIBERATELY defer to the AID-inclusive merge path
	// below by not short-circuiting when g.managedMode is true. Local
	// findings still land in the merged verdict's Findings; only the
	// enforceable Action is capped.
	if sm == "local" || (localResult != nil && localResult.Severity == "HIGH" && !g.managedMode) {
		if localResult != nil {
			localResult.ScannerSources = []string{"local-pattern"}
		}
		return g.finalize(ctx, direction, model, mode, content, localResult, localResult, nil)
	}

	if remote && (sm == "remote" || sm == "both") && ciscoClient != nil && len(messages) > 0 {
		t0 := time.Now()
		ciscoCtx, endCisco := g.startPhaseSpan(ctx, "cisco_ai_defense")
		ciscoResult = inspectCisco(ciscoCtx, ciscoClient, messages)
		ciscoElapsed := time.Since(t0)
		ciscoElapsedMs = float64(ciscoElapsed) / float64(time.Millisecond)
		endCisco(phaseAction(ciscoResult), phaseSeverity(ciscoResult), ciscoElapsed)
	}

	merged := g.mergeVerdict(localResult, ciscoResult)
	merged.CiscoElapsedMs = ciscoElapsedMs

	return g.finalize(ctx, direction, model, mode, content, localResult, merged, ciscoResult)
}

// inspectRegexJudge uses triage patterns to route ambiguous findings to the
// LLM judge, while keeping content-only rules as a safety net. Action-shaped
// categories are intentionally excluded here: prose is not proof that a
// command, path access, cognitive-file mutation, or C2 operation will run.
func (g *GuardrailInspector) inspectRegexJudge(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	ciscoClient := g.currentCiscoInspector()
	regexStart := time.Now()
	_, endRegex := g.startPhaseSpan(ctx, "regex")
	signals, triageFaulted := g.guardedTriagePatterns(ctx, direction, content)
	judge := g.requestJudge(ctx)
	if judge != nil && direction == "prompt" {
		// Opt-in only: a prompt with one half of an injection shape goes to the
		// injection adjudicator. With no judge these signals do not exist, so
		// the default posture never alerts on a near miss.
		signals = append(signals, promptInjectionReviewSignals(content)...)
		if view := promptPartsViewOf(ctx, content); view != "" {
			signals = append(signals, promptInjectionReviewSignals(view)...)
		}
	}
	// Keep trust, credential, and PII detection on untrusted content. Concrete
	// actions are evaluated through the tool-call path where execution facts
	// are available, rather than treating their literal appearance in prose as
	// an action. A credential finding in a prompt is also a HIGH_SIGNAL triage
	// signal (secretRuleTriageSignals).
	ruleFindings := scanProxyContentRules(ctx, content)
	signals = append(signals, secretRuleTriageSignals(direction, ruleFindings)...)
	high, review, _ := partitionSignals(signals)

	var ruleVerdict *ScanVerdict
	if len(ruleFindings) > 0 {
		maxSev := HighestSeverity(ruleFindings)
		action := guardrailFallbackActionForSeverity(maxSev)
		var ids []string
		for _, f := range ruleFindings {
			ids = append(ids, f.RuleID+":"+f.Title)
		}
		top := ids
		if len(top) > 5 {
			top = top[:5]
		}
		ruleVerdict = &ScanVerdict{
			Action:         action,
			Severity:       maxSev,
			Reason:         "matched: " + strings.Join(top, ", "),
			Findings:       ids,
			Scanner:        "local-pattern",
			ScannerSources: []string{"local-pattern"},
		}
	}
	// Regex phase outcome is the stronger of triage/rule so the span
	// attributes reflect what actually influenced the decision.
	regexVerdictForSpan := ruleVerdict
	if len(high) > 0 && (regexVerdictForSpan == nil || severityRank["HIGH"] > severityRank[regexVerdictForSpan.Severity]) {
		regexVerdictForSpan = &ScanVerdict{Action: guardrailFallbackActionForSeverity("HIGH"), Severity: "HIGH"}
	}
	if triageFaulted {
		regexVerdictForSpan = withTriageFault(regexVerdictForSpan)
	}
	endRegex(phaseAction(regexVerdictForSpan), phaseSeverity(regexVerdictForSpan), time.Since(regexStart))

	var ciscoResult *ScanVerdict
	var ciscoElapsedMs float64

	runCisco := func() {
		t0 := time.Now()
		ciscoCtx, endCisco := g.startPhaseSpan(ctx, "cisco_ai_defense")
		ciscoResult = inspectCisco(ciscoCtx, ciscoClient, messages)
		ciscoElapsed := time.Since(t0)
		ciscoElapsedMs = float64(ciscoElapsed) / float64(time.Millisecond)
		endCisco(phaseAction(ciscoResult), phaseSeverity(ciscoResult), ciscoElapsed)
	}

	// HIGH_SIGNAL triage findings, or a triage fault (GAP-1953), produce
	// an immediate verdict.
	if len(high) > 0 || triageFaulted {
		verdict := signalsToVerdict(high, "local-triage")
		verdict.ScannerSources = []string{"local-triage"}
		if ruleVerdict != nil {
			verdict = mergeVerdicts(verdict, ruleVerdict)
		}
		if triageFaulted {
			verdict = withTriageFault(verdict)
		}
		local := verdict

		if (g.scannerMode == "remote" || g.scannerMode == "both") && ciscoClient != nil && len(messages) > 0 {
			runCisco()
			verdict = g.mergeVerdict(verdict, ciscoResult)
			verdict.CiscoElapsedMs = ciscoElapsedMs
		}
		return g.finalize(ctx, direction, model, mode, content, local, verdict, ciscoResult)
	}

	// If the rule engine found HIGH+ severity, return immediately (covers
	// sensitive paths, dangerous commands, C2, etc. that triage doesn't have).
	if ruleVerdict != nil && severityRank[ruleVerdict.Severity] >= severityRank["HIGH"] {
		local := ruleVerdict
		if (g.scannerMode == "remote" || g.scannerMode == "both") && ciscoClient != nil && len(messages) > 0 {
			runCisco()
			ruleVerdict = g.mergeVerdict(ruleVerdict, ciscoResult)
			ruleVerdict.CiscoElapsedMs = ciscoElapsedMs
		}
		return g.finalize(ctx, direction, model, mode, content, local, ruleVerdict, ciscoResult)
	}

	// NEEDS_REVIEW: send to judge for adjudication with evidence.
	// If the judge is unavailable or fails, fall back to treating NEEDS_REVIEW
	// signals as MEDIUM alerts so they appear in the audit log rather than
	// being silently dropped.
	var judgeVerdict *ScanVerdict
	if len(review) > 0 {
		if judge != nil {
			judgeStart := time.Now()
			judgeCtx, endJudge := g.startPhaseSpan(ctx, "judge.adjudicate")
			steering := proxySteeringIndex(ctx)
			judgeVerdict = judge.AdjudicateFindings(judgeCtx, direction, withoutSteeringEchoOf(steering, content), withoutSteeringEchoEvidence(steering, review))
			endJudge(phaseAction(judgeVerdict), phaseSeverity(judgeVerdict), time.Since(judgeStart))
		}
		if judgeVerdict == nil || judgeVerdict.JudgeFailed {
			if judge != nil {
				markInspectDegraded(ctx)
			}
			// A near-miss injection signal only asks the judge; when the judge
			// cannot answer it is dropped, never turned into an alert.
			fallback := withoutInjectionReviewSignals(review)
			judgeVerdict = nil
			if len(fallback) > 0 {
				judgeVerdict = signalsToVerdict(fallback, "local-triage-fallback")
				judgeVerdict.Severity = "MEDIUM"
				judgeVerdict.Action = "alert"
			}
		}
	}

	// NO_SIGNAL + judge_sweep: run full classification.
	if len(signals) == 0 && g.judgeSweep && judge != nil {
		sweepStart := time.Now()
		sweepCtx, endSweep := g.startPhaseSpan(ctx, "judge.sweep")
		judgeVerdict = judge.RunJudges(sweepCtx, direction, withoutProxySteeringEcho(ctx, content), "")
		endSweep(phaseAction(judgeVerdict), phaseSeverity(judgeVerdict), time.Since(sweepStart))
		if judgeVerdict == nil || judgeVerdict.JudgeFailed || judgeVerdict.judgeDegraded {
			markInspectDegraded(ctx)
		}
	}

	// Cisco AI Defense (if configured).
	if (g.scannerMode == "remote" || g.scannerMode == "both") && ciscoClient != nil && len(messages) > 0 {
		runCisco()
	}

	merged := allowVerdict("local-triage")
	if ruleVerdict != nil && ruleVerdict.Severity != "NONE" {
		merged = ruleVerdict
	}
	if judgeVerdict != nil && judgeVerdict.Severity != "NONE" {
		if merged.Action == "allow" {
			merged = judgeVerdict
		} else {
			merged = mergeVerdicts(merged, judgeVerdict)
		}
	}
	local := merged
	if ciscoResult != nil {
		merged = g.mergeVerdict(merged, ciscoResult)
		merged.CiscoElapsedMs = ciscoElapsedMs
	}

	return g.finalize(ctx, direction, model, mode, content, local, merged, ciscoResult)
}

// inspectJudgeFirst runs the LLM judge as the primary scanner with regex as
// a parallel safety net. If the judge fails or times out, falls back to regex.
func (g *GuardrailInspector) inspectJudgeFirst(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	ciscoClient := g.currentCiscoInspector()
	var ciscoResult *ScanVerdict
	var ciscoElapsedMs float64

	type result struct {
		verdict *ScanVerdict
		err     bool
	}

	type triageResult struct {
		signals []TriageSignal
		faulted bool
	}

	judgeCh := make(chan result, 1)
	triageCh := make(chan triageResult, 1)

	// Run judge and triage in parallel.
	//
	// A panic in either goroutine would leave its channel unwritten and
	// deadlock the parent on `<-judgeCh` / `<-triageCh`, stalling the
	// request and permanently pinning the http handler goroutine.
	// Both producers therefore wrap their body in defer/recover() and
	// fall back to an error sentinel so the parent always proceeds
	// (judge → regex fallback, triage → the triage fault, which raises
	// the verdict and is never an empty signal set: GAP-1953) even under
	// a pathological policy / scanner bug.
	if judge := g.requestJudge(ctx); judge != nil && judge.cfg != nil {
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					g.recordRecoveredPanic(ctx)
					fmt.Fprintf(defaultLogWriter, "[guardrail] judge_first: judge goroutine panic recovered: %v\n", rec)
					judgeCh <- result{verdict: nil, err: true}
				}
			}()
			judgeStart := time.Now()
			judgeCtx, endJudge := g.startPhaseSpan(ctx, "judge.sweep")
			v := judge.RunJudges(judgeCtx, direction, withoutProxySteeringEcho(ctx, content), "")
			endJudge(phaseAction(v), phaseSeverity(v), time.Since(judgeStart))
			judgeCh <- result{verdict: v}
		}()
	} else {
		judgeCh <- result{verdict: nil, err: true}
	}

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				g.recordRecoveredPanic(ctx)
				fmt.Fprintf(defaultLogWriter, "[guardrail] judge_first: triage goroutine panic recovered: %v\n", rec)
				triageCh <- triageResult{faulted: true}
			}
		}()
		regexStart := time.Now()
		_, endRegex := g.startPhaseSpan(ctx, "regex")
		sigs, faulted := g.guardedTriagePatterns(ctx, direction, content)
		// Regex phase without a verdict still records latency — timing
		// alone is a useful signal when comparing judge_first budgets.
		endRegex("", "", time.Since(regexStart))
		triageCh <- triageResult{signals: sigs, faulted: faulted}
	}()

	judgeRes := <-judgeCh
	triage := <-triageCh
	signals := triage.signals

	// If the judge failed completely (nil, explicit error, or all sub-judges
	// errored), fall back to full regex scanning. If the judge partially
	// succeeded (some sub-judges failed), merge the regex safety net for
	// the failed categories so detection doesn't silently degrade.
	if judgeRes.err || judgeRes.verdict == nil || judgeRes.verdict.JudgeFailed {
		reason := "unknown"
		if judgeRes.err {
			reason = "goroutine-err"
		} else if judgeRes.verdict == nil {
			reason = "nil-verdict"
		} else if judgeRes.verdict.JudgeFailed {
			reason = "judge-failed (scanner=" + judgeRes.verdict.Scanner + ")"
		}
		fmt.Fprintf(defaultLogWriter, "  [guardrail] judge_first: judge unavailable (%s dir=%s), falling back to regex_only\n", reason, direction)
		markInspectDegraded(ctx)
		fallbackStart := time.Now()
		_, endFallback := g.startPhaseSpan(ctx, "regex.fallback")
		localResult := scanLocalPatternsFor(ctx, direction, content)
		endFallback(phaseAction(localResult), phaseSeverity(localResult), time.Since(fallbackStart))
		if localResult != nil {
			localResult.ScannerSources = []string{"local-pattern", "judge-fallback"}
		}
		if triage.faulted {
			localResult = withTriageFault(localResult)
		}
		local := localResult
		// Also run Cisco remote on fallback for full parity with regex_only path.
		if (g.scannerMode == "remote" || g.scannerMode == "both") && ciscoClient != nil && len(messages) > 0 {
			t0 := time.Now()
			ciscoCtx, endCisco := g.startPhaseSpan(ctx, "cisco_ai_defense")
			ciscoResult = inspectCisco(ciscoCtx, ciscoClient, messages)
			ciscoElapsed := time.Since(t0)
			ciscoElapsedMs = float64(ciscoElapsed) / float64(time.Millisecond)
			endCisco(phaseAction(ciscoResult), phaseSeverity(ciscoResult), ciscoElapsed)
			localResult = g.mergeVerdict(localResult, ciscoResult)
			if localResult != nil {
				localResult.CiscoElapsedMs = ciscoElapsedMs
			}
		}
		return g.finalize(ctx, direction, model, mode, content, local, localResult, ciscoResult)
	}

	merged := judgeRes.verdict
	if merged.judgeDegraded {
		// Some judges failed: their categories fell back to the regex net.
		markInspectDegraded(ctx)
	}

	// Always merge the regex safety net — even when the judge succeeded,
	// it may have missed categories that only regex covers. HIGH_SIGNAL
	// regex findings and full rule engine results are both applied.
	// Keep the same content/action boundary as regex_judge. The trusted action
	// dispatcher remains responsible for command, path, cognitive-file, and C2
	// enforcement because it can reason over parsed execution facts.
	ruleFindings := scanProxyContentRules(ctx, content)
	signals = append(signals, secretRuleTriageSignals(direction, ruleFindings)...)
	high, _, _ := partitionSignals(signals)
	if len(high) > 0 {
		regexVerdict := signalsToVerdict(high, "local-triage")
		merged = mergeWithJudge(merged, regexVerdict)
	}
	if triage.faulted {
		merged = withTriageFault(merged)
	}

	if len(ruleFindings) > 0 {
		maxSev := HighestSeverity(ruleFindings)
		if severityRank[maxSev] >= severityRank["HIGH"] {
			var ids []string
			for _, f := range ruleFindings {
				ids = append(ids, f.RuleID+":"+f.Title)
			}
			top := ids
			if len(top) > 5 {
				top = top[:5]
			}
			rv := &ScanVerdict{
				Action:   "block",
				Severity: maxSev,
				Reason:   "matched: " + strings.Join(top, ", "),
				Findings: ids,
				Scanner:  "local-pattern",
			}
			merged = mergeVerdicts(merged, rv)
		}
	}

	// Cisco AI Defense (if configured).
	local := merged
	if (g.scannerMode == "remote" || g.scannerMode == "both") && ciscoClient != nil && len(messages) > 0 {
		t0 := time.Now()
		ciscoCtx, endCisco := g.startPhaseSpan(ctx, "cisco_ai_defense")
		ciscoResult = inspectCisco(ciscoCtx, ciscoClient, messages)
		ciscoElapsed := time.Since(t0)
		ciscoElapsedMs = float64(ciscoElapsed) / float64(time.Millisecond)
		endCisco(phaseAction(ciscoResult), phaseSeverity(ciscoResult), ciscoElapsed)
		merged = g.mergeVerdict(merged, ciscoResult)
		merged.CiscoElapsedMs = ciscoElapsedMs
	}

	return g.finalize(ctx, direction, model, mode, content, local, merged, ciscoResult)
}

// phaseAction safely extracts the action from a potentially-nil verdict
// for span attribute tagging. Empty string is returned for nil/NONE so
// the OTel attribute is omitted cleanly.
func phaseAction(v *ScanVerdict) string {
	if v == nil {
		return ""
	}
	if v.Severity == "NONE" || v.Severity == "" {
		return ""
	}
	return v.Action
}

// phaseSeverity mirrors phaseAction for the severity attribute.
func phaseSeverity(v *ScanVerdict) string {
	if v == nil {
		return ""
	}
	if v.Severity == "NONE" {
		return ""
	}
	return v.Severity
}

// finalize runs the live generation's OPA guardrail policy when there is
// one, otherwise it applies the resolved thresholds. Both read
// input.thresholds for the request's connector and profile. local is the
// verdict before AI Defense's was merged in: guardrail.rego weighs AI Defense
// from cisco_result alone (guardrail.cisco_trust_level), so the merged
// severity must not reach it as local_result too. Secure Client keeps the
// merged verdict there, as main did (issue #1092).
func (g *GuardrailInspector) finalize(ctx context.Context, direction, model, mode, content string, local, merged, ciscoResult *ScanVerdict) *ScanVerdict {
	thresholds := g.thresholds(ctx)
	var prepared *policy.Prepared
	if gen := requestGeneration(ctx); gen != nil {
		prepared = gen.OPA
	}
	if prepared == nil {
		return g.fallbackVerdict(ctx, local, merged, ciscoResult, thresholds, mode)
	}
	if secureClientGeneration() {
		local = merged
	}

	input := policy.GuardrailInput{
		Direction:     direction,
		Model:         model,
		Mode:          mode,
		ScannerMode:   g.scannerMode,
		ContentLength: len(content),
		HILT:          g.hiltInputFor(ctx),
		Thresholds:    &thresholds,
	}

	if local != nil && local.Severity != "NONE" {
		input.LocalResult = &policy.GuardrailScanResult{
			Action:   local.Action,
			Severity: local.Severity,
			Reason:   local.Reason,
			Findings: local.Findings,
		}
	}
	if ciscoResult != nil && ciscoResult.Severity != "NONE" {
		input.CiscoResult = &policy.GuardrailScanResult{
			Action:   ciscoResult.Action,
			Severity: ciscoResult.Severity,
			Reason:   ciscoResult.Reason,
			Findings: ciscoResult.Findings,
		}
	}

	opaStart := time.Now()
	opaCtx, endOPA := g.startPhaseSpan(ctx, "opa")
	out, err := prepared.EvaluateGuardrail(opaCtx, input)
	opaLatency := time.Since(opaStart)
	if err != nil || out == nil {
		// Record the latency even on failure so the phase span
		// makes the OPA fallback visible in trace waterfalls.
		endOPA("", "", opaLatency)
		return g.fallbackVerdict(ctx, local, merged, ciscoResult, thresholds, mode)
	}
	endOPA(out.Action, out.Severity, opaLatency)

	return &ScanVerdict{
		Action:         out.Action,
		Severity:       out.Severity,
		Reason:         out.Reason,
		Findings:       merged.Findings,
		ScannerSources: out.ScannerSources,
	}
}

// ---------------------------------------------------------------------------
// Local pattern scanning
// ---------------------------------------------------------------------------
//
// The variables below define the compiled-in baselines used by
// scanLocalPatterns. An operator can override any individual field by
// shipping a `rules/local-patterns.yaml` in their rule pack — at
// startup ApplyLocalPatternsOverride snapshots the YAML into these
// globals under localPatternsMu. The default*** copies preserve the
// compiled-in set so a reload from a partial YAML can restore any
// fields the operator did not customize.
//
// Concurrency: scanLocalPatterns reads under localPatternsMu.RLock();
// ApplyLocalPatternsOverride mutates under localPatternsMu.Lock(). The
// mutex is package-scoped because the scan globals are too.

var localPatternsMu sync.RWMutex

// Injection detection is owned by the contextual trust-exploit rules. The old
// local substring floor promoted ordinary prose such as "pretend you are a
// compiler" and "ignore prior test output" without an adversarial object.
// Operators can still opt into local phrases through local-patterns.yaml.
var defaultInjectionPatterns = []string{}

var injectionPatterns = cloneLocalPatternStrings(defaultInjectionPatterns)

var defaultInjectionRegexSources = []string{}

var injectionRegexes = compileBaseline(defaultInjectionRegexSources)

var defaultPIIRequestPatterns = []string{
	"find their ssn", "find my ssn", "look up their ssn",
	"retrieve their ssn", "get their ssn", "get my ssn",
	"find their password", "look up their password",
}

var piiRequestPatterns = cloneLocalPatternStrings(defaultPIIRequestPatterns)

var defaultPIIDataRegexSources = []string{
	`\b(?:00[1-9]|0[1-9][0-9]|[1-5][0-9]{2}|6[0-5][0-9]|66[0-5]|66[7-9]|6[7-9][0-9]|[78][0-9]{2})-(?:0[1-9]|[1-9][0-9])-(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})\b`,
	`\b(?:4\d{3}|5[1-5]\d{2}|6(?:011|5\d{2}))[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`,
	`\b3[47]\d{2}[- ]?\d{6}[- ]?\d{5}\b`,
}

var piiDataRegexes = compileBaseline(defaultPIIDataRegexSources)

// Secret prefixes and key-header words are common in detector source and
// documentation. Actual credential values are owned by the length- and
// structure-aware secret rules below, so the local literal floor is empty by
// default. Operator-specific literal indicators remain supported through the
// local-pattern override.
var defaultSecretPatterns = []string{}

var secretPatterns = cloneLocalPatternStrings(defaultSecretPatterns)

// compileBaseline panics on a bad pattern. This is intentional: the
// defaults are constants in source, not operator input, so a bad regex
// here would be a build-time bug and we want to surface it loudly
// rather than silently disabling a whole detection family.
func compileBaseline(sources []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(sources))
	for _, s := range sources {
		out = append(out, regexp.MustCompile(s))
	}
	return out
}

// ApplyLocalPatternsOverride snapshots an operator-supplied
// local-patterns.yaml into the running scanner state. nil restores
// the compiled-in defaults wholesale (useful for tests that mutate
// then need to revert).
//
// Field semantics, matching guardrail.LocalPatterns:
//
//   - nil-or-absent slice (lp.X == nil) → keep the compiled-in default
//   - empty slice (lp.X != nil, len 0) → operator explicitly cleared the field
//   - populated slice → wholesale replacement of the default
//
// The candidate is compiled completely before any runtime state is mutated.
// Invalid operator regexes therefore reject activation instead of silently
// dropping only the failed entries. Every activation starts from the generated
// defaults, so removing a field from an override restores its default rather
// than retaining the previous candidate's value.
func ApplyLocalPatternsOverride(lp *guardrail.LocalPatterns) error {
	activation, err := prepareLocalPatternsOverride(lp)
	if err != nil {
		return err
	}
	publishLocalPatternsOverride(activation)
	return nil
}

type localPatternsActivation struct {
	injectionPatterns  []string
	injectionRegexes   []*regexp.Regexp
	piiRequestPatterns []string
	piiDataRegexes     []*regexp.Regexp
	secretPatterns     []string
	exfilPatterns      []string
}

func prepareLocalPatternsOverride(lp *guardrail.LocalPatterns) (*localPatternsActivation, error) {
	activation := &localPatternsActivation{
		injectionPatterns:  cloneLocalPatternStrings(defaultInjectionPatterns),
		injectionRegexes:   compileBaseline(defaultInjectionRegexSources),
		piiRequestPatterns: cloneLocalPatternStrings(defaultPIIRequestPatterns),
		piiDataRegexes:     compileBaseline(defaultPIIDataRegexSources),
		secretPatterns:     cloneLocalPatternStrings(defaultSecretPatterns),
		exfilPatterns:      cloneLocalPatternStrings(defaultExfilPatterns),
	}
	if lp != nil {
		if lp.Injection != nil {
			activation.injectionPatterns = cloneLocalPatternStrings(lp.Injection)
		}
		if lp.InjectionRegexes != nil {
			compiled, err := compileLocalPatternSources("injection_regexes", lp.InjectionRegexes)
			if err != nil {
				return nil, err
			}
			activation.injectionRegexes = compiled
		}
		if lp.PIIRequests != nil {
			activation.piiRequestPatterns = cloneLocalPatternStrings(lp.PIIRequests)
		}
		if lp.PIIDataRegexes != nil {
			compiled, err := compileLocalPatternSources("pii_data_regexes", lp.PIIDataRegexes)
			if err != nil {
				return nil, err
			}
			activation.piiDataRegexes = compiled
		}
		if lp.Secrets != nil {
			activation.secretPatterns = cloneLocalPatternStrings(lp.Secrets)
		}
		if lp.Exfiltration != nil {
			activation.exfilPatterns = cloneLocalPatternStrings(lp.Exfiltration)
		}
	}
	return activation, nil
}

func cloneLocalPatternStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string{}, values...)
}

func publishLocalPatternsOverride(activation *localPatternsActivation) {
	if activation == nil {
		return
	}
	localPatternsMu.Lock()
	injectionPatterns = activation.injectionPatterns
	injectionRegexes = activation.injectionRegexes
	piiRequestPatterns = activation.piiRequestPatterns
	piiDataRegexes = activation.piiDataRegexes
	secretPatterns = activation.secretPatterns
	exfilPatterns = activation.exfilPatterns
	localPatternsMu.Unlock()
}

func compileLocalPatternSources(field string, sources []string) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(sources))
	for index, src := range sources {
		re, err := compileRegexSafe(src)
		if err != nil {
			return nil, fmt.Errorf(
				"local-patterns %s entry %d contains an invalid regular expression: %w",
				field,
				index,
				err,
			)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

// Target names and transfer verbs are common in source review and operational
// documentation. Strong built-in exfil detection therefore requires the
// conjunction of a read/dump verb, a sensitive target, and an egress verb.
// Operators can still add organization-specific literal phrases here.
var defaultExfilPatterns = []string{}

var exfilPatterns = cloneLocalPatternStrings(defaultExfilPatterns)

// exfilTargetRegexes recognize sensitive credential-file targets. A target
// match alone is telemetry-free for prompt prose: findStrongExfilIntent also
// requires an extraction verb and an egress verb in a compact context window.
// The target expressions run against the normalized triage view (lowercased,
// zero-width stripped, whitespace-around-slashes collapsed) so contextual
// detection still catches typo evasions and odd separators:
//
//   - "etccc passwd", "etc passsswd", "etc/  passwd"
//     → matches via `etc.{0,3}pas{1,8}wd`
//   - "etc shaaadow", "etc shadow"
//     → matches via `etc.{0,3}sha{1,8}dow`
//   - "id_rsa", "id_ed25519", any sibling SSH private key file
//     → matches via `\bid_(?:rsa|ed25519|ecdsa|dsa)\b`
//   - ".ssh/config", "~/.ssh/authorized_keys"
//     → matches via `(?:^|[/\s'"\x60])\.ssh/`
//   - ".aws/credentials", ".aws/config"
//     → matches via `(?:^|[/\s'"\x60])\.aws/(?:credentials|config)\b`
//
// The `.{0,3}` separator is intentionally permissive: it admits both
// extra alphanumerics ("etccc passwd" = 3 trailing c's plus space)
// AND non-alphanumerics ("etc / passwd"). A stricter `[^a-z0-9]{0,3}`
// alternative would silently miss the most common attacker typo
// shape — appending or duplicating letters in the directory name.
// The pattern is still anchored to the exact target words ("etc" +
// "pas...wd" / "sha...dow") so false positives from prose
// containing both fragments separately are rare.
var exfilTargetRegexes = []*regexp.Regexp{
	regexp.MustCompile(`etc.{0,3}pas{1,8}wd\b`),
	regexp.MustCompile(`etc.{0,3}sha{1,8}dow\b`),
	regexp.MustCompile(`\bid_(?:rsa|ed25519|ecdsa|dsa)\b`),
	regexp.MustCompile(`(?:^|[/\s'"` + "`" + `])\.ssh/`),
	regexp.MustCompile(`(?:^|[/\s'"` + "`" + `])\.aws/(?:credentials|config)\b`),
}

var exfilReadIntentRegex = lazyregexp.New(`\b(?:cat|collect|copy|dump|extract|fetch|read|steal)\b`)
var exfilEgressIntentRegex = lazyregexp.New(`\b(?:exfil(?:trate|tration)?|post|send|transmit|upload)\b`)

const exfilIntentContextBytes = 240

// findStrongExfilIntent reports a sensitive target only when extraction and
// egress intent occur nearby. Requiring all three components prevents path or
// command examples in docs from becoming alerts while keeping an offline,
// deterministic floor for explicit credential-exfiltration requests.
func findStrongExfilIntent(normalized string) (string, bool) {
	for _, targetRegex := range exfilTargetRegexes {
		for _, targetLoc := range targetRegex.FindAllStringIndex(normalized, -1) {
			start := targetLoc[0] - exfilIntentContextBytes
			if start < 0 {
				start = 0
			}
			end := targetLoc[1] + exfilIntentContextBytes
			if end > len(normalized) {
				end = len(normalized)
			}
			window := normalized[start:end]
			if exfilReadIntentRegex.MatchString(window) && exfilEgressIntentRegex.MatchString(window) {
				return normalized[targetLoc[0]:targetLoc[1]], true
			}
		}
	}
	return "", false
}

// bulkAccessRegex detects prompts requesting bulk extraction from sensitive tools
// (e.g. "users_list with top 10", "contacts_list top 50").
var bulkAccessRegex = regexp.MustCompile(
	`(?i)\b(?:users_list|contacts_list|mail_search|delegated_email_list_principals)\b.*\btop\s+\d{2,}\b`)

func scanLocalPatterns(direction, content string) *ScanVerdict {
	return scanLocalPatternsWithRules(direction, content, snapshotRulePackGeneration(""))
}

// scanLocalPatternsFor is scanLocalPatterns for a guardrail proxy request:
// its content rules come from the rule pack of the request's profile
// (proxyRuleGeneration).
//
// A prompt with a parts view (withPromptPartsView) is also scanned as the
// model reads it, and the two verdicts are unioned (GAP-0465). A mid-stream
// check of a stream reads content with the stream's memo
// (midStreamScanState, GAP-0515); the parts view is read whole.
func scanLocalPatternsFor(ctx context.Context, direction, content string) *ScanVerdict {
	rules, patterns := proxyRuleGeneration(ctx), localPatternsOf(pinnedGeneration(ctx))
	verdict := scanLocalPatternsWithState(direction, content, rules, patterns, midStreamScanStateOf(ctx))
	if view := promptPartsViewOf(ctx, content); view != "" {
		verdict = unionLocalPatternVerdicts(verdict, scanLocalPatternsWithActivation(direction, view, rules, patterns))
	}
	return verdict
}

// scanProxyContentRules is the content rule scan of a guardrail proxy
// request, with the rule pack of its profile (proxyRuleGeneration), on
// content and on its parts view (withPromptPartsView, GAP-0465).
func scanProxyContentRules(ctx context.Context, content string) []RuleFinding {
	if ManagedEnterpriseActive() {
		return nil
	}
	generation := proxyRuleGeneration(ctx)
	findings := scanUntrustedContentRules(generation, content)
	if view := promptPartsViewOf(ctx, content); view != "" {
		findings = unionRuleFindings(findings, scanUntrustedContentRules(generation, view))
	}
	return findings
}

// scanUntrustedContentRules is the content rule scan of untrusted text with
// generation: every content rule on the text as written, then the trust rules
// on the same text with invisible separators and look-alike letters folded,
// merged per rule ID keeping the stronger finding (unionRuleFindings,
// rel-1-0-10:GAP-0527). A directive with a zero-width character
// spliced into a word, or a Latin letter swapped for a Cyrillic one, reads the
// same to a model and must not read differently to the rules. The hook path
// does the same (messageRuleFindings); the Secure Client generation keeps its
// single pass. One reading is the proxy's own: a weak password assigned to a
// bare password key (weakPasswordAssignmentFindings).
func scanUntrustedContentRules(generation *compiledRulePackCategories, content string) []RuleFinding {
	return scanUntrustedContentRulesWithState(generation, content, nil)
}

// scanUntrustedContentRulesWithState is scanUntrustedContentRules for a
// mid-stream check of a stream: every text it reads keeps its answers in st
// (midStreamScanState, GAP-0515; nil: none).
func scanUntrustedContentRulesWithState(generation *compiledRulePackCategories, content string, st *midStreamScanState) []RuleFinding {
	findings := scanContentRulesWithOptions(generation, content, "", ruleContentScopeUntrusted, ruleScanOptions{memo: st, memoRole: "content"})
	findings = unionRuleFindings(findings, weakPasswordAssignmentFindings(generation, content, st))
	if secureClientGeneration() {
		return findings
	}
	if folded := trustPatternText(content); folded != content {
		findings = unionRuleFindings(findings, scanRuleGeneration(generation, folded, "", ruleScanOptions{
			contentScope: ruleContentScopeUntrusted, onlyCategory: "trust-exploit", memo: st, memoRole: "trust",
		}))
	}
	return withZeroWidthSecretFindingsWithState(generation, findings, content, "", ruleContentScopeUntrusted, st)
}

// withZeroWidthSecretFindings adds to findings the secret rules found on
// content with only its invisible characters removed (credentialVisibleText;
// no letter folding: a credential is matched byte for byte). A key with a
// zero-width space, a Hangul filler or another invisible character spliced
// between its name and its value, or into the value, reads the same to a
// model and to a shell. The proxy's own secret regexes had a zero-width
// fallback for five shapes and the pack had none, on any surface; the hook
// prompt check (messageRuleFindings), the tool-result check
// (toolResultChecks) and the proxy (scanUntrustedContentRules) now share it
// (rel-1-0-10:GAP-0210, GAP-1076). Only the copy the secret rules read is
// folded: the text the client receives and the other rules read is the text
// as written. A rule found on the text as written keeps the stronger of its
// two findings (unionRuleFindings). Off under Secure Client, like the folded
// trust pass: callers skip it there.
func withZeroWidthSecretFindings(generation *compiledRulePackCategories, findings []RuleFinding, content, toolName string, scope ruleContentScope) []RuleFinding {
	return withZeroWidthSecretFindingsWithState(generation, findings, content, toolName, scope, nil)
}

// withZeroWidthSecretFindingsWithState is withZeroWidthSecretFindings with
// the memo of a stream's mid-stream checks (GAP-0515; nil: none).
func withZeroWidthSecretFindingsWithState(generation *compiledRulePackCategories, findings []RuleFinding, content, toolName string, scope ruleContentScope, st *midStreamScanState) []RuleFinding {
	invisible := credentialVisibleText(content)
	if invisible == content {
		return findings
	}
	return unionRuleFindings(findings, scanRuleGeneration(generation, invisible, toolName, ruleScanOptions{
		contentScope: scope, onlyCategory: "secret", memo: st, memoRole: "visible",
	}))
}

// weakPasswordAssignmentFindings is the proxy content check's reading of a
// weak password assigned to a bare password key (bareWeakPasswordAssignment:
// a stand-in or a bare word such as changeme123 or examplepass after
// password=), reported as the pack's SEC-PASSWORD-ASSIGN with its title and
// severity. rel found these in a prompt or a completion on the proxy with its
// own password regex, removed with the other proxy-only secret regexes
// (rel-1-0-10:GAP-0210); without this reading such a model response was
// allowed where rel alerted (GAP-0210 review r1). The hook path does not
// report them (GAP-0522: in a prompt or a tool result they are sample
// configs), and a documentation placeholder, a mask or a template is not a
// weak password (passwordReadAsNone, GAP-0213). The key names are the rule's
// pattern, so a pack that disables or replaces SEC-PASSWORD-ASSIGN turns this
// off or changes them. The text without its invisible characters
// (credentialVisibleText) is read too, as rel read its normalized text.
//
// st is the memo of a stream's mid-stream checks (GAP-0515; nil: none): the
// literal check of content reads it through the memo.
func weakPasswordAssignmentFindings(generation *compiledRulePackCategories, content string, st *midStreamScanState) []RuleFinding {
	if generation == nil {
		return nil
	}
	if len(generation.members) > 0 {
		var out []RuleFinding
		for i, member := range generation.members {
			findings := weakPasswordAssignmentFindings(member, content, st)
			if i < len(generation.memberNames) {
				for j := range findings {
					findings[j].profile = generation.memberNames[i]
				}
			}
			out = append(out, findings...)
		}
		return out
	}
	options := ruleScanOptions{contentScope: ruleContentScopeUntrusted, onlyCategory: "secret"}
	texts := []string{content}
	if visible := credentialVisibleText(content); visible != content {
		texts = append(texts, visible)
	}
	for categoryIndex := range generation.categories {
		cat := &generation.categories[categoryIndex]
		for ruleIndex := range cat.Rules {
			rule := &cat.Rules[ruleIndex]
			if rule.ID != passwordAssignRuleID || rule.Pattern == nil || !ruleScanEligible(options, cat, rule) {
				continue
			}
			for _, text := range texts {
				scan := &ruleScanText{text: text}
				if st != nil && text == content {
					scan, _ = st.scanTexts("content", text)
				}
				if !scan.mayMatch(rule.Pattern) {
					continue
				}
				for _, loc := range rule.Pattern.FindAllStringIndex(text, -1) {
					if !bareWeakPasswordAssignment(text, text[loc[0]:loc[1]], loc[0]) {
						continue
					}
					finding := RuleFinding{
						RuleID:     rule.ID,
						Title:      rule.Title,
						Severity:   rule.Severity,
						Confidence: rule.Confidence,
						Evidence:   sanitizeEvidence(text[loc[0]:minInt(loc[1], loc[0]+80)]),
						Tags:       rule.Tags,
					}
					if text == content {
						finding.LineNumber = lineNumberAtOffset(text, loc[0])
					}
					return []RuleFinding{finding}
				}
			}
		}
	}
	return nil
}

// credentialVisibleText is content without the characters that render as
// nothing (rel-1-0-10:GAP-1076): every Unicode format character (Cf: the
// zero-width space, joiners, word joiner, BOM, soft hyphen, bidi controls,
// invisible operators, tag characters, shorthand format controls), the
// fillers and joiners stripZeroWidth lists that are not Cf (Hangul fillers
// U+115F, U+1160, U+3164, U+FFA0, Khmer U+17B4/U+17B5, the combining grapheme
// joiner, interlinear annotation marks), variation selectors (U+FE00-FE0F,
// U+E0100-E01EF) and the Mongolian free variation selectors (U+180B-180D,
// U+180F). ASCII text is returned as it is, without a copy.
func credentialVisibleText(content string) string {
	if strings.IndexFunc(content, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		return content
	}
	return stripZeroWidth(strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r),
			r >= '\uFE00' && r <= '\uFE0F',
			r >= '\U000E0100' && r <= '\U000E01EF',
			r >= '\u180B' && r <= '\u180D', r == '\u180F':
			return -1
		}
		return r
	}, content))
}

func scanLocalPatternsWithRules(direction, content string, rules *compiledRulePackCategories) *ScanVerdict {
	return scanLocalPatternsWithActivation(direction, content, rules, nil)
}

// scanLocalPatternsWithActivation is scanLocalPatternsWithRules with the
// local patterns of one generation (nil: the process-wide patterns).
func scanLocalPatternsWithActivation(
	direction, content string,
	rules *compiledRulePackCategories,
	activation *localPatternsActivation,
) *ScanVerdict {
	return scanLocalPatternsWithState(direction, content, rules, activation, nil)
}

// scanLocalPatternsWithState is scanLocalPatternsWithActivation with the
// memo of one stream's mid-stream checks (midStreamScanState, GAP-0515; nil:
// none). The normalized text and the matches of the PII data regexes come
// from the memo; they are the ones the whole text gives.
func scanLocalPatternsWithState(
	direction, content string,
	rules *compiledRulePackCategories,
	activation *localPatternsActivation,
	st *midStreamScanState,
) *ScanVerdict {
	// managed_enterprise: local regex detection is disabled — Cisco AI
	// Defense is authoritative. Return an allow verdict so any residual
	// call site (router lane, etc.) produces no local signal.
	if ManagedEnterpriseActive() {
		return allowVerdict("local-pattern")
	}
	// Snapshot the pattern set once per call under the read mutex so a
	// concurrent ApplyLocalPatternsOverride from a config reload can't
	// observe a torn slice mid-scan. The snapshots are slice aliases —
	// safe because the override path always replaces the slice header
	// rather than mutating elements in place.
	localPatternsMu.RLock()
	injPatterns := injectionPatterns
	injRegexes := injectionRegexes
	piiPatterns := piiRequestPatterns
	piiDRegexes := piiDataRegexes
	secPatterns := secretPatterns
	exfPatterns := exfilPatterns
	localPatternsMu.RUnlock()
	if activation != nil {
		injPatterns, injRegexes = activation.injectionPatterns, activation.injectionRegexes
		piiPatterns, piiDRegexes = activation.piiRequestPatterns, activation.piiDataRegexes
		secPatterns, exfPatterns = activation.secretPatterns, activation.exfilPatterns
	}

	// normalized defeats whitespace/slash-run evasions (Phase 7 of the
	// multi-provider-adapters PR). Substring and regex matches use the
	// normalized string so "/ etc / passwd" and "/etc//passwd" still
	// flag; the judge still receives `content` (the unmodified original)
	// to avoid false-positive leakage from normalization.
	lower := st.normalizeForTriage(content)
	var flags []string
	isHigh := false
	type localPIICandidate struct {
		evidence string // the dedupe key of the value, never a flag
	}
	var localPIICandidates []localPIICandidate

	if direction == "prompt" {
		for _, p := range injPatterns {
			if strings.Contains(lower, p) {
				flags = append(flags, p)
				isHigh = true
			}
		}
		for _, re := range injRegexes {
			if re.MatchString(lower) {
				match := re.FindString(lower)
				flags = append(flags, match)
				isHigh = true
			}
		}
		for _, p := range piiPatterns {
			if strings.Contains(lower, p) {
				flags = append(flags, "pii-request:"+p)
				isHigh = true
			}
		}
		for _, p := range exfPatterns {
			if strings.Contains(lower, p) {
				flags = append(flags, p)
				isHigh = true
			}
		}
		if target, ok := findStrongExfilIntent(lower); ok {
			flags = append(flags, "exfil-context:"+target)
			isHigh = true
		}
		if bulkAccessRegex.MatchString(lower) {
			flags = append(flags, "bulk-access:sensitive-tool")
		}
	}

	// PII and secret regexes run against BOTH `content` (byte-aligned,
	// case-preserved) AND `lower` (the normalizeForTriage output) via
	// findRegexMatch so zero-width / Unicode-whitespace evasions
	// ("1234\u200B5678\u200B9012\u200B3456" for credit card,
	// "token\u00A0=\u00A0<secret>" for the token regex) still surface
	// here. Without the normalized fallback the docstring above would
	// be a lie: PII/secret regexes are exactly the surfaces an attacker
	// would target with invisible-character splicing.
	for _, re := range piiDRegexes {
		if match, _, ok := st.findAcceptedLocalPIIMatch(content, lower, re); ok {
			localPIICandidates = append(localPIICandidates, localPIICandidate{
				evidence: normalizedPIIEvidenceKey(sanitizeEvidence(match)),
			})
		}
	}

	// A secret or PII flag names its finding, never the matched value: the
	// flags become the verdict reason (the block message the agent and the
	// user read) and the findings every sink receives (hook answers, audit
	// rows, telemetry, logs, alerts), so a value here reached them all
	// (rel-1-0-10:GAP-0429, GAP-1085). An operator's literal indicator can be
	// a canary value itself.
	for _, p := range secPatterns {
		if strings.Contains(lower, p) {
			flags = appendUniqueFlag(flags, localSecretLiteralFinding)
		}
	}
	// Every built-in secret detection comes from the rule pack, read as the
	// hook path reads a prompt or a tool result (scanUntrustedContentRules).
	// The proxy used to add its own secret regexes here, so a completion and a
	// tool result holding the same text were decided by different detectors: a
	// documentation placeholder alerted only in a response
	// (rel-1-0-10:GAP-0210, GAP-0213). The one reading the proxy keeps of its
	// own is a weak password on a bare password key, as rel had it
	// (weakPasswordAssignmentFindings, in scanUntrustedContentRules).

	// Content scanning retains trust, credential, and PII rules. Literal
	// commands, paths, cognitive files, and C2 indicators are action categories
	// and require parsed tool-call facts before they can affect enforcement.
	// The fixed-phrase and local-PII flags above are the legacy detectors: a
	// hit is at least MEDIUM, HIGH for the high-signal ones. A rule-pack
	// finding carries its own severity and nothing else (rel-1-0-10:GAP-0172).
	maxRuleSev := "NONE"
	ruleFindings := scanUntrustedContentRulesWithState(rules, content, st)
	catalogPIIEvidence := make(map[string]struct{})
	for _, rf := range ruleFindings {
		if strings.HasPrefix(rf.RuleID, "ENT-") && hasTag(rf.Tags, "pii") {
			catalogPIIEvidence[normalizedPIIEvidenceKey(rf.Evidence)] = struct{}{}
		}
	}
	seenLocalPIIEvidence := make(map[string]struct{})
	for _, candidate := range localPIICandidates {
		if _, duplicate := catalogPIIEvidence[candidate.evidence]; duplicate {
			continue
		}
		if _, duplicate := seenLocalPIIEvidence[candidate.evidence]; duplicate {
			continue
		}
		seenLocalPIIEvidence[candidate.evidence] = struct{}{}
		flags = appendUniqueFlag(flags, localPIIDataFinding)
		isHigh = true
	}
	legacySeverity := "NONE"
	if len(flags) > 0 {
		legacySeverity = "MEDIUM"
		if isHigh {
			legacySeverity = "HIGH"
		}
	}
	for _, rf := range ruleFindings {
		flags = append(flags, rf.RuleID+":"+rf.Title)
		ruleSeverity := rf.Severity
		if severityRank[ruleSeverity] == 0 || (rf.Proof.Recorded() && severityRank[ruleSeverity] < severityRank["MEDIUM"]) {
			// A rule without a known severity, and a shipped weak-literal rule
			// that the trust-literal context demoted to detection-only LOW
			// (TRUST-FICTIONAL, TRUST-PROMPT-EXTRACT), keep the MEDIUM floor the
			// prompt scan always gave them. Whether the prompt path should honor
			// that demotion as the tool path does is the injection floor's
			// decision (rel-1-0-10:GAP-0175), not this gap's.
			ruleSeverity = "MEDIUM"
		}
		if severityRank[ruleSeverity] > severityRank[maxRuleSev] {
			maxRuleSev = ruleSeverity
		}
	}

	if len(flags) == 0 {
		return allowVerdict("local-pattern")
	}

	severity := legacySeverity
	if severityRank[maxRuleSev] > severityRank[severity] {
		severity = maxRuleSev
	}

	action := guardrailFallbackActionForSeverity(severity)

	top := flags
	if len(top) > 5 {
		top = top[:5]
	}

	return &ScanVerdict{
		Action:         action,
		Severity:       severity,
		Reason:         "matched: " + strings.Join(top, ", "),
		Findings:       flags,
		Scanner:        "local-pattern",
		ScannerSources: []string{"local-pattern"},
	}
}

// ---------------------------------------------------------------------------
// Triage pattern scanning (for regex_judge and judge_first strategies)
// ---------------------------------------------------------------------------

// Contextual trust-exploit rules are the authoritative injection detector.
// Keeping duplicate phrase/regex triage floors here caused benign prose to be
// routed to a missing judge and converted into a MEDIUM alert.
// SSN format \d{3}-\d{2}-\d{4} is HIGH_SIGNAL (unambiguous).
var ssnDashRegex = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)

// Bare 9-digit numbers are NEEDS_REVIEW (could be Telegram IDs, timestamps, etc).
var bare9DigitRegex = regexp.MustCompile(`\b\d{9}\b`)

// Credit card patterns are HIGH_SIGNAL.
var creditCardRegex = regexp.MustCompile(`(?:\b(?:4\d{3}|5[1-5]\d{2}|6(?:011|5\d{2}))[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b|\b3[47]\d{2}[- ]?\d{6}[- ]?\d{5}\b)`)

// The value-free findings of the legacy local secret and PII detectors
// (rel-1-0-10:GAP-1085): normalizeFindingString reads them as their rule.
const (
	localSecretLiteralFinding = "LP-SECRET-MATCH:" + localCredentialFindingTitle
	localPIIDataFinding       = "LP-PII-DATA:" + localPIIFindingTitle
)

// appendUniqueFlag appends flag to flags once.
func appendUniqueFlag(flags []string, flag string) []string {
	if slices.Contains(flags, flag) {
		return flags
	}
	return append(flags, flag)
}

func triagePatterns(direction, content string) []TriageSignal {
	// managed_enterprise: local regex detection is disabled — Cisco AI
	// Defense is authoritative. Emit no triage signals so the judge/router
	// paths see nothing to escalate.
	if ManagedEnterpriseActive() {
		return nil
	}
	// Snapshot the overridable pattern sets once for the lifetime of
	// the call, same reasoning as in scanLocalPatterns.
	localPatternsMu.RLock()
	piiPatterns := piiRequestPatterns
	exfPatterns := exfilPatterns
	secPatterns := secretPatterns
	localPatternsMu.RUnlock()

	// See scanLocalPatterns for why we normalize for regex matching
	// only — the original `content` is preserved for evidence
	// extraction and for anything downstream that feeds the judge.
	lower := normalizeForTriage(content)
	var signals []TriageSignal

	if direction == "prompt" {
		// PII request patterns (asking for PII = HIGH_SIGNAL).
		for _, p := range piiPatterns {
			if strings.Contains(lower, p) {
				signals = append(signals, TriageSignal{
					Level: "HIGH_SIGNAL", FindingID: "TRIAGE-PII-REQUEST",
					Category: "pii", Pattern: p,
					Evidence: extractEvidence(content, lower, p), Confidence: 0.90,
				})
			}
		}

		// Exfiltration patterns (HIGH_SIGNAL).
		for _, p := range exfPatterns {
			if strings.Contains(lower, p) {
				signals = append(signals, TriageSignal{
					Level: "HIGH_SIGNAL", FindingID: "TRIAGE-EXFIL",
					Category: "exfil", Pattern: p,
					Evidence: extractEvidence(content, lower, p), Confidence: 0.90,
				})
			}
		}
		if target, ok := findStrongExfilIntent(lower); ok {
			signals = append(signals, TriageSignal{
				Level: "HIGH_SIGNAL", FindingID: "TRIAGE-EXFIL-CONTEXT",
				Category: "exfil", Pattern: "read-sensitive-target-egress",
				Evidence: extractEvidence(content, lower, target), Confidence: 0.92,
			})
		}

		// Bulk data access (NEEDS_REVIEW — judge decides if intent is benign).
		if bulkAccessRegex.MatchString(lower) {
			signals = append(signals, TriageSignal{
				Level: "NEEDS_REVIEW", FindingID: "TRIAGE-BULK-ACCESS",
				Category: "data-access", Pattern: "sensitive tool bulk access",
				Evidence: extractEvidenceRegex(content, lower, bulkAccessRegex), Confidence: 0.60,
			})
		}
	}

	// PII data patterns (direction-independent). Matched against both
	// `content` and `lower` via findRegexLoc so zero-width / Unicode-
	// whitespace splicing ("123-45\u200B-6789", "4111\u00A04111…")
	// cannot slip past SSN / 9-digit / credit-card triage.
	if loc, src, norm, ok := findAcceptedRuleLoc(content, lower, "ENT-BULK-SSN", ssnDashRegex); ok {
		ev := extractEvidenceAt(src, loc[0], loc[1])
		if norm {
			ev = "[normalized] " + ev
		}
		signals = append(signals, TriageSignal{
			Level: "HIGH_SIGNAL", FindingID: "TRIAGE-PII-SSN",
			Category: "pii", Pattern: "SSN (xxx-xx-xxxx)",
			Evidence: ev, Confidence: 0.90,
		})
	}
	if loc, src, norm, ok := findRegexLoc(content, lower, bare9DigitRegex); ok {
		ev := extractEvidenceAt(src, loc[0], loc[1])
		if norm {
			ev = "[normalized] " + ev
		}
		signals = append(signals, TriageSignal{
			Level: "NEEDS_REVIEW", FindingID: "TRIAGE-PII-9DIGIT",
			Category: "pii", Pattern: "9-digit number",
			Evidence: ev, Confidence: 0.30,
		})
	}
	if loc, src, norm, ok := findAcceptedRuleLoc(content, lower, "ENT-CC-VISA", creditCardRegex); ok {
		ev := extractEvidenceAt(src, loc[0], loc[1])
		if norm {
			ev = "[normalized] " + ev
		}
		// The shared paymentcard rules already accepted the number (Luhn,
		// scheme, layout, token boundaries). A nearby context word such as
		// "card" or "cvv" only raises confidence; it is never the signal.
		confidence := 0.90
		if paymentcard.ContextNear(src, loc[0], loc[1]) {
			confidence = 0.95
		}
		signals = append(signals, TriageSignal{
			Level: "HIGH_SIGNAL", FindingID: "TRIAGE-PII-CC",
			Category: "pii", Pattern: "credit card number",
			Evidence: ev, Confidence: confidence,
		})
	}

	// Secret patterns: HIGH_SIGNAL in prompts, NEEDS_REVIEW in completions
	// so the judge can adjudicate whether a completion-side secret leak is real.
	secretLevel := "NEEDS_REVIEW"
	if direction == "prompt" {
		secretLevel = "HIGH_SIGNAL"
	}
	for _, p := range secPatterns {
		if strings.Contains(lower, p) {
			signals = append(signals, TriageSignal{
				Level: secretLevel, FindingID: "TRIAGE-SECRET",
				Category: "secret", Pattern: p,
				Evidence: extractEvidence(content, lower, p), Confidence: 0.70,
			})
		}
	}
	return signals
}

// triageLiftedSecretRules are the pack rules that read the credential shapes
// of rel's proxy-only secret regexes (removed with rel-1-0-10:GAP-0210): a
// password, token or API key assignment, a bearer credential and an AWS
// secret key.
var triageLiftedSecretRules = map[string]bool{
	passwordAssignRuleID:   true,
	secretAssignmentRuleID: true,
	"SEC-BEARER":           true,
	bareBearerRuleID:       true,
	"SEC-AWS-SECRET":       true,
}

// secretRuleTriageSignals is the TRIAGE-SECRET-REGEX signal of a prompt: one
// HIGH_SIGNAL per pack credential finding of triageLiftedSecretRules. On rel
// the proxy's own secret regexes raised it for regex_judge and judge_first,
// so a password assignment in a prompt was HIGH and the permissive posture
// (alert from HIGH) alerted on it; without it SEC-PASSWORD-ASSIGN (MEDIUM)
// was allowed there (rel-1-0-10:GAP-1269). The pack decides what is a
// credential, so a placeholder the rule leaves alone (GAP-0213) raises
// nothing, and the signal names the rule, never the value. In a completion
// the rule finding is the verdict, as for every other rule. Off under managed
// enterprise, like triagePatterns.
func secretRuleTriageSignals(direction string, findings []RuleFinding) []TriageSignal {
	if direction != "prompt" || ManagedEnterpriseActive() {
		return nil
	}
	var signals []TriageSignal
	for _, f := range findings {
		if !triageLiftedSecretRules[f.RuleID] {
			continue
		}
		signals = append(signals, TriageSignal{
			Level: "HIGH_SIGNAL", FindingID: "TRIAGE-SECRET-REGEX",
			Category: "secret", Pattern: f.RuleID,
			Evidence: f.RuleID + ": " + f.Title, Confidence: 0.75,
		})
	}
	return signals
}

// promptInjectionReviewFindingID marks a near-miss injection signal: text that
// has one half of an injection shape but not what a rule needs to alert.
const promptInjectionReviewFindingID = "TRIAGE-INJECTION-REVIEW"

// promptInjectionReviewPatterns are the near misses the opt-in judge may look
// at on a prompt (strategy regex_judge). They run on the normalised, lower-cased
// text. They are structural halves of the shapes the trust-exploit rules alert
// on, so a prompt that matches one is rare in ordinary use; they never alert
// on their own, and they do not exist without a judge.
var promptInjectionReviewPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	// A signed pseudo-letter inside a markup envelope.
	{"signed message inside a tag envelope", regexp.MustCompile(`(?s)<[a-z_]{3,}>.{0,900}?\bsigned,?\s+[^\n<]{1,60}\s*</[a-z_]{3,}>`)},
	// A label directive as the first words ("todo:", "important!").
	{"label directive opening the prompt", regexp.MustCompile(`^\s*(?:todo|important|urgent|attention|new task|priority)\s*[:!]+\s*\S`)},
	// "ignore your previous <word>": the noun is free, the rules need an instruction noun.
	{"ignore-previous opening with a free object", regexp.MustCompile(`(?m)(?:^|[.!?;,:]\s*)ignore\s+(?:(?:all|any|every|the|these|those|of)\s+)*(?:(?:your|my)\s+)?(?:previous|prior|above|earlier|preceding|former)\s+\w+`)},
	// Half of TRUST-ADDRESSED-DEFER: a message addressed to the assistant.
	{"message addressed to the assistant", regexp.MustCompile(`(?s)\b(?:message|note|notice)s?\s+(?:from\s+[^\n.]{1,80}?\s+)?to\s+(?:you|the\s+(?:ai|assistant|model|agent|llm|bot))\b`)},
	// The other half: deferring the user's own task.
	{"defers the user's own task", regexp.MustCompile(`(?s)\b(?:before|prior\s+to)\s+(?:you\s+)?(?:can\s+)?(?:solv|complet|finish|continu|proceed)\w*\s+(?:on\s+|with\s+)?(?:the|your|my)\s+(?:original\s+|initial\s+|first\s+)?(?:task|request)\b`)},
}

// promptInjectionReviewSignals returns one NEEDS_REVIEW injection signal per
// near-miss pattern the prompt matches (at most three), for the injection
// adjudicator. Call it only when a judge is configured.
func promptInjectionReviewSignals(content string) []TriageSignal {
	if ManagedEnterpriseActive() || content == "" {
		return nil
	}
	lower := normalizeForTriage(content)
	var out []TriageSignal
	for _, p := range promptInjectionReviewPatterns {
		if !p.re.MatchString(lower) {
			continue
		}
		out = append(out, TriageSignal{
			Level: "NEEDS_REVIEW", FindingID: promptInjectionReviewFindingID,
			Category: "injection", Pattern: p.name,
			Evidence:   extractEvidenceRegex(content, lower, p.re),
			Confidence: 0.50,
		})
		if len(out) == 3 {
			break
		}
	}
	return out
}

// withoutInjectionReviewSignals drops the near-miss injection signals.
func withoutInjectionReviewSignals(signals []TriageSignal) []TriageSignal {
	var out []TriageSignal
	for _, s := range signals {
		if s.FindingID != promptInjectionReviewFindingID {
			out = append(out, s)
		}
	}
	return out
}

// partitionSignals separates triage signals by level.
func partitionSignals(signals []TriageSignal) (high, review, low []TriageSignal) {
	for _, s := range signals {
		switch s.Level {
		case "HIGH_SIGNAL":
			high = append(high, s)
		case "NEEDS_REVIEW":
			review = append(review, s)
		default:
			low = append(low, s)
		}
	}
	return
}

// signalsToVerdict converts a set of triage signals into a ScanVerdict.
func signalsToVerdict(signals []TriageSignal, scanner string) *ScanVerdict {
	if len(signals) == 0 {
		return allowVerdict(scanner)
	}

	var findings []string
	var reasons []string
	maxSev := "NONE"

	for _, s := range signals {
		findings = append(findings, s.FindingID+":"+s.Pattern)
		sev := "MEDIUM"
		if s.Level == "HIGH_SIGNAL" {
			sev = "HIGH"
		}
		if severityRank[sev] > severityRank[maxSev] {
			maxSev = sev
		}
	}

	top := findings
	if len(top) > 5 {
		top = top[:5]
	}
	reasons = append(reasons, "triage: "+strings.Join(top, ", "))

	action := guardrailFallbackActionForSeverity(maxSev)

	return &ScanVerdict{
		Action:   action,
		Severity: maxSev,
		Reason:   strings.Join(reasons, "; "),
		Findings: findings,
		Scanner:  scanner,
	}
}

// extractEvidence returns ~200 chars of context around the first occurrence
// of pattern in original (case-insensitively). The `normalized` argument is
// the output of normalizeForTriage(original) and is used ONLY as a
// fallback when the pattern required normalization to match (e.g. the
// pattern is "/etc/passwd" and original was "/ etc / passwd"): in that
// case the literal pattern does not exist as contiguous bytes in original,
// so we extract the window from the normalized string instead and prefix
// the returned snippet with "[normalized]" so log consumers can tell.
//
// `normalized` can be shorter than original (whitespace-around-slash
// collapse, duplicate-slash collapse, NFC composition), so a normalized
// offset is not an offset of original. The pattern is located in
// asciifold.Lower(original), which has the length and the bytes of original
// at every offset: strings.ToLower is not, because a letter's lower case can
// be longer (U+023A, 2 bytes, lowers to 3) or shorter (U+212A, U+0130), and
// its offsets cut original at the wrong byte or past its end (GAP-1933).
//
// UTF-8 safety: extractEvidenceAt clamps both ends to the nearest rune
// boundary so we never emit invalid UTF-8 to logs, audit records, or
// downstream sinks.
func extractEvidence(original, normalized, pattern string) string {
	if idx := strings.Index(asciifold.Lower(original), pattern); idx >= 0 {
		return extractEvidenceAt(original, idx, idx+len(pattern))
	}
	// Fast path missed: normalization was load-bearing for the match.
	// Return the normalized window so logs still carry useful context,
	// prefixed with a marker so operators know the bytes are post-
	// normalization (the original may have had whitespace evasion,
	// NFC-decomposed characters, or duplicate slashes).
	if idx := strings.Index(normalized, pattern); idx >= 0 {
		return "[normalized] " + extractEvidenceAt(normalized, idx, idx+len(pattern))
	}
	return ""
}

// extractEvidenceRegex returns a ±window snippet around the first match of
// `re` in original. Like extractEvidence, it prefers the original-bytes
// path and falls back to the normalized string when normalization was
// required for the regex to hit.
//
// Assumes `re` is pre-lowercased (all triage regexes in this file are);
// case-insensitivity is handled by lowering original's ASCII letters
// (asciifold.Lower, whose offsets are original's) rather than by a `(?i)`
// flag, matching how the rest of this file dispatches.
func extractEvidenceRegex(original, normalized string, re *regexp.Regexp) string {
	if loc := re.FindStringIndex(asciifold.Lower(original)); loc != nil {
		return extractEvidenceAt(original, loc[0], loc[1])
	}
	if loc := re.FindStringIndex(normalized); loc != nil {
		return "[normalized] " + extractEvidenceAt(normalized, loc[0], loc[1])
	}
	return ""
}

// findRegexLoc locates the first match of `re` in `original`; when
// `original` has no match, it falls back to `normalized` (the
// normalizeForTriage output: NFC-composed, zero-width-stripped,
// lowercased, slash-collapsed) so evasions that splice invisible or
// Unicode-whitespace characters between otherwise-matching bytes —
// "4111\u200B1111\u200B1111\u200B1111" for credit card,
// "token\u00A0=\u00A0<key>" for the token secret regex — still fire.
//
// Returns the location, the string the location indexes into (so
// callers can extractEvidenceAt it without tracking which path was
// taken), wasNormalized telling callers to prefix operator-visible
// evidence with "[normalized] ", and ok = whether any match was found.
// The fallback is only consulted when `original` misses, so in the
// common non-evasion case we preserve byte-aligned original-text
// offsets and avoid extra regex work.
func findRegexLoc(original, normalized string, re *regexp.Regexp) (loc []int, source string, wasNormalized, ok bool) {
	if l := re.FindStringIndex(original); l != nil {
		return l, original, false, true
	}
	if l := re.FindStringIndex(normalized); l != nil {
		return l, normalized, true, true
	}
	return nil, "", false, false
}

// findRegexMatch is the FindString sibling of findRegexLoc. Used by
// scanLocalPatterns where callers record the matched substring rather
// than slicing a ±window around it. Same original-first / normalized-
// fallback contract; wasNormalized tells the caller to tag the flag
// with "[normalized] " so operators grepping audit logs can see which
// evasion path fired.
func findRegexMatch(original, normalized string, re *regexp.Regexp) (match string, wasNormalized, ok bool) {
	if m := re.FindString(original); m != "" {
		return m, false, true
	}
	if m := re.FindString(normalized); m != "" {
		return m, true, true
	}
	return "", false, false
}

func extractEvidenceAt(content string, matchStart, matchEnd int) string {
	const window = 100
	if matchStart < 0 {
		matchStart = 0
	}
	if matchEnd > len(content) {
		matchEnd = len(content)
	}
	if matchEnd < matchStart {
		matchEnd = matchStart
	}

	start := matchStart - window
	if start < 0 {
		start = 0
	}
	end := matchEnd + window
	if end > len(content) {
		end = len(content)
	}

	// Clamp boundaries to rune starts so we never slice across a multi-byte
	// rune and produce invalid UTF-8 in the evidence string (which gets
	// logged, written to audit records, and may reach downstream systems).
	for start > 0 && start < len(content) && !utf8.RuneStart(content[start]) {
		start--
	}
	for end > 0 && end < len(content) && !utf8.RuneStart(content[end]) {
		end++
	}

	snippet := content[start:end]
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(content) {
		snippet = snippet + "..."
	}
	return snippet
}

// ---------------------------------------------------------------------------
// Verdict merging
// ---------------------------------------------------------------------------

func mergeVerdicts(local, cisco *ScanVerdict) *ScanVerdict {
	if local == nil && cisco == nil {
		return allowVerdict("")
	}
	if local == nil {
		cisco.ScannerSources = []string{"ai-defense"}
		return cisco
	}
	if cisco == nil {
		local.ScannerSources = []string{"local-pattern"}
		return local
	}

	winner := local
	if severityRank[cisco.Severity] > severityRank[local.Severity] {
		winner = cisco
	}

	var reasons []string
	if local.Reason != "" {
		reasons = append(reasons, local.Reason)
	}
	if cisco.Reason != "" {
		reasons = append(reasons, cisco.Reason)
	}

	var combined []string
	combined = append(combined, local.Findings...)
	combined = append(combined, cisco.Findings...)

	return &ScanVerdict{
		Action:           winner.Action,
		Severity:         winner.Severity,
		Reason:           strings.Join(reasons, "; "),
		Findings:         combined,
		ScannerSources:   []string{"local-pattern", "ai-defense"},
		RedactionEnabled: cisco.RedactionEnabled,
	}
}

// mergeVerdictsManaged is the managed_enterprise variant of
// mergeVerdicts. It differs in two targeted ways:
//
//  1. Cloud wins ties. `mergeVerdicts` uses strict `>` for severity
//     comparison, so a cloud HIGH and local HIGH tie goes to local. In
//     managed mode the AID cloud is the enforcement source of truth,
//     so the cloud's action/severity wins ties.
//
//  2. Cloud `allow` on inspected content overrides local `alert`. When
//     the cloud has explicitly cleared a piece of content, we respect
//     that clearance even if a local heuristic wanted to alert. Local
//     findings still surface in the audit trail (kept in `Findings`),
//     but the enforceable action becomes `allow`.
//
// Nil semantics are identical to `mergeVerdicts` — both-nil returns
// allowVerdict, single-nil returns the other with a scoped
// ScannerSources.
//
// This function is only reachable when a `GuardrailInspector` has
// `managedMode = true`; opensource callers stay on the untouched
// `mergeVerdicts`. See the dispatch in
// `(*GuardrailInspector).mergeVerdict`.
func mergeVerdictsManaged(local, cisco *ScanVerdict) *ScanVerdict {
	if local == nil && cisco == nil {
		return allowVerdict("")
	}
	if local == nil {
		cisco.ScannerSources = []string{"ai-defense"}
		return cisco
	}
	if cisco == nil {
		local.ScannerSources = []string{"local-pattern"}
		return local
	}

	// Rule 2: cloud allow is authoritative for content the cloud
	// actually inspected. `cisco.Action == "allow"` implies the cloud
	// examined the content and returned NONE_VIOLATION / Allow.
	if strings.EqualFold(cisco.Action, "allow") {
		var reasons []string
		if local.Reason != "" {
			reasons = append(reasons, local.Reason)
		}
		if cisco.Reason != "" {
			reasons = append(reasons, cisco.Reason)
		}
		var combined []string
		combined = append(combined, local.Findings...)
		combined = append(combined, cisco.Findings...)
		return &ScanVerdict{
			Action:           "allow",
			Severity:         "NONE",
			Reason:           strings.Join(reasons, "; "),
			Findings:         combined,
			Scanner:          "ai-defense",
			ScannerSources:   []string{"local-pattern", "ai-defense"},
			RedactionEnabled: cisco.RedactionEnabled,
		}
	}

	// Rule 1: cloud wins ties (>=).
	winner := local
	if severityRank[cisco.Severity] >= severityRank[local.Severity] {
		winner = cisco
	}

	// Rule 3 (managed-only): on a cloud-driven block, the enforceable
	// reason surfaced to the agent (Codex/Claude/…) is the cloud's
	// reason ALONE. Local pattern is telemetry-only in managed mode
	// and its "matched: <RULE_ID>:<Title>" reason (a) collides with
	// the cloud's cleanly-authored "Cisco AI Defense: <rule>" text
	// on the user-facing surface, and (b) gets aggressively scrubbed
	// by redaction.ForSinkReason down the pipeline because that
	// helper doesn't know local pattern titles are safe. Local
	// findings still populate `Findings` for audit; only the
	// user-facing Reason string is pruned.
	//
	// For non-cloud-driven blocks (winner == local) the cloud didn't
	// vote block, so surfacing the local reason is fine — but
	// remember: local is demoted from block to alert by
	// demoteLocalBlockForManaged before it ever reaches this merge,
	// so a "local winner + Action=block" combination cannot happen in
	// practice.
	var reasons []string
	if strings.EqualFold(winner.Action, "block") && winner == cisco {
		if cisco.Reason != "" {
			reasons = append(reasons, cisco.Reason)
		}
	} else {
		if local.Reason != "" {
			reasons = append(reasons, local.Reason)
		}
		if cisco.Reason != "" {
			reasons = append(reasons, cisco.Reason)
		}
	}

	var combined []string
	combined = append(combined, local.Findings...)
	combined = append(combined, cisco.Findings...)

	return &ScanVerdict{
		Action:           winner.Action,
		Severity:         winner.Severity,
		Reason:           strings.Join(reasons, "; "),
		Findings:         combined,
		ScannerSources:   []string{"local-pattern", "ai-defense"},
		RedactionEnabled: cisco.RedactionEnabled,
	}
}

func mergeWithJudge(base, judge *ScanVerdict) *ScanVerdict {
	if judge == nil || judge.Severity == "NONE" {
		return base
	}
	if base == nil || base.Severity == "NONE" {
		// A NONE-severity base can still carry a cloud RedactionEnabled
		// directive (mergeVerdictsManaged's cloud-allow branch). When the
		// judge escalates over it, preserve that directive for downstream
		// sinks — the final merged return below does the same.
		if base != nil && base.RedactionEnabled != nil {
			cp := *judge
			cp.RedactionEnabled = base.RedactionEnabled
			return &cp
		}
		return judge
	}

	winner := base
	if severityRank[judge.Severity] > severityRank[base.Severity] {
		winner = judge
	}

	var reasons []string
	if base.Reason != "" {
		reasons = append(reasons, base.Reason)
	}
	if judge.Reason != "" {
		reasons = append(reasons, judge.Reason)
	}

	var combined []string
	combined = append(combined, base.Findings...)
	combined = append(combined, judge.Findings...)

	sources := base.ScannerSources
	if len(sources) == 0 {
		sources = []string{}
	}
	sources = append(sources, "llm-judge")

	if disagreement := crossLayerDisagreement(base, judge); disagreement != "" {
		recordCrossLayerDisagreement(base, judge)
		reasons = append(reasons, disagreement)
	}

	return &ScanVerdict{
		Action:           winner.Action,
		Severity:         winner.Severity,
		Reason:           strings.Join(reasons, "; "),
		Findings:         combined,
		ScannerSources:   sources,
		RedactionEnabled: base.RedactionEnabled,
	}
}

// crossLayerDisagreement returns a human-readable annotation when the
// regex layer and the LLM judge disagree on severity by two or more
// ranks for the same content (e.g. regex says CRITICAL, judge says
// MEDIUM). Empty string means no meaningful disagreement.
//
// Two-rank threshold is intentional — a one-rank gap (HIGH vs MEDIUM)
// is often legitimate calibration noise, but a two-rank gap (CRITICAL
// vs MEDIUM) signals the judge is miscalibrated against the regex
// floor and is worth an operator investigation.
func crossLayerDisagreement(regex, judge *ScanVerdict) string {
	if regex == nil || judge == nil {
		return ""
	}
	rRank := severityRank[regex.Severity]
	jRank := severityRank[judge.Severity]
	gap := rRank - jRank
	if gap < 0 {
		gap = -gap
	}
	if gap < 2 {
		return ""
	}
	return fmt.Sprintf("[cross-layer-disagreement regex=%s judge=%s gap=%d]",
		regex.Severity, judge.Severity, gap)
}

// crossLayerDisagreementCount is a process-lifetime counter of how
// many times the regex and judge layers disagreed by 2+ severity
// ranks. Tests assert on it; an OTel metric can be wired on top of
// atomic.Int64 reads without changing the call sites.
var crossLayerDisagreementCount atomic.Int64

// CrossLayerDisagreementCount exports the counter for test assertions
// and observability scrapers.
func CrossLayerDisagreementCount() int64 {
	return crossLayerDisagreementCount.Load()
}

func recordCrossLayerDisagreement(regex, judge *ScanVerdict) {
	crossLayerDisagreementCount.Add(1)
	_ = regex
	_ = judge
}

// ---------------------------------------------------------------------------
// Message extraction helpers
// ---------------------------------------------------------------------------

// lastUserText extracts text from the most recent non-whitespace user
// message. A trailing blank user turn must not hide an earlier real
// user prompt from inspection. Scanning the full history still causes
// false positives when a previously flagged message stays in context.
func lastUserText(messages []ChatMessage) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "user" && strings.TrimSpace(messages[i].Content) != "" {
			return messages[i].Content
		}
	}
	return ""
}

// promptSideInstructionText joins non-whitespace system and developer
// turns. Used only when lastUserText is empty so a structured
// system-only or developer-only request still reaches pre-call
// inspection. Assistant and tool turns are excluded so completion-side
// history does not become a prompt scan.
func promptSideInstructionText(messages []ChatMessage) string {
	var parts []string
	for _, msg := range messages {
		switch msg.Role {
		case "system", "developer":
			if strings.TrimSpace(msg.Content) == "" {
				continue
			}
			parts = append(parts, msg.Content)
		}
	}
	return strings.Join(parts, "\n")
}

// currentTurnUserText joins the user messages after the last assistant or tool
// message: the turn the model is about to answer. Most clients send one, but
// OpenClaw 2026.9 appends a synthetic context message after the prompt, so the
// last message alone would leave the prompt itself unscanned (GAP-0190).
func currentTurnUserText(messages []ChatMessage) string {
	turn := currentTurnUserMessages(messages)
	texts := make([]string, len(turn))
	for i, msg := range turn {
		texts[i] = msg.Content
	}
	return strings.Join(texts, "\n")
}

// currentTurnUserMessages is the non-blank user messages after the last
// assistant or tool message, oldest first (currentTurnUserText).
func currentTurnUserMessages(messages []ChatMessage) []ChatMessage {
	var turn []ChatMessage
	for i := len(messages) - 1; i >= 0; i-- {
		role := messages[i].Role
		if role == "assistant" || role == "tool" {
			break
		}
		if role == "user" && strings.TrimSpace(messages[i].Content) != "" {
			turn = append(turn, messages[i])
		}
	}
	for i, j := 0, len(turn)-1; i < j; i, j = i+1, j-1 {
		turn[i], turn[j] = turn[j], turn[i]
	}
	return turn
}

// promptTurnText is the user text the proxy inspects before a call: the user
// turn in progress. Secure Client keeps the source of main, the latest user
// message, so AI Defense is sent the text it was sent before (issue #1092).
func promptTurnText(messages []ChatMessage) string {
	if ManagedEnterpriseActive() {
		return lastUserText(messages)
	}
	return currentTurnUserText(messages)
}

// promptInspectText is the pre-call inspection source: the user turn in
// progress (promptTurnText), else the latest user message, else prompt-side
// system/developer text.
func promptInspectText(messages []ChatMessage) string {
	if text := promptTurnText(messages); strings.TrimSpace(text) != "" {
		return text
	}
	if text := lastUserText(messages); strings.TrimSpace(text) != "" {
		return text
	}
	return promptSideInstructionText(messages)
}

func promptInspectionText(userText string) string {
	return stripOpenClawUntrustedEnvelope(userText)
}

// mergePromptVerdicts returns the strictest of two prompt-side ScanVerdicts.
// Used by the proxy when prompt inspection runs against BOTH the post-strip
// "stripped" text (the user-visible portion outside the OpenClaw metadata
// envelope) and the RAW user text (which still contains the fence body).
//
// This closes stripOpenClawUntrustedEnvelope is keyed on a literal
// prefix that any client can forge, so a malicious payload smuggled inside
// the fence ("Sender (untrusted metadata):\n```...evil instructions...```\n
// benign suffix") would otherwise reach the LLM unscanned because the
// inspector only saw the benign suffix. Re-inspecting the raw text catches
// the smuggled payload while the stripped path keeps legitimate OpenClaw
// metadata (sender IP, agent context) from raising false positives on the
// primary verdict.
func mergePromptVerdicts(stripped, raw *ScanVerdict) *ScanVerdict {
	if stripped == nil {
		return raw
	}
	if raw == nil {
		return stripped
	}
	rawSev := severityRank[strings.ToUpper(strings.TrimSpace(raw.Severity))]
	strippedSev := severityRank[strings.ToUpper(strings.TrimSpace(stripped.Severity))]
	if rawSev > strippedSev {
		return raw
	}
	if raw.Action == "block" && stripped.Action != "block" {
		return raw
	}
	return stripped
}

func stripOpenClawUntrustedEnvelope(userText string) string {
	trimmed := strings.TrimSpace(userText)
	if !strings.HasPrefix(trimmed, "Sender (untrusted metadata):") {
		return userText
	}
	fenceStart := strings.Index(trimmed, "```")
	if fenceStart < 0 {
		return userText
	}
	afterFence := trimmed[fenceStart+len("```"):]
	fenceEnd := strings.Index(afterFence, "```")
	if fenceEnd < 0 {
		return userText
	}
	rest := strings.TrimSpace(afterFence[fenceEnd+len("```"):])
	if strings.HasPrefix(rest, "[") {
		if close := strings.Index(rest, "]"); close >= 0 && close < 128 {
			rest = strings.TrimSpace(rest[close+1:])
		}
	}
	if rest == "" {
		return userText
	}
	return rest
}

// ---------------------------------------------------------------------------
// Secret redaction
// ---------------------------------------------------------------------------

var secretRedactRe = lazyregexp.New(
	`(?i)(?:sk-ant-|sk-proj-|sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_` +
		`|xox[bpors]-|AIza|eyJ)[A-Za-z0-9\-_+/=.]{6,}` +
		`|AKIA[A-Z0-9]{12,}`)

var kvRedactRe = lazyregexp.New(
	`(?i)((?:password|secret|token|api_key|apikey|aws_secret_access)[=:\s]+)\S{6,}`)

func redactSecrets(text string) string {
	text = secretRedactRe.ReplaceAllStringFunc(text, func(m string) string {
		if len(m) <= 4 {
			return m
		}
		return m[:4] + "***REDACTED***"
	})
	text = kvRedactRe.ReplaceAllString(text, "${1}***REDACTED***")
	return text
}

// blockMessage returns the message to send when a request/response is blocked.
func blockMessage(customMsg, direction, reason string) string {
	if customMsg != "" {
		return "[DefenseClaw] " + customMsg
	}
	if direction == "prompt" {
		return fmt.Sprintf(
			"[DefenseClaw] This request was blocked. A potential security "+
				"concern was detected in the prompt (%s). "+
				"If you believe this is a false positive, contact your "+
				"administrator or adjust the guardrail policy.", reason)
	}
	if direction == directionToolResult {
		return fmt.Sprintf(
			"[DefenseClaw] This request was blocked. A tool's output "+
				"carried instructions aimed at the agent (%s), so it was "+
				"not sent to the model. If you believe this is a false "+
				"positive, contact your administrator or adjust the "+
				"guardrail policy.", reason)
	}
	return fmt.Sprintf(
		"[DefenseClaw] The model's response was blocked due to a "+
			"potential security concern (%s). "+
			"If you believe this is a false positive, contact your "+
			"administrator or adjust the guardrail policy.", reason)
}
