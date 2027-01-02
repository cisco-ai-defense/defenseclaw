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
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/trace"

	"golang.org/x/time/rate"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/configs"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/notifier"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/modelusage"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/routing/engine"
)

// guardrailListenAddr returns the TCP listen address for the guardrail HTTP server.
// Loopback-style hosts bind 127.0.0.1 only. Any other host (e.g. a container
// bridge IP) binds that address so peers outside the host loopback namespace
// can connect.
func guardrailListenAddr(port int, effectiveHost string) string {
	h := strings.TrimSpace(effectiveHost)
	if h == "" {
		h = "localhost"
	}
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return fmt.Sprintf("127.0.0.1:%d", port)
	default:
		return fmt.Sprintf("%s:%d", h, port)
	}
}

// ContentInspector abstracts guardrail inspection so the proxy can be
// tested with a mock inspector.
type ContentInspector interface {
	Inspect(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict
	InspectMidStream(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict
	SetScannerMode(mode string)
	// SetHILTConfig pushes the live human-in-the-loop view from
	// config.yaml into the inspector so the Rego policy reads
	// ``input.hilt.*`` from the latest values. Implementations that
	// don't care about HILT (e.g., test doubles) can no-op.
	SetHILTConfig(enabled bool, minSeverity string)
}

// maxBodyValues is guardrail.max_body_values: the most JSON values the proxy
// reads in one body or event to inspect it (0 in the walker means its
// default).
func (p *GuardrailProxy) streamHoldPartialAge() time.Duration {
	if p != nil && p.streamHoldPartialAgeForTest > 0 {
		return p.streamHoldPartialAgeForTest
	}
	return streamHoldMaxPartialAge
}

func (p *GuardrailProxy) streamKeepAliveInterval() time.Duration {
	if p != nil && p.streamKeepAliveAfterForTest > 0 {
		return p.streamKeepAliveAfterForTest
	}
	return streamKeepAliveAfter
}

func (p *GuardrailProxy) maxBodyValues() int {
	if p.cfg != nil {
		return p.cfg.MaxBodyValues
	}
	return 0
}

// GuardrailProxy is a pure Go LLM proxy that accepts OpenAI-compatible
// requests, runs guardrail inspection, and forwards to the upstream LLM
// provider.
type GuardrailProxy struct {
	// substrateOnce builds substrateHandler, the actor listener's view of
	// the proxy mux (SubstrateHandler).
	substrateOnce    sync.Once
	substrateHandler http.Handler
	// toolCallVerdictForTest, when set, decides every tool-call check in
	// place of the rules (inspectToolCalls). Only tests set it (the field is
	// unexported and nothing outside a _test.go file assigns it), to prove
	// the reply paths hold and refuse a call without real command content;
	// it is nil in every production proxy.
	toolCallVerdictForTest func(context.Context, json.RawMessage) *ScanVerdict

	// streamReadForTest, when set, is told after each read of a streamed
	// reply has been fully handled (everything it decided to send is
	// written) how many bytes of the stream have been read so far. Only
	// tests set it, to wait for the proxy at a point instead of sleeping; it
	// is nil in every production proxy.
	streamReadForTest func(total int)

	// streamHoldPartialAgeForTest and streamKeepAliveAfterForTest, when > 0,
	// override streamHoldMaxPartialAge and streamKeepAliveAfter for fast,
	// race-free stream-hold tests. Zero values use the production constants.
	streamHoldPartialAgeForTest time.Duration
	streamKeepAliveAfterForTest time.Duration

	// history is the inspect-once record of request history (substrate-1
	// GAP-0244, proxy_history_seen.go).
	history historySeen

	// kernelPeer names the verified caller of a request from the kernel
	// (managed hosts with routing on, S1 DESIGN 15.2 Q3); nil or false
	// leaves authentication as it was.
	kernelPeer func(r *http.Request, connectorName string) (string, bool)
	// generationSource is the gateway's published generation; each request
	// pins it in withProxyAgent. nil outside a gateway.
	generationSource func() *Generation
	// emergencyStop holds the live lock-free Emergency Stop runtime shared
	// with Sidecar/APIServer (nil when unconfigured or disengaged).
	emergencyStop *EmergencyStopRuntime
	cfg           *config.GuardrailConfig
	logger        *audit.Logger
	health        *SidecarHealth
	store         *audit.Store
	dataDir       string

	observabilityV8Mu                  sync.RWMutex
	observabilityV8Trace               lifecycleV8Runtime
	observabilityV8Egress              gatewayEgressV8Runtime
	observabilityV8EgressAuthoritative bool

	// connector is the active agent framework adapter. It handles
	// authentication and request signal extraction. When nil, the
	// proxy falls back to its built-in auth and routing logic for
	// backward compatibility.
	connector connector.Connector

	inspector    ContentInspector
	secureClient atomic.Bool
	gatewayToken string // gateway token, accepted in X-DC-Auth
	notify       *NotificationQueue
	webhooks     *WebhookDispatcher
	hilt         *HILTApprovalManager
	notifier     *notifier.Dispatcher

	// resolveProviderFn selects the upstream LLMProvider for a request.
	// Defaults to resolveProviderFromHeaders (uses X-DC-Target-URL).
	// Tests can override this to inject a mock provider.
	resolveProviderFn func(req *ChatRequest) LLMProvider

	// limiter caps the overall request rate to the proxy (all clients).
	// Defaults to 100 req/s with a burst of 200.
	limiter *rate.Limiter

	// Runtime config protected by rtMu. The central config reconciler pushes
	// validated config.yaml snapshots into these fields.
	rtMu         sync.RWMutex
	mode         string
	blockMessage string

	// registry + setupOpts enable runtime connector hot-swap when the
	// active connector changes in config.yaml.
	registry  *connector.Registry
	setupOpts connector.SetupOpts

	// hookGuard auto-heals the active connector's agent config file when
	// a user manually deletes the DefenseClaw hook block while the
	// gateway is running. nil when guardrail.hook_self_heal is disabled.
	// Repointed on runtime connector switch so it follows the active
	// connector.
	hookGuard *HookConfigGuard

	// Observability defaults set at bootstrap. defaultAgentName
	// falls back to cfg.Claw.Mode ("openclaw") when the request
	// does not carry an agent identifier; defaultPolicyID is the
	// active guardrail / admission policy identifier threaded into
	// tool and approval spans so per-policy aggregations in the
	// generated SIEM and dashboard summaries work correctly.
	defaultAgentName string
	defaultPolicyID  string

	// modelRouter is an optional embedded semantic router that selects
	// the optimal model/provider for each request based on content
	// signals. When nil, the proxy uses its default provider resolution.
	modelRouter ModelRouter

	// skipAuthForTest is a test-only escape hatch: when true,
	// authenticateRequest returns true without consulting the
	// connector / token / master-key. Plan B2 fails authentication
	// closed when no token is configured; the bulk of proxy_test.go
	// constructs a proxy directly without going through
	// NewGuardrailProxy (no token plumbing) and asserts behavior
	// downstream of auth. Tests that DO exercise the auth path
	// (TestTokenAuth_*, etc.) leave this false and present a real
	// X-DC-Auth header. Production callers MUST never set this —
	// it bypasses the security floor entirely.
	skipAuthForTest bool
}

// SetDefaultAgentName sets the agent name fallback for OTel spans when
// the request does not carry an identifier (e.g. cfg.Claw.Mode).
func (p *GuardrailProxy) SetDefaultAgentName(name string) {
	p.defaultAgentName = name
}

// SetDefaultPolicyID sets the active guardrail / admission policy id.
func (p *GuardrailProxy) SetDefaultPolicyID(id string) {
	p.defaultPolicyID = id
}

// SetHILTApprovalManager wires the human approval bridge used for guardrail
// confirm verdicts.
func (p *GuardrailProxy) SetHILTApprovalManager(m *HILTApprovalManager) {
	p.hilt = m
}

// SetNotifier wires the user-session OS notifier dispatcher used by
// the proxy to surface block / would-block events alongside the
// existing webhooks/audit fan-out. Safe to call with nil — the
// dispatcher's methods short-circuit on nil so the per-call site
// stays clean.
func (p *GuardrailProxy) SetNotifier(n *notifier.Dispatcher) {
	p.notifier = n
}

// handleListenerProof answers the OpenClaw plugin's listener proof on the
// guardrail port (writeGatewayTokenListenerProof). Secure Client serves no
// proof.
func (p *GuardrailProxy) handleListenerProof(w http.ResponseWriter, r *http.Request) {
	secureClient := false
	if cfg := proxyDecisionConfig(r.Context()); cfg != nil && cfg.SecureClientIntegration() {
		secureClient = true
	}
	// The OpenClaw plugin proves this listener with its connector-scoped
	// credential before it sends that credential and provider keys.
	pluginToken := ""
	if prover, ok := p.connector.(interface{ PluginProofToken() string }); ok {
		pluginToken = prover.PluginProofToken()
	}
	pluginAccount := ""
	if cfg := proxyDecisionConfig(r.Context()); cfg != nil {
		pluginAccount = strings.TrimSpace(cfg.Connectors.OpenClaw.PluginAccount)
	}
	if secureClient || ManagedEnterpriseActive() || (!writeGatewayTokenListenerProof(w, r, p.gatewayToken, pluginToken) &&
		!writeOpenClawPluginAccountProof(w, r, pluginToken, pluginAccount)) {
		p.emitProxyAuthFailure(r, "listener_proof_refused")
		writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}
}

// agentNameForRequest picks the most specific agent name available.
// Stream-provided hints win over the router default.
func (p *GuardrailProxy) agentNameForRequest(hint string) string {
	if strings.TrimSpace(hint) != "" {
		return hint
	}
	return p.defaultAgentName
}

// agentIDForRequest returns the configured logical agent id for this
// sidecar (from the shared registry), or empty string when no agent id
// was configured. Used to label LLM metrics / spans with a deployment-
// bounded identifier so o11y dashboards can group by agent without
// relying on the free-text agent name.
func (p *GuardrailProxy) agentIDForRequest() string {
	return SharedAgentRegistry().AgentID()
}

// recordProxyConnectorRequest counts one guarded model request for a proxy
// connector (OpenClaw, ZeptoClaw), whose traffic never reaches the hook
// handlers that count requests for hook connectors. Hook connectors are left
// out so their requests are not counted twice (GAP-2406).
func (p *GuardrailProxy) recordProxyConnectorRequest() {
	if p == nil || p.health == nil || p.connector == nil {
		return
	}
	if name := p.connector.Name(); connector.IsProxyConnector(name) {
		p.health.RecordConnectorRequestFor(name)
	}
}

// connectorName returns the active connector's name for telemetry labels.
func (p *GuardrailProxy) connectorName() string {
	if p.connector != nil {
		return p.connector.Name()
	}
	return "unknown"
}

// postCallContext bounds completion inspection by the caller's lifetime.
// Secure Client keeps its existing detached completion context.
func (p *GuardrailProxy) postCallContext(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := 30 * time.Second
	if p.cfg != nil && p.cfg.Judge.Timeout > 0 {
		timeout = time.Duration(p.cfg.Judge.Timeout * float64(time.Second))
	}
	if p.secureClient.Load() {
		parent = context.WithoutCancel(parent)
	}
	return context.WithTimeout(parent, timeout)
}

func (p *GuardrailProxy) resolveConfirm(ctx context.Context, r *http.Request, verdict *ScanVerdict, direction, model, mode string) {
	// Prompt-surface UX contract: confirm verdicts on the prompt
	// direction have no native approval surface on any current
	// connector. The chat-message HITL fallback that used to fire
	// here is unusable (operators couldn't reply in the right
	// format; the message itself re-triggered scanners), so we
	// demote prompt confirms to alert before any HILT call. We
	// deliberately scope this guard to confirm: a block verdict on
	// the prompt direction stands (guardrail.block_at is one threshold
	// on every surface).
	if verdict != nil && isPromptDirection(direction) && verdict.Action == guardrailActionConfirm {
		original := verdict.Action
		verdict.Action = guardrailActionAlert
		verdict.Reason = appendVerdictReason(verdict.Reason,
			fmt.Sprintf("policy-action=%s %s", original, promptSurfaceClampReason))
		return
	}

	if verdict == nil || mode != "action" || verdict.Action != guardrailActionConfirm {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	subject := guardrailApprovalSubject(direction, model)
	if p == nil || p.hilt == nil {
		verdict.Action = guardrailActionAlert
		verdict.Reason = appendVerdictReason(verdict.Reason, "human approval unsupported on this connector surface")
		if p != nil && p.logger != nil {
			_ = p.logger.LogActionCtx(ctx, hiltStatusUnsupported, subject, "surface=guardrail-proxy")
		}
		return
	}

	approved, status, err := p.hilt.Request(ctx, hiltSessionID(ctx, r), subject, verdict.Severity, verdict.Reason, 0,
		HILTApprovalContext{EvaluationID: verdict.EvaluationID, RuleIDs: verdict.RuleIDs})
	if approved {
		verdict.Action = guardrailActionAllow
		verdict.Reason = appendVerdictReason(verdict.Reason, "human approved once")
		return
	}
	if status == hiltStatusUnsupported {
		verdict.Action = guardrailActionAlert
		verdict.Reason = appendVerdictReason(verdict.Reason, "human approval unsupported on this connector surface")
		return
	}

	verdict.Action = guardrailActionBlock
	verdict.Reason = appendVerdictReason(verdict.Reason, hiltBlockReason(status, err))
}

func guardrailApprovalSubject(direction, model string) string {
	surface := "guardrail action"
	switch strings.TrimSpace(direction) {
	case "prompt":
		surface = "LLM prompt"
	case "completion":
		surface = "LLM completion"
	case "tool-call", "tool_call":
		surface = "LLM tool call"
	}
	if strings.TrimSpace(model) == "" {
		return surface
	}
	return surface + " for " + strings.TrimSpace(model)
}

func hiltSessionID(ctx context.Context, r *http.Request) string {
	if r != nil {
		env := audit.EnvelopeFromContext(r.Context())
		return firstNonEmpty(
			SessionIDFromContext(r.Context()),
			r.Header.Get(SessionIDHeader),
			r.Header.Get("X-Conversation-ID"),
			env.SessionID,
		)
	}
	env := audit.EnvelopeFromContext(ctx)
	return firstNonEmpty(SessionIDFromContext(ctx), env.SessionID)
}

func hiltBlockReason(status string, err error) string {
	switch status {
	case hiltStatusDenied:
		return "human approval denied"
	case hiltStatusTimeout:
		return "human approval timed out"
	case hiltStatusUnsupported:
		return "human approval unavailable"
	}
	if err != nil {
		return "human approval failed"
	}
	return "human approval not granted"
}

// NewGuardrailProxy constructs and wires a proxy. All provider routing is
// handled by the fetch interceptor's X-DC-Target-URL and X-AI-Auth headers.
// The conn parameter is the active connector for the configured agent framework;
// when non-nil, authentication and request signal extraction are delegated to it.
func NewGuardrailProxy(
	cfg *config.GuardrailConfig,
	ciscoAID *config.CiscoAIDefenseConfig,
	logger *audit.Logger,
	health *SidecarHealth,
	store *audit.Store,
	dataDir string,
	gatewayToken string,
	notify *NotificationQueue,
	rp *guardrail.RulePack,
	judgeLLM config.LLMConfig,
	conn connector.Connector,
) (*GuardrailProxy, error) {
	dotenvPath := filepath.Join(dataDir, ".env")

	var cisco *CiscoInspectClient
	if cfg.ScannerMode == "remote" || cfg.ScannerMode == "both" {
		cisco = NewCiscoInspectClient(ciscoAID, dotenvPath)
	}

	providers, _, _ := providerRegistrySnapshot()
	judge := NewLLMJudge(&cfg.Judge, judgeLLM, dotenvPath, rp, providers)

	inspector := NewGuardrailInspector(cfg.ScannerMode, cisco, judge)
	inspector.SetDetectionStrategy(
		cfg.DetectionStrategy,
		cfg.DetectionStrategyPrompt,
		cfg.DetectionStrategyCompletion,
		cfg.DetectionStrategyToolCall,
		cfg.JudgeSweep,
	)
	// Make config.yaml the single source of truth for HILT. The Rego policy
	// previously read `data.guardrail.hilt.*` from policies/rego/data.json,
	// which silently drifted out of sync with config.yaml whenever the
	// wizard updated one but not the other (see _sync_guardrail_hilt_to_opa
	// in cli/defenseclaw/commands/cmd_setup.py). Passing HILT through the
	// Rego `input` removes that coupling: finalize() now wires the live
	// config into every evaluation, and the policy prefers `input.hilt`
	// over `data.guardrail.hilt` (the data path is preserved as a fallback
	// for non-gateway callers like direct `opa eval` runs).
	inspector.SetHILTConfig(cfg.HILT.Enabled, cfg.HILT.MinSeverity)

	// Sidecar resolves or synthesizes the gateway token synchronously before
	// starting the API and guardrail runtimes. Reuse that exact credential
	// here. Independently calling EnsureGatewayToken would generate a dotenv
	// token when the configured credential was inline, causing the proxy and
	// daemon readiness/status clients to diverge from the already-running API.
	if strings.TrimSpace(gatewayToken) == "" {
		return nil, errors.New("gateway token is unavailable")
	}

	// Inject credentials into the connector so its Authenticate() method
	// can validate tokens without the proxy duplicating the logic.
	if conn != nil {
		conn.SetCredentials(gatewayToken)
	}

	p := &GuardrailProxy{
		cfg:          cfg,
		logger:       logger,
		health:       health,
		store:        store,
		dataDir:      dataDir,
		connector:    conn,
		inspector:    inspector,
		gatewayToken: gatewayToken,
		notify:       notify,
		limiter:      rate.NewLimiter(rate.Limit(100), 200),
		modelRouter:  nil,
	}
	p.mode, p.blockMessage = proxyPosture(cfg, p.servedConnectorLocked())
	p.resolveProviderFn = p.resolveProviderFromHeaders
	return p, nil
}

// proxyPosture is the guardrail mode and block message the proxy enforces for
// the connector it serves: that connector's own values
// (guardrail.connectors.<name>.mode and block_message, which `guardrail mode
// action --connector <name>` and `setup <name> --mode` write) over the global
// ones, as `guardrail status` and the hook path (inspectMode) resolve them.
// Reading only the global mode left an OpenClaw set to action alerting on
// what status said it blocked (GAP-0421). The Secure Client integration keeps
// the global values, as inspectMode and toolCallAction do.
func proxyPosture(cfg *config.GuardrailConfig, connectorName string) (mode, blockMessage string) {
	if cfg == nil {
		return "", ""
	}
	if ManagedEnterpriseActive() || strings.TrimSpace(connectorName) == "" {
		return cfg.Mode, cfg.BlockMessage
	}
	return cfg.EffectiveMode(connectorName), cfg.EffectiveBlockMessage(connectorName)
}

// SetConnectorSwitchState stores the registry and setup options so the proxy
// can hot-swap connectors when config.yaml changes.
func (p *GuardrailProxy) SetConnectorSwitchState(reg *connector.Registry, opts connector.SetupOpts) {
	p.registry = reg
	p.setupOpts = opts
}

// SetManagedInspection swaps in a managed-mode AID inspector after
// construction and toggles the managed verdict-merge dispatch on the
// underlying GuardrailInspector. Called only by the sidecar boot path
// when deployment_mode = managed_enterprise (see
// Sidecar.runActiveGuardrail). Pass replacement == nil with
// managed == true to explicitly disable remote inspection in managed
// mode (fail-closed when the managed cloud auth provider is unavailable).
//
// The proxy stores its inspector under the ContentInspector interface,
// so this method type-asserts down to *GuardrailInspector to reach the
// concrete setters. A non-matching implementation (test double) is a
// no-op — the managed toggle only matters for the real inspector wired
// by NewGuardrailProxy.
func (p *GuardrailProxy) SetManagedInspection(managed bool, replacement Inspector) {
	if p == nil {
		return
	}
	g, ok := p.inspector.(*GuardrailInspector)
	if !ok {
		return
	}
	if managed {
		g.SetManagedMode(true)
		g.SetCiscoInspector(replacement)
	}
}

// ReloadCiscoClient rebuilds the open-source AI Defense client of a proxy
// built for a remote scanner mode from the reloaded cisco_ai_defense.
func (p *GuardrailProxy) ReloadCiscoClient(aid *config.CiscoAIDefenseConfig, dataDir string) {
	if p == nil || aid == nil {
		return
	}
	g, ok := p.inspector.(*GuardrailInspector)
	if !ok || g.managedMode {
		return
	}
	p.rtMu.Lock()
	defer p.rtMu.Unlock()
	if mode := p.cfg.ScannerMode; mode != "remote" && mode != "both" {
		return
	}
	if client := NewCiscoInspectClient(aid, filepath.Join(dataDir, ".env")); client != nil {
		g.SetCiscoInspector(client)
		return
	}
	g.SetCiscoInspector(nil)
}

// SetSecureClientIntegration preserves the existing judge prompt for Secure Client.
// The sidecar calls this before serving proxy requests. Later generations get
// a shared judge that buildSharedJudge already marks.
func (p *GuardrailProxy) SetSecureClientIntegration(enabled bool) {
	if p == nil {
		return
	}
	p.secureClient.Store(enabled)
	g, ok := p.inspector.(*GuardrailInspector)
	if !ok {
		return
	}
	if judge := g.currentJudge(); judge != nil && judge.secureClient != enabled {
		judge.secureClient = enabled
		if enabled && judge.cfg != nil && !judge.cfg.MaxParallelExplicit && judge.cfg.MaxParallel == 0 {
			judge.calls = nil
		}
	}
}

// servedConnector is the connector this proxy serves: the wired connector
// (guardrail.connector may be empty for OpenClaw), never the /c/<name>/ path
// prefix or a header.
func (p *GuardrailProxy) servedConnector() string {
	p.rtMu.RLock()
	defer p.rtMu.RUnlock()
	return p.servedConnectorLocked()
}

// servedConnectorLocked is servedConnector for a caller that holds rtMu (or
// owns p before it is shared).
func (p *GuardrailProxy) servedConnectorLocked() string {
	if p.connector != nil {
		return p.connector.Name()
	}
	if p.cfg != nil {
		return p.cfg.Connector
	}
	return ""
}

// withProxyAgent attributes an authenticated proxy request to the agent
// install the proxy serves, as acpEvaluationContext does for ACP: the agent
// identity the hook path derives for the proxy's connector and the verified
// user, recorded for `defenseclaw agent identities`. It then resolves the
// request's guardrail profile with that connector and agent, so connectors
// and agents assignments decide proxy traffic as explain says they do.
type unverifiedProxyCallerKey struct{}

func (p *GuardrailProxy) withProxyAgent(r *http.Request) *http.Request {
	ctx := r.Context()
	// One generation decides the request: its rules, local patterns,
	// profiles and the policy stamp of its records (GAP-0455). An unverified
	// caller keeps the base guardrail of that same generation.
	set := liveGuardrailProfiles.Load()
	if p.generationSource != nil {
		if g := p.generationSource(); g.published() {
			ctx = withPinnedGeneration(ctx, g)
			set = pinnedGeneration(ctx).Profiles
		}
	}
	substrateCall := isSubstrateActorRequest(ctx)
	if _, verified := verifiedSubjectFromContext(ctx); !verified && !substrateCall && !p.presentsOwnerCredential(r) {
		// A provider key admits model traffic but says nothing about who sent it.
		// Keep the proxy's base guardrail and leave the owner's agent unclaimed.
		return r.WithContext(context.WithValue(ctx, unverifiedProxyCallerKey{}, true))
	}
	connectorName := p.servedConnector()
	if substrateCall {
		// An actor runs the connector of its registration, not the proxy's.
		if reg, ok := substrateRegistrationFrom(ctx); ok {
			connectorName = config.NormalizeConnectorName(reg.Connector)
		}
	}
	if identity := AgentIdentityFromContext(ctx); identity.IdentityID == "" {
		if facts := resolveHookAgentIdentity(ctx, agentHookRequest{ConnectorName: connectorName}); facts.ID != "" {
			facts = sharedAgentIdentities.withSessionRoot(facts, SessionIDFromContext(ctx), "")
			identity.IdentityID, identity.IdentityVerified = facts.ID, facts.Verified
			identity.InstallRoot, identity.ClaimedRoot = agentRootText(facts.InstallFP), facts.InstallHint
			ctx = ContextWithAgentIdentity(ctx, identity)
			sharedAgentIdentities.observeTraffic(facts)
		}
	}
	// The proxy decides by the inspect mode.
	return r.WithContext(withGuardrailProfile(withProfilePath(ctx, profilePathInspect), set, connectorName))
}

// profileModeFor applies the request's identity-based guardrail profile to
// the proxy's mode and block message. It changes them only for a request
// with a verified user-scoped identity (profileProxyOverride).
func (p *GuardrailProxy) profileModeFor(ctx context.Context, mode, blockMessage string) (string, string) {
	profileMode, profileMessage, ok := profileProxyOverride(ctx, p.servedConnector())
	if !ok {
		return mode, blockMessage
	}
	if profileMessage != "" {
		blockMessage = profileMessage
	}
	return config.NormalizeHookMode(profileMode), blockMessage
}

// ApplyGuardrailConfig applies a validated config.yaml guardrail snapshot to
// the live proxy without rereading any side files.
func (p *GuardrailProxy) ApplyGuardrailConfig(cfg *config.GuardrailConfig) {
	if p == nil || cfg == nil {
		return
	}
	p.rtMu.Lock()
	p.cfg = cfg
	if cfg.ScannerMode == "local" || cfg.ScannerMode == "remote" || cfg.ScannerMode == "both" {
		p.inspector.SetScannerMode(cfg.ScannerMode)
	}
	p.inspector.SetHILTConfig(cfg.HILT.Enabled, cfg.HILT.MinSeverity)
	if strategySetter, ok := p.inspector.(interface {
		SetDetectionStrategy(global, prompt, completion, toolCall string, sweep bool)
	}); ok {
		strategySetter.SetDetectionStrategy(
			cfg.DetectionStrategy,
			cfg.DetectionStrategyPrompt,
			cfg.DetectionStrategyCompletion,
			cfg.DetectionStrategyToolCall,
			cfg.JudgeSweep,
		)
	}
	if newName := strings.TrimSpace(cfg.Connector); newName != "" {
		p.switchConnectorLocked(strings.ToLower(newName))
	}
	p.mode, p.blockMessage = proxyPosture(cfg, p.servedConnectorLocked())
	p.rtMu.Unlock()
}

// toolCallAction maps tool calls found in a response with the thresholds of
// the request's connector and verified profile.
func (p *GuardrailProxy) toolCallVerdictAction(ctx context.Context, findings []RuleFinding) string {
	connectorName := thresholdConnectorFrom(ctx)
	if ManagedEnterpriseActive() {
		// The Secure Client integration keeps the global levels here.
		connectorName = ""
	}
	if cfg := requestPolicyConfig(ctx); cfg != nil {
		return profileMeetActionForFindings(ctx, cfg, connectorName, findings, false, false)
	}
	p.rtMu.RLock()
	gc := p.cfg
	p.rtMu.RUnlock()
	return guardrailActionForGuardrailFindings(gc, connectorName, findings, false)
}

// SetJudge replaces the inspector's LLM judge with the generation's shared
// judge (nil disables it).
func (p *GuardrailProxy) SetJudge(judge *LLMJudge) {
	if p == nil {
		return
	}
	if setter, ok := p.inspector.(interface{ SetJudge(*LLMJudge) }); ok {
		setter.SetJudge(judge)
	}
}

// StartHookConfigGuard launches the connector hook self-heal guard bound to
// ctx. It must be called after the connector's initial Setup so the watched
// config files already exist. The guard is owned by the proxy and repointed on
// runtime connector switch. The guard goroutine stops when ctx is cancelled.
//
// Started for both proxy-bound and observability-only connectors: hook-native
// connectors (codex, claudecode, cursor, ...) never reach proxy.Run, so the
// caller (runGuardrail) is responsible for invoking this before the
// observability short-circuit.
func (p *GuardrailProxy) StartHookConfigGuard(
	ctx context.Context,
	conn connector.Connector,
	opts connector.SetupOpts,
	prepare func(*HookConfigGuard),
) *HookConfigGuard {
	if p == nil {
		return nil
	}
	debounce := time.Duration(p.cfg.HookSelfHealDebounceMs) * time.Millisecond
	guard := NewHookConfigGuard(p.logger, p.proxyOperationalV8Runtime(), debounce)
	if prepare != nil {
		prepare(guard)
	}
	guard.SetHealNotifier(p.notifyHookHealed)
	if !guard.Start(ctx, conn, opts) {
		return nil
	}
	p.hookGuard = guard
	return guard
}

// notifyHookHealed fans a successful hook re-install out to the configured
// webhook endpoints, mirroring the watchdog health-event path. The durable
// audit row and OTel metric are emitted by the guard itself; this adds the
// outbound notifier channel so operators learn that a connector hook was
// tampered with and restored.
func (p *GuardrailProxy) notifyHookHealed(connectorName string, paths []string) {
	if p == nil || p.webhooks == nil {
		return
	}
	p.webhooks.Dispatch(audit.Event{
		Timestamp: time.Now().UTC(),
		Action:    string(audit.ActionConnectorHookRepaired),
		Target:    connectorName,
		Actor:     "defenseclaw-hook-guard",
		Details:   fmt.Sprintf("re-installed connector hook config after manual removal: %s", strings.Join(paths, ", ")),
		Severity:  "HIGH",
	})
}

// SetWebhookDispatcher attaches a webhook dispatcher for guardrail block notifications.
func (p *GuardrailProxy) SetWebhookDispatcher(d *WebhookDispatcher) {
	p.webhooks = d
}

// Run starts the HTTP server and blocks until ctx is cancelled.
// proxyMux is the proxy route table.
func (p *GuardrailProxy) proxyMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", p.handleChatCompletion)
	mux.HandleFunc("/chat/completions", p.handleChatCompletion)
	mux.HandleFunc("/v1/models", p.handleModels)
	mux.HandleFunc("/models", p.handleModels)
	mux.HandleFunc("/health/liveness", p.handleHealth)
	if ManagedEnterpriseActive() {
		// Secure Client keeps the LiteLLM-era alias (issue #1092).
		mux.HandleFunc("/health/liveliness", p.handleHealth)
	}
	mux.HandleFunc("/health/readiness", p.handleHealth)
	mux.HandleFunc("/health", p.handleHealth)
	// Layer 3 (observability): egress events reported back from the
	// TypeScript fetch-interceptor. Authenticated with the same
	// X-DC-Auth flow as every other proxy path.
	mux.HandleFunc("/v1/events/egress", p.handleEgressEvent)
	// Layer 4 (governance): the TypeScript fetch-interceptor fetches
	// the merged provider list (built-ins + ~/.defenseclaw/custom-providers.json)
	// at bootstrap so operators can extend coverage without rebuilding
	// the Go binary. Authenticated because provider metadata is operator
	// configuration state; the interceptor supplies X-DC-Auth.
	mux.HandleFunc("/v1/config/providers", p.handleListProviders)
	// Operator trigger to reread the overlay at runtime after editing
	// custom-providers.json. Requires X-DC-Auth (same as every other
	// mutating endpoint) to prevent a hostile local process from
	// rolling the registry.
	mux.HandleFunc("/v1/config/providers/reload", p.handleReloadProviders)
	// The OpenClaw plugin proves this listener with the gateway token before
	// it sends that token or a provider key (GAP-0594).
	mux.HandleFunc(connector.UserScopedListenerProofPath, p.handleListenerProof)
	// Catch-all for provider-native paths (e.g. /v1/messages for Anthropic,
	// /v1beta/models/*/generateContent for Gemini). The fetch interceptor
	// preserves the original path; we inspect the content then forward verbatim
	// to the real upstream from X-DC-Target-URL.
	mux.HandleFunc("/", p.handlePassthrough)
	return mux
}

// SubstrateHandler serves the model calls of verified Agent Substrate
// actors (the actor listener's /llm route): the proxy routes with the
// profile threshold scope. The actor listener has already authenticated
// the caller, minted the request ID and set the correlation; a request
// without a verified actor is refused by authenticateRequest as usual.
func (p *GuardrailProxy) SubstrateHandler() http.Handler {
	// Built once per proxy: the actor listener calls it per request
	// (GAP-0061).
	p.substrateOnce.Do(func() { p.substrateHandler = p.thresholdScopeMiddleware(p.proxyMux()) })
	return p.substrateHandler
}

func (p *GuardrailProxy) Run(ctx context.Context) error {
	if !p.cfg.Enabled {
		p.health.SetGuardrail(StateDisabled, "", nil)
		fmt.Fprintf(os.Stderr, "[guardrail] disabled (enable via: defenseclaw setup guardrail)\n")
		<-ctx.Done()
		return nil
	}

	mux := p.proxyMux()

	addr := guardrailListenAddr(p.cfg.Port, p.cfg.EffectiveHost())
	InstallSharedAgentRegistry("", strings.TrimSpace(p.defaultAgentName))
	// Strip a /c/<connector>/ prefix (OpenClaw and ZeptoClaw routes) so
	// connector-routed traffic hits the same handlers as fetch-interceptor
	// traffic.
	stripped := connectorPrefixStripper(openClawBlockNoticeMiddleware(mux, p.openClawNoticeAuthorized), p.registry)
	scoped := p.thresholdScopeMiddleware(stripped)
	limited := p.rateLimitMiddleware(scoped)
	logged := p.requestLogger(limited)
	// Middleware ordering matters for v7 correlation: request_id
	// must be in the context BEFORE CorrelationMiddleware freezes
	// the audit envelope, otherwise every audit row emitted from a
	// proxy request will have request_id=NULL. Outer→inner on the
	// actual request path is therefore:
	//   trace context → requestID → correlation → requestLogger → rate → mux
	// which we construct by wrapping inside-out.
	withCorr := CorrelationMiddleware(SharedAgentRegistry())(logged)
	withRequestID := p.requestIDMiddleware(dropProxyUserClaims(withCorr))
	handler := inboundTraceContextMiddleware(withRequestID)
	// The kernel peer of a loopback caller is read once per connection,
	// and only when a managed routing request asks (proxyKernelPeer).
	srv := &http.Server{Addr: addr, Handler: handler, ConnContext: acpPeerConnContext}

	p.health.SetGuardrail(StateStarting, "", map[string]interface{}{
		"port": p.cfg.Port,
		"mode": p.mode,
		"addr": addr,
	})
	fmt.Fprintf(os.Stderr, "[guardrail] starting proxy (addr=%s mode=%s model=%s)\n",
		addr, p.mode, p.cfg.ModelName)
	_ = p.logger.LogAction(string(audit.ActionGuardrailStart), "",
		fmt.Sprintf("port=%d mode=%s model=%s", p.cfg.Port, p.mode, p.cfg.ModelName))
	emitLifecycle(ctx, "guardrail", "start", map[string]string{
		"port":  fmt.Sprintf("%d", p.cfg.Port),
		"mode":  p.mode,
		"model": p.cfg.ModelName,
		"addr":  addr,
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	// Wait briefly for the server to bind, then mark healthy.
	select {
	case err := <-errCh:
		p.health.SetGuardrail(StateError, err.Error(), nil)
		if errors.Is(err, syscall.EADDRINUSE) {
			// GAP-1701: name the setting to change.
			return fmt.Errorf("proxy: listen %s: %w (another program or account holds this port; "+
				"move this account's guardrail proxy with: defenseclaw setup guardrail --port <free port> --non-interactive)", addr, err)
		}
		return fmt.Errorf("proxy: listen %s: %w", addr, err)
	case <-time.After(200 * time.Millisecond):
		p.health.SetGuardrail(StateRunning, "", map[string]interface{}{
			"port": p.cfg.Port,
			"mode": p.mode,
			"addr": addr,
		})
		fmt.Fprintf(os.Stderr, "[guardrail] proxy ready on %s\n", addr)
		_ = p.logger.LogAction(string(audit.ActionGuardrailHealthy), "", fmt.Sprintf("port=%d", p.cfg.Port))
		emitLifecycle(ctx, "guardrail", "ready", map[string]string{
			"port": fmt.Sprintf("%d", p.cfg.Port),
		})
	}

	select {
	case err := <-errCh:
		p.health.SetGuardrail(StateError, err.Error(), nil)
		return fmt.Errorf("proxy: server error: %w", err)
	case <-ctx.Done():
		p.health.SetGuardrail(StateStopped, "", nil)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

// rateLimitMiddleware rejects requests that exceed the proxy-wide rate limit
// with HTTP 429 to prevent upstream provider saturation and LLM judge overload.
func (p *GuardrailProxy) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.limiter != nil && !p.limiter.Allow() {
			route := r.URL.Path
			if r.Pattern != "" {
				route = r.Pattern
			}
			p.recordProxyRateLimitV8(r.Context(), route)
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":{"message":"rate limit exceeded","type":"rate_limit_error"}}`, http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// connectorPrefixStripper strips /c/<connector-name>/ from the URL path so
// connector-routed traffic reaches the same handlers as fetch-interceptor
// traffic. For example, Claude Code sets ANTHROPIC_BASE_URL to
// http://proxy:4000/c/claudecode; the SDK then POSTs to
// /c/claudecode/v1/messages. This middleware rewrites that to /v1/messages.
//
// Security: the connector name must pass charset validation AND exist in
// the registry. Paths containing percent-encoded slashes (%2f/%2F) or
// dot-dot segments are rejected before any stripping occurs.
// thresholdScopeMiddleware records the connector this proxy serves (the
// server-side active connector, never a URL or header value) so guardrail
// decisions resolve that connector's thresholds.
func (p *GuardrailProxy) thresholdScopeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.rtMu.RLock()
		name := ""
		if p.connector != nil {
			name = p.connector.Name()
		}
		p.rtMu.RUnlock()
		next.ServeHTTP(w, r.WithContext(withThresholdConnector(r.Context(), name)))
	})
}

func connectorPrefixStripper(next http.Handler, reg *connector.Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path

		if strings.Contains(r.URL.RawPath, "%2f") || strings.Contains(r.URL.RawPath, "%2F") ||
			strings.Contains(r.URL.RawPath, "%5c") || strings.Contains(r.URL.RawPath, "%5C") {
			http.Error(w, "encoded path separators not allowed", http.StatusBadRequest)
			return
		}

		if strings.Contains(p, "..") {
			http.Error(w, "path traversal not allowed", http.StatusBadRequest)
			return
		}

		if strings.HasPrefix(p, "/c/") {
			if idx := strings.Index(p[3:], "/"); idx >= 0 {
				name := p[3 : 3+idx]
				if !isValidConnectorName(name) {
					http.Error(w, "invalid connector name", http.StatusBadRequest)
					return
				}
				if reg != nil {
					if _, ok := reg.Get(name); !ok {
						http.Error(w, "unknown connector", http.StatusNotFound)
						return
					}
				}
				r.URL.Path = p[3+idx:]
				r.URL.RawPath = ""
				r = r.WithContext(context.WithValue(r.Context(), proxyConnectorKey{}, name))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// openClawNoticeAuthorized reports whether r carries the gateway owner's
// credential, the one OpenClaw's fetch interceptor sends (GAP-0644).
func (p *GuardrailProxy) openClawNoticeAuthorized(r *http.Request) bool {
	return p.skipAuthForTest || p.presentsOwnerCredential(r)
}

func isValidConnectorName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// requestLogger wraps a handler and logs every incoming request so we can
// diagnose 404s and unexpected paths from upstream callers.
func (p *GuardrailProxy) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(os.Stderr, "[guardrail] ← %s %s (from %s, content-length=%d)\n",
			r.Method, r.URL.Path, r.RemoteAddr, r.ContentLength)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.status == http.StatusNotFound {
			fmt.Fprintf(os.Stderr, "[guardrail] 404 NOT FOUND: %s %s — no handler registered for this path\n",
				r.Method, r.URL.Path)
		}
	})
}

// passthroughUpstreamAuth picks the upstream credential of a passthrough
// request. Priority: (1) X-AI-Auth from the fetch interceptor (normalized to
// "Bearer <key>" regardless of the original header), (2) api-key (Azure),
// (3) x-api-key (Anthropic), (4) Authorization. A stale sk-dc- value left in a pre-1.0.10 agent config
// is skipped so it is never forwarded as a provider key (remove in 1.1).
func passthroughUpstreamAuth(h http.Header) string {
	if aiAuth := h.Get("X-AI-Auth"); aiAuth != "" && !strings.HasPrefix(aiAuth, "Bearer sk-dc-") {
		return aiAuth
	}
	if azKey := h.Get("api-key"); azKey != "" {
		return "Bearer " + azKey
	}
	if xKey := h.Get("x-api-key"); xKey != "" {
		return "Bearer " + xKey
	}
	if auth := h.Get("Authorization"); auth != "" && !strings.HasPrefix(auth, "Bearer sk-dc-") {
		return auth
	}
	return ""
}

// setPassthroughUpstreamAuth sets the single resolved auth header: Anthropic
// expects x-api-key, Azure expects api-key, others use Authorization.
func setPassthroughUpstreamAuth(h http.Header, provider, upstreamAuth string) {
	if upstreamAuth == "" {
		return
	}
	switch provider {
	case "anthropic":
		h.Set("x-api-key", strings.TrimPrefix(upstreamAuth, "Bearer "))
	case "azure":
		h.Set("api-key", strings.TrimPrefix(upstreamAuth, "Bearer "))
	default:
		h.Set("Authorization", upstreamAuth)
	}
}

// handleReadOnlyPassthrough forwards a GET or HEAD that the fetch
// interceptor redirected (model lists, pricing, Ollama /api/tags) to its
// X-DC-Target-URL. Such a request has no body to inspect, so it is sent on
// as is. An empty 200 made OpenClaw fail to parse the model list (GAP-2213).
func (p *GuardrailProxy) handleReadOnlyPassthrough(w http.ResponseWriter, r *http.Request) {
	r, ok := p.authenticateRequest(r)
	if !ok {
		writeOpenAIError(w, http.StatusUnauthorized, "invalid API key")
		return
	}
	// A read-only call is agent traffic too: an active Emergency Stop
	// refuses it before anything is forwarded.
	if p.emergencyStopReadOnlyProxy(w, r) {
		return
	}
	targetOrigin := strings.TrimRight(r.Header.Get("X-DC-Target-URL"), "/")
	if !isKnownProviderDomain(targetOrigin + r.URL.Path) {
		fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED %s passthrough to unknown domain: %s (path=%s)\n", r.Method, scrubURLSecrets(targetOrigin), r.URL.Path)
		writeOpenAIError(w, http.StatusForbidden, "target URL does not match any known LLM provider domain")
		return
	}
	upstreamURL := targetOrigin + r.URL.RequestURI()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	upstreamReq, err := http.NewRequestWithContext(ctx, r.Method, upstreamURL, nil)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "failed to create upstream request: "+err.Error())
		return
	}
	if p.cfg != nil && p.cfg.LLM.ForwardCustomHeadersEnabled() {
		if _, herr := CopyForwardableHeaders(upstreamReq.Header, r.Header); herr != nil {
			writeOpenAIError(w, httpStatusForHeaderError(herr), "invalid forwarded headers: "+herr.Error())
			return
		}
	}
	setPassthroughUpstreamAuth(upstreamReq.Header, inferProviderFromURL(targetOrigin+r.URL.Path), passthroughUpstreamAuth(r.Header))
	fmt.Fprintf(os.Stderr, "[guardrail] %s passthrough → %s\n", r.Method, scrubURLSecrets(upstreamURL))
	resp, err := doProviderRequest(upstreamReq, p.emitEgress)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, upstreamErrorMessage("upstream error: ", err))
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 32*1024*1024))
}

// handlePassthrough handles provider-native API paths (e.g. /v1/messages for
// Anthropic, /v1beta/models/*/generateContent for Gemini) that the fetch
// interceptor redirects to the proxy while preserving the original path.
//
// It extracts user-visible text for inspection, then forwards the entire
// original request body and headers verbatim to the real upstream URL
// (from X-DC-Target-URL + original path). No format translation is needed.
func (p *GuardrailProxy) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if r.Header.Get("X-DC-Target-URL") == "" {
			// GET on unknown paths (health probes, etc.) — just 200 OK.
			w.WriteHeader(http.StatusOK)
			return
		}
		p.handleReadOnlyPassthrough(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r, ok := p.authenticateRequest(r)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid API key","type":"authentication_error","code":"invalid_api_key"}}`))
		return
	}

	// OpenAI-compatible paths (e.g. /api/v1/chat/completions from OpenRouter)
	// must use handleChatCompletion which has proper streaming SSE support.
	// Passthrough's io.Copy doesn't flush, breaking streaming responses.
	if strings.HasSuffix(r.URL.Path, "/chat/completions") {
		p.handleChatCompletion(w, r)
		return
	}
	r = p.withProxyAgent(r)
	if refuseProfileProxy(w, r) {
		return
	}
	// A hop the interceptor rewrote is agent traffic here too, so doctor does
	// not report the OpenClaw Responses calls the proxy handled as a bypass
	// (GAP-0245). Secure Client keeps the health record of main (issue #1092).
	if strings.TrimSpace(r.Header.Get("X-DC-Target-URL")) != "" && !ManagedEnterpriseActive() {
		p.health.RecordAgentProxyTraffic()
	}

	// Peek the body once so the shape classifier can run even when the
	// URL is unknown. 10 MiB cap matches the original io.Copy budget.
	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	// One decoder for the request and the replies (proxy_body_decode.go): the
	// guardrail reads the body the way the provider will. What cannot be
	// decoded takes the fail mode below, once the label and mode are known.
	var bodyUndecodable string
	var wireBody []byte // the body as the client sent it, when it was decoded
	wireEnc, wireCT := r.Header.Get("Content-Encoding"), r.Header.Get("Content-Type")
	jsonHint := strings.Contains(strings.ToLower(wireCT), "json")
	if dec, derr := decodeBody(r.Header, body); derr != nil {
		bodyUndecodable = derr.Error()
	} else if dec.Decoded || dec.Transcoded {
		wireBody, body = body, dec.Text
		if dec.Decoded {
			r.Header.Del("Content-Encoding")
		}
		if strings.Contains(strings.ToLower(wireCT), "charset") {
			r.Header.Set("Content-Type", "application/json")
		}
	}

	targetOrigin := r.Header.Get("X-DC-Target-URL")
	// Native-binary connectors (codex, zeptoclaw) can't inject
	// X-DC-Target-URL. Ask the active connector to resolve the
	// upstream from its provider snapshot before bailing.
	connForwardKey := ""
	connExtraHeaders := map[string]string{}
	if targetOrigin == "" {
		if cs := hydrateConnectorSignalsFull(p.connector, r, body); cs != nil {
			if cs.RawUpstream != "" {
				targetOrigin = cs.RawUpstream
				connForwardKey = cs.RawAPIKey
			}
			if cs.ExtraHeaders != nil {
				connExtraHeaders = cs.ExtraHeaders
			}
		}
	}
	// Direct-provider fallback: when neither the fetch interceptor nor a
	// connector supplied an upstream (e.g. ZeptoClaw configured with only
	// api_base and no api_key, or any agent pointed straight at the
	// guardrail proxy as a custom OpenAI-compatible endpoint), hydrate
	// from the gateway's own config — the same fallback that
	// resolveConfiguredProvider applies on the chat/completions path —
	// so the Responses API (/v1/responses) and other provider-native
	// passthrough paths reach the configured custom provider instead of
	// being rejected with 400.
	if targetOrigin == "" {
		if base := strings.TrimSpace(p.cfg.LLM.BaseURL); base != "" {
			cfgModel := p.cfg.Model
			if cfgModel == "" {
				fmt.Fprintf(os.Stderr, "[guardrail] passthrough: llm.base_url set but no llm.model configured — cannot hydrate upstream auth\n")
			} else if resolvedKey := p.resolveDirectProviderUpstreamKey(""); resolvedKey != "" {
				targetOrigin = base
				connForwardKey = resolvedKey
				fmt.Fprintf(os.Stderr, "[guardrail] passthrough: direct-provider hydration model=%q base=%s\n",
					cfgModel, scrubURLSecrets(base))
			} else {
				fmt.Fprintf(os.Stderr, "[guardrail] passthrough: no API key available for configured model %q\n", cfgModel)
			}
		}
	}
	if targetOrigin == "" {
		// No target URL from fetch interceptor, connector snapshot, or
		// gateway-configured custom provider; reject.
		writeOpenAIError(w, http.StatusBadRequest, "missing X-DC-Target-URL header and no llm.base_url configured")
		return
	}
	if connForwardKey != "" && r.Header.Get("X-AI-Auth") == "" {
		r.Header.Set("X-AI-Auth", "Bearer "+connForwardKey)
	}

	// The fetch interceptor sets X-DC-Target-URL to the request origin only
	// (scheme://host). Rejoin the incoming request path so that path-prefixed
	// provider entries in providers.json (e.g. "chatgpt.com/backend-api") can
	// be matched correctly by the allowlist and the provider inference.
	targetForMatch := targetOrigin + r.URL.Path

	// Three-branch passthrough policy:
	//   known       → forward and audit as normal (legacy behavior)
	//   shape       → shape classifier says this is an LLM body but the
	//                 host is unknown; forward IFF
	//                 guardrail.allow_unknown_llm_domains=true, always
	//                 emit an egress event, never forward to a private /
	//                 link-local IP (SSRF defense in depth)
	//   passthrough → blocked outright; caller sees 403
	//
	// Every branch emits an EventEgress below so the operator can
	// tune the allowlist confidently. See internal/gateway/events.go.
	targetHost := ""
	if u, perr := url.Parse(targetOrigin); perr == nil {
		targetHost = u.Hostname()
	}
	branch := "passthrough"
	bodyShape := BodyShapeNone
	if isKnownProviderDomain(targetForMatch) {
		branch = "known"
	} else {
		if shape, ok := isLLMShapedBody(body); ok {
			bodyShape = shape
			branch = "shape"
		}
	}

	mkEgress := func(decision, reason string) gatewaylog.EgressPayload {
		return gatewaylog.EgressPayload{
			TargetHost:   targetHost,
			TargetPath:   r.URL.Path,
			BodyShape:    string(bodyShape),
			LooksLikeLLM: branch != "passthrough",
			Branch:       branch,
			Decision:     decision,
			Reason:       reason,
			Source:       "go",
		}
	}

	if branch == "passthrough" {
		fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED passthrough to unknown domain: %s (path=%s)\n", targetOrigin, r.URL.Path)
		p.emitEgress(r.Context(), mkEgress("block", "unknown-host-no-shape"))
		writeOpenAIError(w, http.StatusForbidden, "target URL does not match any known LLM provider domain")
		return
	}

	if branch == "shape" {
		// SSRF defense-in-depth: never forward an LLM-shaped request
		// to a private / link-local IP even when AllowUnknownLLMDomains
		// is on. A malicious skill could point the LLM SDK at the cloud
		// IMDS endpoint (169.254.169.254) and happen to send a
		// `messages`-shaped body.
		if isPrivateHost(targetHost) {
			fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED LLM-shaped passthrough to private IP: %s\n", targetHost)
			p.emitEgress(r.Context(), mkEgress("block", "private-ip"))
			writeOpenAIError(w, http.StatusForbidden, "target host resolves to a private address")
			return
		}
		allow := false
		if p.cfg != nil {
			allow = p.cfg.AllowUnknownLLMDomains
		}
		if !allow {
			fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED shape-detected passthrough to unknown domain: %s (shape=%s)\n", targetHost, bodyShape)
			p.emitEgress(r.Context(), mkEgress("block", "allow-unknown-disabled"))
			writeOpenAIError(w, http.StatusForbidden, "target URL does not match any known LLM provider domain (set guardrail.allow_unknown_llm_domains to permit)")
			return
		}
		p.emitEgress(r.Context(), mkEgress("allow", "allow-unknown-enabled"))
	} else {
		p.emitEgress(r.Context(), mkEgress("allow", "known-provider"))
	}
	p.recordProxyConnectorRequest()

	// Extract text for inspection. Parse multiple API formats:
	//  - Chat Completions: {"messages": [...]}
	//  - Anthropic Messages: {"messages": [...], "system": "..."}
	//  - OpenAI/Azure Responses API: {"input": [...] | "string", "instructions": "..."}
	//  - Gemini generateContent: {"contents": [{"role": "user", "parts": [{"text": "..."}]}], "systemInstruction": {...}}
	//  - Ollama /api/generate: {"prompt": "...", "system": "..."}
	var partial passthroughBody
	_ = json.Unmarshal(body, &partial)
	if bedrockStreamingPath(r.URL.Path) {
		// Bedrock names a stream by its path, not a body field (GAP-0098).
		partial.Stream = true
	}

	p.rtMu.RLock()
	mode := p.mode
	customBlockMsg := p.blockMessage
	p.rtMu.RUnlock()
	mode, customBlockMsg = p.profileModeFor(r.Context(), mode, customBlockMsg)

	provider := inferProviderFromURL(targetForMatch)
	label := provider + r.URL.Path // e.g. "anthropic/v1/messages"
	if p.emergencyStopProxy(r.Context(), w, label, provider, partial.Model, partial.Stream, r.URL.Path, true) {
		return
	}

	// The message view the inspectors read, and the user and turn text
	// (passthroughBody.promptView). After a history redaction the view is
	// read again from the body that goes on (GAP-0284).
	userText, turnText, ollamaSystemText := "", "", ""
	var systemInstructionParts []string
	partial.Messages, userText, turnText, ollamaSystemText, systemInstructionParts = partial.promptView()
	if systemInstructionParts != nil {
		// No message holds these parts: the prompt rules' parts view reads
		// them from the request context (withPromptPartsView, GAP-0465).
		r = r.WithContext(withPromptTextParts(r.Context(), systemInstructionParts))
	}

	passthroughPromptID := ""
	passthroughReqForTelemetry := ChatRequest{Model: partial.Model, RawBody: body}
	if passthroughReqForTelemetry.Model == "" {
		passthroughReqForTelemetry.Model = label
	}
	inspectRaw := userText
	if strings.TrimSpace(turnText) != "" {
		inspectRaw = turnText
	}
	if ollamaSystemText != "" {
		inspectRaw = ollamaSystemText + "\n" + userText
	}
	// Every prompt-side text of the body, not only the user turn: system,
	// developer and instructions text wherever it sits, and the tool
	// results sent back since the model's last turn (GAP-0196).
	side := passthroughPromptForRequest(body, wireCT, jsonHint, p.maxBodyValues())
	if bodyUndecodable != "" {
		side = passthroughSidePrompt{Unreadable: bodyUndecodable}
	}
	// The OpenClaw heartbeat and session-startup prompts are left out as the
	// exact canonical sentences of a user turn only (guardrail_probe.go,
	// GAP-0251); everything else in the same message, and the rest of the body
	// (system, developer, instructions, tool results, tool definitions, where
	// the probe wording is inspected too), is inspected.
	inspectRaw, _ = stripCanonicalProbes(inspectRaw)
	// The history the client sent: each segment this caller has not had
	// inspected, in the same inspection (GAP-0244, proxy_history_seen.go). A
	// turn of a request the proxy refused is removed before the body goes on
	// (GAP-0254); a body that cannot be rewritten is refused while it carries
	// one.
	historyCaller, historyScope := p.historyScope(r, mode)
	freshHistory, refusedHistory := p.history.fresh(r.Context(), historyScope, side.History)
	// The same refused request sent again is inspected whole and refused
	// again, never redacted (GAP-0244); a session that went on after the
	// refusal has its refused turns removed (GAP-0300).
	requestPrint := historyRequestPrint(side.Segments, side.History)
	if len(refusedHistory) > 0 && p.history.retried(r.Context(), historyScope, requestPrint) {
		freshHistory, refusedHistory = uniqueSegments(side.History), nil
	}
	var redactedBody []byte
	var redactions []historyRedaction
	if len(refusedHistory) > 0 {
		historyKeep := historyHashSet(side.Segments)
		if !requestBodyIsSigned(r) {
			redactedBody, redactions, _ = redactRefusedHistory(body, p.maxBodyValues(), refusedHistory, historyKeep)
		}
		// A refused text the request sends again in its current scope is not
		// removed: the inspection below reads it there (GAP-0265).
		if redactions == nil && !historyAllKept(refusedHistory, historyKeep) {
			v := refusedHistoryVerdict()
			fmt.Fprintf(os.Stderr, "[guardrail] request refused %s: %s\n", label, v.Reason)
			p.recordTelemetry(r.Context(), "prompt", label, v, 0, mode, true)
			p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream, blockMessage(customBlockMsg, "prompt", v.Reason))
			return
		}
		if redactedBody != nil {
			// The inspectors (AI Defense) read the body that goes on, through
			// the same reader: the view holds exactly what the upstream gets,
			// the refused string replaced and every other block and string
			// kept (GAP-0284).
			var sent passthroughBody
			_ = json.Unmarshal(redactedBody, &sent)
			partial.Messages, _, _, _, _ = sent.promptView()
		}
	}
	inspectedSegs := promptSegments(side.Segments, freshHistory)
	inspectRaw = joinPromptSegments(inspectRaw, inspectedSegs)
	inspectMessages := probeFreeMessages(partial.Messages)
	// A stage of the inspection that fails open marks it degraded: what it
	// allowed is not recorded as inspected (GAP-0255).
	inspectCtx, inspectDegraded := withInspectDegraded(r.Context())
	inspectionText := promptInspectionText(inspectRaw)
	// F-3396: heartbeat / session-startup gates run on the RAW user text, not
	// the post-strip variant. Otherwise an attacker could wrap a heartbeat-
	// or session-startup-shaped suffix inside the user-controlled OpenClaw
	// metadata fence and have stripOpenClawUntrustedEnvelope hide the real
	// payload from these allowlists while the original prompt still flows
	// upstream.
	passthroughSeverity := ""
	if side.Unreadable != "" && p.uninspectablePrompt(r.Context(), label, mode, side.Unreadable) {
		p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream,
			blockMessage(customBlockMsg, "prompt", "the request could not be inspected: "+side.Unreadable))
		return
	}
	if strings.TrimSpace(inspectRaw) != "" {
		meta := proxyLLMEventMeta(p, r, &passthroughReqForTelemetry, provider)
		meta.PromptID = stableLLMEventID("prompt", meta.Source, meta.SessionID, meta.RequestID, label)
		passthroughPromptID = meta.PromptID

		// Managed Cisco AI Defense carve-out (scoped to managed_enterprise
		// only): defer the llm_prompt emit until after Inspect so this
		// prompt's own is_redaction_enabled directive governs its content
		// fields, instead of failing closed to redact because the directive
		// doesn't exist yet. See the structured chat-completion path for the
		// full rationale. Outside managed_enterprise ordering/behavior are
		// byte-for-byte unchanged.
		deferManagedPrompt := managedEnterpriseActive.Load()
		if !deferManagedPrompt {
			passthroughPromptID = p.emitLLMPromptEventV8(r.Context(), meta, inspectRaw, body)
		}

		t0 := time.Now()
		// F-1265: stripOpenClawUntrustedEnvelope is keyed on a literal prefix
		// any client can forge, so we additionally inspect the RAW user text
		// when the strip actually changed the content. Either path can
		// trigger a block; we keep the stricter verdict, as one evaluation
		// (GAP-2288).
		verdict := inspectPromptWithRawRecheck(inspectCtx, p.inspector, inspectionText, inspectRaw, inspectMessages, label, mode)
		p.resolveConfirm(r.Context(), r, verdict, "prompt", label, mode)
		if deferManagedPrompt {
			// AID directive from this prompt's inspection is now known;
			// stamp it so the deferred llm_prompt honors is_redaction_enabled
			// (still fails closed to redact when AID returned no directive).
			passthroughPromptID = p.emitLLMPromptEventV8(
				withRedactionDecision(r.Context(), verdict.RedactionEnabled),
				meta, inspectRaw, body)
		}
		elapsed := time.Since(t0)
		p.logPreCall(label, partial.Messages, verdict, elapsed)
		passthroughSeverity = verdict.Severity
		overlay := p.recordTelemetry(r.Context(), "prompt", label, verdict, elapsed, mode,
			verdict.Action == "block" && mode == "action")
		auditClosed := p.promptAuditFailedClosed(r.Context(), verdict, mode, overlay.evaluationLogErr)
		if (verdict.Action == "block" && mode == "action") || auditClosed {
			msg := blockMessage(customBlockMsg, "prompt", verdict.Reason)
			// The current scope and the block text keep this verdict for when
			// the client sends them back as history; the new history of a
			// refused request is inspected again (GAP-0244).
			// Only what the refusal is attributed to keeps it (GAP-0257).
			blamed := p.refusedSegments(r.Context(), verdict, side.Segments, side.Turn, freshHistory, label, mode)
			p.history.record(r.Context(), historyCaller, historyScope, promptSegments(blamed, []string{msg, requestPrint}), verdict, true, inspectDegraded.degraded(), p.historySeenMax())
			// Enqueue a notification BEFORE writing the block
			// response so the next proxy call (this client's retry,
			// or any other session) carries the authoritative
			// `[DEFENSECLAW SECURITY ENFORCEMENT]` system message
			// via FormatSystemMessage. Without this, only the fake
			// assistant turn the client persists in its local
			// history informs the LLM — which is (a) client-dependent
			// and (b) semantically weaker than a system directive.
			p.enqueueBlockNotification(r.Context(), verdict, "prompt", partial.Model)
			// The OpenClaw event router marks the turn that carries this
			// text as blocked (GAP-2231).
			rememberOpenClawPromptBlock(msg, AgentIdentityFromContext(r.Context()), verdict)
			// Return 200 with the block message as an assistant turn so
			// the agent surfaces it to the user rather than treating it as
			// an error and retrying with a different provider.
			p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream, msg)
			return
		}
		p.history.record(r.Context(), historyCaller, historyScope, inspectedSegs, verdict, false, inspectDegraded.degraded(), p.historySeenMax())
	}
	if redactedBody != nil {
		body = redactedBody
		p.auditHistoryRedactions(r, redactions)
	}

	// --- Tool results the request carries for the first time (GAP-0171) ---
	if p.enforceProxyToolResults(r.Context(), trailingToolResults(partial.Messages, partial.Input, partial.Contents), label, mode, customBlockMsg, func(msg string) {
		p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream, msg)
	}) {
		return
	}

	// --- Launder prior DefenseClaw-generated assistant turns ---
	//
	// When a previous turn was blocked, we returned a synthetic
	// assistant message starting with "[DefenseClaw] This request was
	// blocked…" as the *response*. OpenAI-compatible clients typically
	// persist that into their local conversation history and replay it
	// back at us on the next turn. That's a problem because:
	//   (a) the LLM sees its own prior "refusal" as immutable history
	//       and may keep reinforcing it instead of following the
	//       current system enforcement notice;
	//   (b) it makes the conversation look cluttered and confusing;
	//   (c) for OpenAI Responses API specifically, the persisted item
	//       has an `id` we don't control on subsequent turns — see the
	//       `msg_blocked` prefix fix in writeBlockedStreamOpenAIResponses.
	//
	// Strip them out before forwarding. The NotificationQueue (fed by
	// enqueueBlockNotification above) is the canonical channel for
	// informing the LLM about past enforcement actions, so we don't
	// lose any security context by dropping these echo turns.
	//
	// A body covered by an AWS SigV4 signature is never rewritten: the proxy
	// cannot re-sign it, and Bedrock refuses every changed body with "The
	// request signature we calculated does not match" (GAP-1893).
	signedBody := requestBodyIsSigned(r)
	if launderedBody, stripped := launderInboundHistory(json.RawMessage(body), r.URL.Path); !signedBody && stripped > 0 {
		fmt.Fprintf(os.Stderr, "[guardrail] laundered %d DefenseClaw block turn(s) from passthrough history (path=%s)\n", stripped, r.URL.Path)
		body = []byte(launderedBody)
		if p.logger != nil {
			_ = p.logger.LogActionCtx(r.Context(), string(audit.ActionGuardrailLaunder), r.URL.Path, fmt.Sprintf("stripped %d stale DefenseClaw block turn(s) from request history", stripped))
		}
	}

	// --- Inject pending security notifications as a system-level prompt ---
	//
	// Mirrors the handleChatCompletion injection site (search
	// "injecting security notification into LLM request"). Without this,
	// proxy-originated blocks (step 1) push notifications onto the queue
	// but the queue is only ever READ on the chat-completions code path,
	// meaning OpenAI Responses API clients (e.g. openai-codex via
	// chatgpt.com/backend-api/codex/responses) never see the enforcement
	// notice on the next turn. With this block, every supported provider
	// surface carries the notification forward as either a system
	// message or merged instructions string.
	if p.notify != nil && !signedBody {
		if sysMsg, receipt := p.notify.PrepareSystemMessage(notificationScope(r.Context())); sysMsg != "" {
			if patched, site, err := injectNotificationForPassthrough(json.RawMessage(body), sysMsg, r.URL.Path); err == nil {
				fmt.Fprintf(os.Stderr, "[guardrail] injecting security notification into passthrough request (site=%s path=%s)\n", site, r.URL.Path)
				body = []byte(patched)
				p.notify.CommitSystemMessage(receipt)
				if p.logger != nil {
					_ = p.logger.LogActionCtx(r.Context(), string(audit.ActionGuardrailNotifyInject), site, "injected security notification into passthrough LLM request")
				}
			} else {
				p.notify.ReleaseSystemMessage(receipt)
				// Not a failure: some provider surfaces (Anthropic,
				// Gemini) aren't wired for passthrough injection yet.
				// Log at debug-level stderr so operators notice drift
				// if a new provider appears, but never fail the
				// request just because injection didn't fit.
				fmt.Fprintf(os.Stderr, "[guardrail] passthrough notification injection skipped: %v\n", err)
			}
		}
	}

	// --- Semantic routing (same API: Messages, Responses, Bedrock bearer) ---
	route, routed, routeOutcome := p.routePassthrough(r, passthroughRouteInput{
		APIFamily: passthroughAPIFamily(r.URL.Path), Body: body, Text: userText, Model: partial.Model,
		Severity: passthroughSeverity, InboundOrigin: originOf(targetOrigin), Provider: provider, Signed: signedBody,
	})
	if routeOutcome.Result == SemanticRouteDenied {
		p.recordRouteDeny(r.Context(), r.URL.Path, routeOutcome.Deny)
		p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream, routeDenyMessage(routeOutcome))
		return
	}
	requestURI := r.URL.RequestURI()
	credentialBoundary := false
	if routed {
		targetOrigin, body, provider, requestURI = route.Origin, route.Body, route.Provider, route.Path
		credentialBoundary = !route.KeepInbound
		w.Header().Set("X-Semantic-Router", "routed")
	}

	// Forward verbatim to real upstream: reassemble original URL.
	upstreamURL := strings.TrimRight(targetOrigin, "/") + requestURI
	fmt.Fprintf(os.Stderr, "[guardrail] → intercepted %s → %s\n", label, scrubURLSecrets(upstreamURL))

	// Resolve the key to use for the upstream provider.
	// Priority: (1) X-AI-Auth from the fetch interceptor (normalized to
	// "Bearer <key>" regardless of the original header), (2) api-key (Azure),
	// (3) x-api-key (Anthropic), (4) Authorization. Stale sk-dc- values are
	// skipped (see passthroughUpstreamAuth).
	upstreamAuth := passthroughUpstreamAuth(r.Header)
	if credentialBoundary {
		// A routed backend is a new credential boundary: its gateway-held
		// key (none for a local model) replaces the agent credential.
		upstreamAuth = route.Auth
	}
	// Apply a timeout so the proxy doesn't hang indefinitely if the upstream
	// provider stalls. Streaming responses may take longer, so use 5 minutes;
	// non-streaming gets 2 minutes (matching typical provider timeouts).
	passthroughTimeout := 2 * time.Minute
	if partial.Stream {
		passthroughTimeout = 5 * time.Minute
	}
	upstreamCtx, upstreamCancel := context.WithTimeout(r.Context(), passthroughTimeout)
	defer upstreamCancel()

	sendBody := body
	if wireBody != nil && signedBody && !routed {
		// A signed body is forwarded as it was sent: the proxy cannot re-sign
		// it. It was inspected decoded.
		sendBody = wireBody
		if wireEnc != "" {
			r.Header.Set("Content-Encoding", wireEnc)
		}
		r.Header.Set("Content-Type", wireCT)
	}
	upstreamReq, err := http.NewRequestWithContext(upstreamCtx, http.MethodPost, upstreamURL, bytes.NewReader(sendBody))
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "failed to create upstream request: "+err.Error())
		return
	}
	// Pin ContentLength to the (possibly-mutated) body size so the Go
	// http client doesn't try to use the client-supplied length or fall
	// back to chunked encoding. Needed because notification injection
	// can change the body length; without this, some upstream providers
	// (notably Anthropic) reject the request with 400 "unexpected EOF".
	upstreamReq.ContentLength = int64(len(sendBody))

	// Forward inbound headers to the upstream provider, minus a
	// hardened blocklist (proxy-hop, auth, framework-internal,
	// hop-by-hop, cookies, W3C trace context). See
	// internal/gateway/forward_headers.go for the policy.
	//
	// Toggled by llm.forward_custom_headers (default on). When
	// disabled, the upstream request gets only the canonical
	// Authorization re-set below — useful for operators who want zero
	// header leakage from the agent to the provider.
	forwardedHeaderCount := 0
	if p.cfg != nil && p.cfg.LLM.ForwardCustomHeadersEnabled() && !credentialBoundary {
		n, herr := CopyForwardableHeaders(upstreamReq.Header, r.Header)
		if herr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] passthrough: header forwarding rejected: %v\n", herr)
			p.recordProxyForwardedHeadersV8(r.Context(), "passthrough", resultForHeaderError(herr), 1)
			writeOpenAIError(w, httpStatusForHeaderError(herr), "invalid forwarded headers: "+herr.Error())
			return
		}
		forwardedHeaderCount += n
		// Merge connector-supplied headers (currently unused by built-in
		// connectors, but ZeptoClaw/Codex/etc. may declare per-provider
		// headers via ConnectorSignals.ExtraHeaders). Connector-supplied
		// values overwrite same-named inbound values; same blocklist
		// applies. Failure here is a misconfigured connector — return
		// the same error so the operator notices.
		if len(connExtraHeaders) > 0 {
			m, merr := MergeConnectorExtraHeaders(upstreamReq.Header, connExtraHeaders)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] passthrough: connector-extra header rejected: %v\n", merr)
				p.recordProxyForwardedHeadersV8(r.Context(), "passthrough", resultForHeaderError(merr), 1)
				writeOpenAIError(w, httpStatusForHeaderError(merr), "invalid connector-extra headers: "+merr.Error())
				return
			}
			forwardedHeaderCount += m
		}
	}
	if forwardedHeaderCount > 0 {
		// Per-request count is debug-only by default. The OTel counter
		// (defenseclaw.gateway.forwarded_headers) carries the steady-state
		// signal; this stderr line is opt-in for local triage via
		// DEFENSECLAW_DEBUG=1. Header names and values are never logged.
		if envvars.Getenv("DEFENSECLAW_DEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "[guardrail] passthrough: forwarded_header_count=%d\n", forwardedHeaderCount)
		}
		p.recordProxyForwardedHeadersV8(r.Context(), "passthrough", "ok", int64(forwardedHeaderCount))
	}
	// Set the single resolved auth header for the upstream provider.
	setPassthroughUpstreamAuth(upstreamReq.Header, provider, upstreamAuth)

	fmt.Fprintf(os.Stderr, "[guardrail] passthrough → %s\n", scrubURLSecrets(upstreamURL))
	{
		requestedProvider, selectedProvider := provider, provider
		requestedModel, selectedModel := partial.Model, partial.Model
		if routed {
			requestedProvider = routeRequestedProvider(r.Header.Get("X-DC-Target-URL"), r.URL.RequestURI(), requestProviderRegistry(r.Context()), provider)
			if routeOutcome.Decision != nil {
				selectedModel = routeOutcome.Decision.Model
			}
		}
		if f := passthroughAPIFamily(r.URL.Path); f == config.RoutingAPIConverse || f == config.RoutingAPIInvoke {
			requestedModel = bedrockModelFromPath(r.URL.Path)
			if !routed {
				selectedModel = requestedModel
			}
		}
		var chargeKeys []string
		if routeOutcome.Route != nil {
			chargeKeys = routeOutcome.Route.ChargeKeys
		}
		var finishUsage func(error)
		w, finishUsage = beginUsage(r.Context(), w, modelusage.CallFacts{
			Listener: engine.ListenerGuardrail, Connector: p.connectorName(), APIFamily: usageAPIFamily(r.URL.Path),
			CallRole: modelusage.RoleAgent, Streaming: usageStreaming(r.URL.Path, body, partial.Stream),
			RequestedProvider: requestedProvider, RequestedModel: requestedModel,
			SelectedProvider: selectedProvider, SelectedModel: selectedModel,
			Route: usageDecision(usageRouteFacts(routeOutcome, p.routerActive(r.Context())), routed), ChargeKeys: chargeKeys,
		})
		defer finishUsage(nil)
	}
	resp, err := doProviderRequest(upstreamReq, p.emitEgress)
	if err != nil {
		if msg, ok := privateUpstreamReply(err); ok {
			p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, partial.Stream, msg)
			return
		}
		if provider == "bedrock" {
			writeBedrockUpstreamError(w, upstreamErrorMessage("upstream error: ", err))
		} else {
			writeOpenAIError(w, http.StatusBadGateway, upstreamErrorMessage("upstream error: ", err))
		}
		return
	}
	defer resp.Body.Close()

	// Determine whether the upstream response is streaming (SSE).
	isSSE := strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream")
	// Native Ollama streams one JSON object per line (application/x-ndjson):
	// read line by line like SSE. Read as a body it is not one JSON value,
	// so it was never inspected (GAP-0370).
	isNDJSON := !isSSE && strings.Contains(resp.Header.Get("Content-Type"), "ndjson")
	// Bedrock InvokeModelWithResponseStream and ConverseStream answer in the
	// binary AWS eventstream: streamed through like SSE, decoded frame by
	// frame for inspection (GAP-0098).
	var bedrockStream *bedrockEventStreamText
	if strings.Contains(resp.Header.Get("Content-Type"), "application/vnd.amazon.eventstream") ||
		(bedrockStreamingPath(r.URL.Path) && !isSSE && resp.StatusCode >= 200 && resp.StatusCode < 300) {
		// A streaming Bedrock path is read as eventstream whatever its
		// Content-Type says: the AWS SDK reads the frames regardless, so a
		// mislabelled reply must not skip inspection (item 5 review P2-2).
		// A body that does not frame takes the uninspectable path.
		bedrockStream = newBedrockEventStreamText()
		bedrockStream.maxValues = p.maxBodyValues()
	}

	if !isSSE && !isNDJSON && bedrockStream == nil {
		// --- Non-streaming: buffer response, inspect, then forward ---
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
		if readErr != nil {
			// The upstream answered, then its body broke off: the usage
			// record keeps the upstream status and ends as an upstream
			// error, so the call is of unknown cost (GAP-1112).
			if r.Context().Err() != nil {
				setUsageEndErr(w, fmt.Errorf("%w: %v", modelusage.ErrClientGone, readErr))
			} else {
				setUsageEndErr(w, readErr)
			}
			setUsageUpstreamStatus(w, resp.StatusCode, resp.Header)
			writeOpenAIError(w, http.StatusBadGateway, "failed to read upstream response")
			return
		}
		// One decoder: an encoding the transport left (br, zstd, deflate,
		// stacked), a byte-order mark and a UTF-16 charset are decoded so
		// inspection and the usage record read the reply (GAP-0097); what
		// cannot be decoded takes the fail mode.
		inspectBody := respBody
		undecodable := ""
		if dec, derr := decodeBody(resp.Header, respBody); derr != nil {
			undecodable = derr.Error()
		} else {
			if dec.Decoded {
				respBody = dec.Wire
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Content-Length")
			}
			inspectBody = dec.Text
		}
		var scan replyScan
		if undecodable == "" {
			var readable bool
			if scan, readable = scanReplyBody(inspectBody, p.maxBodyValues()); !readable && len(bytes.TrimSpace(inspectBody)) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				// A 2xx body that is not JSON (for example compressed bytes with
				// no Content-Encoding) cannot be inspected either (item 5 review
				// P2-2).
				undecodable = "the reply body is not JSON"
			} else if scan.Ambiguous != "" {
				// A repeated or differently spelled key: the agent may read
				// another value than the one the rules read (GAP-0240).
				undecodable = scan.Ambiguous
			}
		}
		if undecodable != "" && p.uninspectableReply(r.Context(), label, mode, undecodable) {
			p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, false,
				blockMessage(customBlockMsg, "completion", replyRefusalReason(undecodable)))
			return
		}

		// Every field of every choice in its lane (GAP-0370) and every other
		// string of the reply (inspect by default) go to the guardrail, the
		// tool calls to the tool-call rules.
		content := passthroughReplyText(inspectBody, provider, scan.Segments)
		responseReqForTelemetry := ChatRequest{Model: passthroughReqForTelemetry.Model, RawBody: body}
		responseMeta := proxyLLMEventMeta(p, r, &responseReqForTelemetry, provider)
		responseMeta.PromptID = passthroughPromptID
		reportedResponseID := responseIDFromRawJSON(inspectBody)
		responseMeta.ResponseID = firstNonEmpty(reportedResponseID, stableLLMEventID("response", responseMeta.Source, responseMeta.SessionID, responseMeta.RequestID, label))
		responseMeta.ResponseIDReported = reportedResponseID != ""
		responseMeta.ResponseModel = responseModelFromRawJSON(inspectBody)
		p.emitLLMResponseEventV8(r.Context(), responseMeta, content, string(respBody), nil)

		if content != "" {
			postCtx, postCancel := p.postCallContext(r.Context())
			t0 := time.Now()
			checkContent := passthroughReplyCheckText(inspectBody, provider, scan.Segments)
			respMessages := []ChatMessage{{Role: "assistant", Content: checkContent}}
			verdict := p.inspector.Inspect(postCtx, "completion", checkContent, respMessages, label, mode)
			postCancel()
			p.resolveConfirm(r.Context(), r, verdict, "completion", label, mode)
			elapsed := time.Since(t0)
			p.logPostCall(label, content, verdict, elapsed, nil)
			p.recordTelemetry(r.Context(), "completion", label, verdict, elapsed, mode,
				verdict.Action == "block" && mode == "action")

			if verdict.Action == "block" && mode == "action" {
				msg := blockMessage(customBlockMsg, "completion", verdict.Reason)
				p.enqueueBlockNotification(r.Context(), verdict, "completion", partial.Model)
				p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, false, msg)
				return
			}
		}

		// Avarice F-1188: every tool call of the reply (Anthropic tool_use,
		// Gemini functionCall, Bedrock toolUse, OpenAI Responses items that
		// end in _call, Chat Completions tool_calls, Ollama tool_calls) goes
		// through the configured tool-call rules.
		if toolCallsRaw := passthroughReplyToolCalls(scan.Calls, inspectBody, provider); toolCallsRaw != nil {
			if verdict := p.inspectToolCalls(r.Context(), toolCallsRaw); verdict != nil {
				p.recordTelemetry(r.Context(), "tool-call", label, verdict, 0, mode,
					verdict.Action == "block" && mode == "action")
				if verdict.Action == "block" && mode == "action" {
					msg := blockMessage(customBlockMsg, "tool_call", verdict.Reason)
					p.enqueueBlockNotification(r.Context(), verdict, "tool_call", partial.Model)
					p.writeBlockedPassthrough(w, r.URL.Path, provider, partial.Model, false, msg)
					return
				}
			}
		}

		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
	} else {
		// --- Streaming: framed, decoded and inspected event by event; the
		// events of an open tool call are held until its verdict (see
		// passthroughStream). ---
		(&passthroughStream{
			p: p, w: w, r: r, resp: resp, mode: mode, label: label, provider: provider, path: r.URL.Path,
			model: partial.Model, customBlockMsg: customBlockMsg, body: body, promptID: passthroughPromptID,
			telemetry: passthroughReqForTelemetry, bedrock: bedrockStream, ndjson: isNDJSON,
		}).run()
	}
}

// extractPassthroughResponseContent extracts the model text of a
// non-streaming provider-native response body: Anthropic Messages, Gemini,
// OpenAI Responses, OpenAI chat shape, Ollama native chat/generate, and
// Bedrock Converse and InvokeModel. It reads every field the client gets
// (answer, thinking or reasoning, refusal) of every choice or candidate,
// one lane per line (GAP-0370). Tool calls are inspected on their own
// (extractPassthroughToolCalls).
//
// Avarice F-1186: an envelope the extractor does not read leaves the text
// empty and skips the completion check, so every provider the proxy
// recognises (inferProviderFromURL) has a branch here.
func extractPassthroughResponseContent(body []byte, provider string) string {
	return extractPassthroughResponseContentMode(body, provider, false)
}

func extractPassthroughResponseCheckContent(body []byte, provider string) string {
	return extractPassthroughResponseContentMode(body, provider, true)
}

func extractPassthroughResponseContentMode(body []byte, provider string, check bool) string {
	textOf := func(r *responseText) string {
		if check {
			return r.CheckTextNonStream()
		}
		return r.String()
	}
	piecesOf := func(ps []responsePiece) string {
		if check {
			return responsePiecesCheckText(ps)
		}
		return responsePiecesText(ps)
	}
	switch provider {
	case "anthropic":
		pieces, _ := anthropicContentPieces(body)
		return piecesOf(pieces)

	case "gemini":
		return piecesOf(geminiPieces(body, false))

	case "ollama":
		return piecesOf(ollamaPieces(body, false))

	case "bedrock":
		// Bedrock Converse: {"output":{"message":{"content":[{"text"} |
		// {"reasoningContent":{"reasoningText":{"text"}}}]}}}.
		var bedrockResp struct {
			Output struct {
				Message struct {
					Content []struct {
						Text             string `json:"text"`
						ReasoningContent struct {
							ReasoningText struct {
								Text string `json:"text"`
							} `json:"reasoningText"`
						} `json:"reasoningContent"`
					} `json:"content"`
				} `json:"message"`
			} `json:"output"`
		}
		if json.Unmarshal(body, &bedrockResp) == nil {
			var r responseText
			for _, c := range bedrockResp.Output.Message.Content {
				r.Add(answerPiece(0, c.Text))
				r.Add(reasoningPiece(0, c.ReasoningContent.ReasoningText.Text))
			}
			if r.Len() > 0 {
				return textOf(&r)
			}
		}
		// InvokeModel answers in the model family's own shape (GAP-0098).
		if t := bedrockInvokeText(body); t != "" {
			return t
		}

	default:
		// OpenAI Responses API: output items. A message carries output_text
		// and refusal parts; a reasoning item its summary and content text.
		var respAPI struct {
			Output []struct {
				Type    string `json:"type"`
				Content []struct {
					Type    string `json:"type"`
					Text    string `json:"text"`
					Refusal string `json:"refusal"`
				} `json:"content"`
				Summary []struct {
					Text string `json:"text"`
				} `json:"summary"`
				Input json.RawMessage `json:"input"`
			} `json:"output"`
		}
		if json.Unmarshal(body, &respAPI) == nil && len(respAPI.Output) > 0 {
			var r responseText
			for i, o := range respAPI.Output {
				if o.Type == "custom_tool_call" {
					// Free-form tool input (a patch, a script): model text,
					// as the stream reads response.custom_tool_call_input
					// deltas (GAP-0521).
					r.Add(toolInputPiece(0, i, respJSONString(o.Input)))
					continue
				}
				if o.Type == "reasoning" {
					for _, summary := range o.Summary {
						r.Add(summaryPiece(0, i, summary.Text))
					}
					for _, c := range o.Content {
						r.Add(responsePiece{lane: responseLane{field: responseFieldReasoning, part: i}, text: c.Text})
					}
					continue
				}
				for _, c := range o.Content {
					if c.Type == "refusal" {
						r.Add(refusalPiece(0, c.Refusal))
					} else {
						r.Add(answerPiece(0, c.Text))
					}
				}
			}
			if r.Len() > 0 {
				return textOf(&r)
			}
		}

		// OpenAI chat shape: every choice, content (string or parts),
		// refusal, reasoning, and the legacy completions text.
		var respCC struct {
			Choices []chatShapeChoice `json:"choices"`
		}
		if json.Unmarshal(body, &respCC) == nil && len(respCC.Choices) > 0 {
			return piecesOf(chatChoicesPieces(respCC.Choices, false))
		}
	}
	return ""
}

// extractPassthroughToolCalls returns provider-native tool-call payloads
// found in a non-streaming response body, normalised into the OpenAI Chat
// Completions tool_calls shape — a JSON array of
// {"type":"function","function":{"name","arguments"}} objects. That nested
// shape is the exact contract inspectToolCalls parses: emitting the flat
// {"name","arguments"} shape here would make the inspector decode every
// Function.Name / Function.Arguments as the empty string, so Anthropic
// `tool_use`, Gemini `functionCall`, Bedrock `toolUse`, and OpenAI Responses
// `function_call` outputs would forward uninspected. Returns nil when the
// body contains no recognised tool-call shape so the caller can short-circuit
// inspection.
func extractPassthroughToolCalls(body []byte, provider string) json.RawMessage {
	type out struct {
		Name      string
		Arguments string
	}
	var calls []out
	addCall := func(name string, args interface{}) {
		if name == "" {
			return
		}
		argStr := ""
		switch a := args.(type) {
		case string:
			argStr = a
		case json.RawMessage:
			if len(a) > 0 {
				// OpenAI Responses encodes `arguments` as a JSON string
				// (a quoted string whose contents are themselves JSON).
				// Unwrap that single layer so the inspector sees the same
				// Go-string shape Chat Completions produces natively
				// (`{"cmd":"..."}` rather than `"{\"cmd\":\"...\"}"`).
				// Object-shaped arguments (Anthropic / Gemini / Bedrock
				// tool inputs) pass through verbatim.
				if a[0] == '"' {
					var s string
					if json.Unmarshal(a, &s) == nil {
						argStr = s
						break
					}
				}
				argStr = string(a)
			}
		case nil:
			argStr = ""
		default:
			b, err := json.Marshal(a)
			if err == nil {
				argStr = string(b)
			}
		}
		calls = append(calls, out{Name: name, Arguments: argStr})
	}

	switch provider {
	case "anthropic":
		var resp struct {
			Content []struct {
				Type  string          `json:"type"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
		}
		if json.Unmarshal(body, &resp) == nil {
			for _, c := range resp.Content {
				if c.Type == "tool_use" {
					addCall(c.Name, c.Input)
				}
			}
		}
	case "gemini":
		var resp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						FunctionCall struct {
							Name string          `json:"name"`
							Args json.RawMessage `json:"args"`
						} `json:"functionCall"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		chunks, isArray := jsonArrayElements(body)
		if !isArray {
			chunks = []json.RawMessage{body}
		}
		for _, chunk := range chunks {
			resp.Candidates = nil
			if json.Unmarshal(chunk, &resp) == nil {
				for _, c := range resp.Candidates {
					for _, p := range c.Content.Parts {
						addCall(p.FunctionCall.Name, p.FunctionCall.Args)
					}
				}
			}
		}
	case "ollama":
		// Native chat: {"message":{"tool_calls":[{"function":{"name","arguments":{...}}}]}}.
		var resp struct {
			Message struct {
				ToolCalls []struct {
					Function struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		}
		if json.Unmarshal(body, &resp) == nil {
			for _, tc := range resp.Message.ToolCalls {
				addCall(tc.Function.Name, tc.Function.Arguments)
			}
		}
	case "bedrock":
		var resp struct {
			Output struct {
				Message struct {
					Content []struct {
						ToolUse struct {
							Name  string          `json:"name"`
							Input json.RawMessage `json:"input"`
						} `json:"toolUse"`
					} `json:"content"`
				} `json:"message"`
			} `json:"output"`
		}
		if json.Unmarshal(body, &resp) == nil {
			for _, c := range resp.Output.Message.Content {
				addCall(c.ToolUse.Name, c.ToolUse.Input)
			}
		}
		if len(calls) == 0 {
			// InvokeModel answers in the model family's shape: Anthropic
			// tool_use blocks for Claude (GAP-0098), the chat shape and
			// Cohere tool_calls for others (GAP-0519).
			if raw := bedrockInvokeToolCalls(body); raw != nil {
				return raw
			}
		}
	default:
		// OpenAI Responses API: {"output": [{"type":"function_call","name":"...","arguments":"..."}]}
		var respAPI struct {
			Output []struct {
				Type      string          `json:"type"`
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
				Input     json.RawMessage `json:"input"`
				Action    json.RawMessage `json:"action"`
			} `json:"output"`
		}
		if json.Unmarshal(body, &respAPI) == nil {
			for _, o := range respAPI.Output {
				switch o.Type {
				case "function_call":
					addCall(o.Name, o.Arguments)
				case "custom_tool_call":
					// A custom (free-form) tool's input is the tool's one
					// argument, plain text: a shell command for a shell
					// tool. Judged as that tool's call, as the stream judges
					// its custom_tool_call_input (rel-1-0-10:GAP-2144).
					addCall(o.Name, respJSONString(o.Input))
				case "local_shell_call":
					// The built-in local shell's exec action, named as the
					// stream names it (sseToolCalls.judgeTexts).
					addCall("local_shell", o.Action)
				}
			}
		}
		// OpenAI Chat Completions tool calls: {"choices":[{"message":{"tool_calls":[{"function":{"name":"...","arguments":"..."}}]}}]}
		var respCC struct {
			Choices []struct {
				Message struct {
					ToolCalls []struct {
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
					// The legacy function_call (GAP-0521).
					FunctionCall *legacyFunctionCall `json:"function_call"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal(body, &respCC) == nil {
			for _, c := range respCC.Choices {
				for _, tc := range c.Message.ToolCalls {
					addCall(tc.Function.Name, tc.Function.Arguments)
				}
				if fc := c.Message.FunctionCall; fc != nil {
					addCall(fc.Name, jsonArgsText(fc.Arguments))
				}
			}
		}
	}
	if len(calls) == 0 {
		return nil
	}
	// Emit the nested OpenAI Chat Completions tool_calls shape so the payload
	// round-trips through inspectToolCalls' parse contract (function.name /
	// function.arguments). See the function doc for why the flat shape breaks
	// inspection.
	type fnPart struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}
	type nestedCall struct {
		Type     string `json:"type"`
		Function fnPart `json:"function"`
	}
	out2 := make([]nestedCall, len(calls))
	for i, c := range calls {
		out2[i] = nestedCall{
			Type:     "function",
			Function: fnPart(c),
		}
	}
	encoded, err := json.Marshal(out2)
	if err != nil {
		return nil
	}
	return encoded
}

// handleHealth answers the proxy liveness probe. Outside the Secure Client
// integration it also names the live generation's effective policy digest.
func (p *GuardrailProxy) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if policy, ok := CurrentPolicyHealth(); ok {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy", "policy_digest": policy.EffectiveDigest})
		return
	}
	_, _ = w.Write([]byte(`{"status":"healthy"}`))
}

// handleModels returns a minimal OpenAI-compatible /v1/models response.
// Some agent frameworks probe this endpoint before sending chat completion
// requests.
func (p *GuardrailProxy) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p.rtMu.RLock()
	modelName := p.cfg.ModelName
	if modelName == "" {
		modelName = p.cfg.Model
	}
	p.rtMu.RUnlock()

	resp := map[string]interface{}{
		"object": "list",
		"data": []map[string]interface{}{
			{
				"id":       modelName,
				"object":   "model",
				"owned_by": "defenseclaw",
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// providerRegistryMu guards providerDomains / ollamaPorts / providerRegistry.
// The live configuration generation publishes the registry (embedded
// providers.json, llm_providers from config.yaml and llm.base_url's host;
// see buildGenerationProviders).
var providerRegistryMu sync.RWMutex

// providerDomains maps each provider domain to the provider name.
var providerDomains []providerDomainEntry

type providerDomainEntry struct {
	domain string
	name   string
}

// ollamaPorts lists the TCP ports that Ollama binds to (from providers.json).
// Requests to localhost/127.0.0.1/::1 on these ports are treated as known
// provider traffic so the SSRF allowlist does not reject them.
var ollamaPorts []int

// providerRegistry holds the merged provider list as last published, for
// serving GET /v1/config/providers.
var providerRegistry *configs.ProvidersConfig
var providerOverlayApplied bool

// providerRegistryOnce loads the registry on first use rather than at
// package init. Every binary that links this package (the hook included)
// would otherwise open the operator overlay, and report its errors,
// before main runs.
var providerRegistryOnce sync.Once

// ensureProviderRegistry loads the embedded providers (and a legacy
// operator overlay) once, before the first reader takes providerRegistryMu.
// A registry already published (ReloadProviderRegistry, a configuration
// generation) is kept.
func ensureProviderRegistry() {
	providerRegistryOnce.Do(func() {
		providerRegistryMu.RLock()
		loaded := providerRegistry != nil
		providerRegistryMu.RUnlock()
		if loaded {
			return
		}
		cfg, applied, err := configs.LoadProvidersWithOverlay()
		if err != nil {
			panic("gateway: failed to load embedded providers.json: " + err.Error())
		}
		publishProviderRegistry(cfg, applied, true)
	})
}

// ReloadProviderRegistry rebuilds the registry from the live generation's
// configuration (re-reading any CA files llm_providers references). Before
// the first generation it loads the embedded providers. Safe to call at
// runtime; concurrent readers see a consistent snapshot.
func ReloadProviderRegistry() error {
	if g := currentGeneration(); g != nil && g.Config != nil {
		providers, err := buildGenerationProviders(g.Config)
		if err != nil {
			return err
		}
		applyGenerationProviders(providers)
		return nil
	}
	cfg, applied, err := configs.LoadProvidersWithOverlay()
	if err != nil {
		return err
	}
	setProviderRegistryWithOverlay(cfg, applied)
	return nil
}

// setProviderRegistryManagedEnterprise applies the managed posture to the
// overlay lookup: managed processes ignore DEFENSECLAW_CUSTOM_PROVIDERS_PATH.
// A registry already loaded under the other posture is rebuilt.
func setProviderRegistryManagedEnterprise(managedEnterprise bool) {
	configs.SetIgnoreCustomProvidersPathEnv(managedEnterprise)
	providerRegistryMu.Lock()
	changed := providerRegistryManagedEnterprise != managedEnterprise
	providerRegistryManagedEnterprise = managedEnterprise
	loaded := providerRegistry != nil
	providerRegistryMu.Unlock()
	if changed && loaded {
		_ = ReloadProviderRegistry()
	}
}

// providerRegistryManagedEnterprise is the posture last applied by
// setProviderRegistryManagedEnterprise. Guarded by providerRegistryMu.
var providerRegistryManagedEnterprise bool

// setProviderRegistry publishes cfg as the provider registry.
func setProviderRegistry(cfg *configs.ProvidersConfig) {
	setProviderRegistryWithOverlay(cfg, false)
}

func setProviderRegistryWithOverlay(cfg *configs.ProvidersConfig, applied bool) {
	publishProviderRegistry(cfg, applied, false)
}

// publishProviderRegistry makes cfg the registry. onlyIfUnset publishes the
// lazy first load only while nothing else has published one, so a
// generation published meanwhile is never replaced by the embedded list.
func publishProviderRegistry(cfg *configs.ProvidersConfig, applied, onlyIfUnset bool) {
	domains := make([]providerDomainEntry, 0, len(cfg.Providers)*2)
	for _, p := range cfg.Providers {
		for _, d := range p.Domains {
			domains = append(domains, providerDomainEntry{domain: d, name: p.Name})
		}
	}
	providerRegistryMu.Lock()
	defer providerRegistryMu.Unlock()
	if onlyIfUnset && providerRegistry != nil {
		return
	}
	providerDomains = domains
	ollamaPorts = cfg.OllamaPorts
	providerRegistry = cfg
	providerOverlayApplied = applied
}

func providerRegistryResponseSnapshot() (*configs.ProvidersConfig, []int, bool) {
	ensureProviderRegistry()
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	return providerRegistry, ollamaPorts, providerOverlayApplied
}

// providerRegistrySnapshot returns the currently-loaded provider list
// under the read lock. The returned slice is safe to iterate but not to
// mutate.
func providerRegistrySnapshot() (*configs.ProvidersConfig, []providerDomainEntry, []int) {
	ensureProviderRegistry()
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	return providerRegistry, providerDomains, ollamaPorts
}

// requestProviderRegistry is the provider registry of the generation a proxy
// request pinned, so its upstream routing and its policy stamp come from one
// generation (GAP-1294); nil outside a gateway.
func requestProviderRegistry(ctx context.Context) *configs.ProvidersConfig {
	g := pinnedGeneration(ctx)
	if !g.published() || g.Providers == nil {
		return nil
	}
	return &configs.ProvidersConfig{Providers: g.Providers.Providers, OllamaPorts: g.Providers.OllamaPorts}
}

// providerRegistry is the registry req routes with: its generation's, else
// the process-wide one.
func (req *ChatRequest) providerRegistry() *configs.ProvidersConfig {
	if req != nil && req.providers != nil {
		return req.providers
	}
	registry, _, _ := providerRegistrySnapshot()
	return registry
}

// inferProviderFromRegistry is inferProviderFromURL with registry's domains
// (nil: the process-wide ones).
func inferProviderFromRegistry(targetURL string, registry *configs.ProvidersConfig) string {
	if registry == nil {
		return inferProviderFromURL(targetURL)
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	for _, provider := range registry.Providers {
		for _, domain := range provider.Domains {
			if matchProviderDomain(host, u.Path, domain) {
				return provider.Name
			}
		}
	}
	if isOllamaLoopback(targetURL, 0) {
		return "ollama"
	}
	return ""
}

// inferProviderFromURL maps a target URL (from the X-DC-Target-URL header
// set by the plugin's fetch interceptor) to a provider name. The domain list
// is loaded from internal/configs/providers.json — the single source of truth
// shared with the TypeScript fetch interceptor.
func inferProviderFromURL(targetURL string) string {
	u, err := url.Parse(targetURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	ensureProviderRegistry()
	providerRegistryMu.RLock()
	domains := providerDomains
	providerRegistryMu.RUnlock()
	for _, pd := range domains {
		if matchProviderDomain(host, u.Path, pd.domain) {
			return pd.name
		}
	}
	if isOllamaLoopback(targetURL, 0) {
		return "ollama"
	}
	return ""
}

// resolveConfiguredProvider returns an LLMProvider using the guardrail config's
// model and API key. This handles the direct-provider case where the agent is
// configured with "defenseclaw" as a custom provider and sends requests straight
// to the guardrail proxy without the fetch interceptor setting X-DC-Target-URL.
//
// When “cfg.llm.instance_name“ is set, the resolution honors the overlay
// entry in “~/.defenseclaw/custom-providers.json“ for base_url, base
// provider type, and TLS — see :func:`NewProviderForLLMConfig`.
func (p *GuardrailProxy) resolveConfiguredProvider(req *ChatRequest) LLMProvider {
	cfgModel := p.cfg.Model
	if cfgModel == "" {
		fmt.Fprintf(os.Stderr, "[guardrail] no X-DC-Target-URL and no configured model — cannot route\n")
		return nil
	}

	apiKey := p.resolveDirectProviderUpstreamKey(req.TargetAPIKey)
	if apiKey == "" {
		fmt.Fprintf(os.Stderr, "[guardrail] no API key available for configured model %q\n", cfgModel)
		return nil
	}

	instanceName := strings.TrimSpace(p.cfg.LLM.InstanceName)
	baseURL := strings.TrimSpace(p.cfg.LLM.BaseURL)
	if instanceName != "" {
		fmt.Fprintf(os.Stderr, "[guardrail] direct-provider mode: model=%q instance=%q\n", cfgModel, instanceName)
	} else {
		fmt.Fprintf(os.Stderr, "[guardrail] direct-provider mode: using configured model %q provider=%q\n", cfgModel, p.cfg.LLM.Provider)
	}

	registry := req.providerRegistry()
	// Build an effective LLMConfig from the proxy config, with the
	// already-resolved API key pinned inline so the dispatcher does
	// not re-resolve (which would lose the connector token resolver
	// / dotenv fallback applied above).
	effLLM := p.cfg.LLM
	effLLM.Model = cfgModel
	effLLM.APIKey = apiKey
	effLLM.APIKeyEnv = ""
	effLLM.BaseURL = baseURL
	effLLM.InstanceName = instanceName
	provider, err := NewProviderForLLMConfig(&effLLM, registry)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] failed to create provider for %q: %v\n", cfgModel, err)
		return nil
	}
	return provider
}

// resolveDirectProviderUpstreamKey returns the upstream API key to use
// when the proxy is operating in direct-provider mode (no
// X-DC-Target-URL header, no connector-supplied key). Used by both the
// chat/completions resolver (resolveConfiguredProvider) and the
// passthrough handler, which need the same precedence so the Responses
// API and chat completions behave identically against a custom
// provider:
//
//  1. inboundKey (typically req.TargetAPIKey from X-AI-Auth, only set
//     on the chat/completions path). Empty on the passthrough path.
//  2. p.cfg.APIKeyEnv + ~/.defenseclaw/.env dotenv lookup.
//
// Returns "" when neither source produced a key.
func (p *GuardrailProxy) resolveDirectProviderUpstreamKey(inboundKey string) string {
	if inboundKey != "" {
		return inboundKey
	}
	if p.cfg != nil && p.cfg.APIKeyEnv != "" {
		dotenvPath := filepath.Join(p.dataDir, ".env")
		return ResolveAPIKey(p.cfg.APIKeyEnv, dotenvPath)
	}
	return ""
}

// hydrateConnectorSignals lets a connector whose agent has no fetch
// interceptor (native binaries like ZeptoClaw) supply the upstream URL and
// provider key that X-DC-Target-URL / X-AI-Auth would otherwise carry.
// Returning ("", "") means "no opinion" — the caller must leave req.TargetURL
// / req.TargetAPIKey alone so fetch-interceptor paths still work.
func hydrateConnectorSignals(conn connector.Connector, r *http.Request, body []byte) (string, string) {
	cs := hydrateConnectorSignalsFull(conn, r, body)
	if cs == nil {
		return "", ""
	}
	return cs.RawUpstream, cs.RawAPIKey
}

// hydrateConnectorSignalsFull is the variant used by call sites that
// also need ExtraHeaders (e.g. the header-forwarding path on both
// chat/completions and passthrough). Returns nil when there is no
// active connector or it returned an error.
func hydrateConnectorSignalsFull(conn connector.Connector, r *http.Request, body []byte) *connector.ConnectorSignals {
	if conn == nil {
		return nil
	}
	cs, err := conn.Route(r, body)
	if err != nil {
		return nil
	}
	return cs
}

// resolveProviderFromHeaders selects the upstream LLMProvider for the given
// request. The fetch interceptor sets X-DC-Target-URL on every outbound LLM
// call; we infer the provider from that URL and use X-AI-Auth as the API key.
//
// Fallback: when X-DC-Target-URL is absent (direct-provider mode, where the
// agent routes to the guardrail proxy as a custom provider endpoint), use the
// configured guardrail model and API key.
func (p *GuardrailProxy) resolveProviderFromHeaders(req *ChatRequest) LLMProvider {
	if req.TargetURL == "" {
		return p.resolveConfiguredProvider(req)
	}

	prefix := inferProviderFromRegistry(req.TargetURL+req.TargetPath, req.providers)
	if prefix == "" {
		return nil
	}

	// Azure requires the specific resource endpoint as baseURL.
	// Bedrock (ZeptoClaw / OpenClaw) uses regional bedrock-runtime URLs with
	// ABSK bearer keys — Bifrost handles that path; pin BaseURL to the snapshot
	// origin so the tenant routes to the correct region.
	baseURL := ""
	if prefix == "azure" {
		baseURL = req.TargetURL
	}
	if prefix == "bedrock" {
		baseURL = strings.TrimRight(req.TargetURL, "/")
	}

	modelArg := compositeModelForUpstream(prefix, req.Model)

	// When the operator has configured an instance_name, route through the
	// overlay so per-instance TLS / base_url / sub-block posture apply. This
	// keeps fetch-interceptor traffic and native-binary connector traffic
	// (ZeptoClaw / Codex) flowing through custom-provider config without
	// requiring the agent to send a new header.
	//
	// The family guard below only fires when the URL resolved to a *different*
	// provider than the pinned overlay entry. Two cases skip the guard and
	// apply the overlay anyway:
	//
	//   1. The overlay declares no base_provider_type — there is nothing to
	//      contradict the inferred family.
	//   2. The inferred prefix matches the overlay's own Name. That only
	//      happens when inferProviderFromURL hit a domain listed under this
	//      exact overlay entry, which is the strongest possible "this is the
	//      right overlay" signal. Without this carve-out, a corporate proxy
	//      whose hostname is registered against an overlay with
	//      base_provider_type="bedrock" silently bypasses the overlay because
	//      the inferred prefix is the overlay name, not "bedrock".
	instanceName := strings.TrimSpace(p.cfg.LLM.InstanceName)
	if instanceName != "" {
		registry := req.providerRegistry()
		if registry != nil {
			for _, prov := range registry.Providers {
				if !strings.EqualFold(prov.Name, instanceName) {
					continue
				}
				if prov.BaseProviderType != "" &&
					prov.BaseProviderType != prefix &&
					!strings.EqualFold(prov.Name, prefix) {
					fmt.Fprintf(os.Stderr,
						"[guardrail] instance %q has base_provider_type=%q but URL inferred to %q; skipping overlay\n",
						instanceName, prov.BaseProviderType, prefix)
					break
				}
				provider, err := NewProviderForInstance(instanceName, modelArg, req.TargetAPIKey, registry)
				if err == nil {
					return provider
				}
				fmt.Fprintf(os.Stderr, "[guardrail] instance %q lookup failed, falling back: %v\n", instanceName, err)
				break
			}
		}
	}

	provider, err := NewProviderWithBase(modelArg, req.TargetAPIKey, baseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] provider error: %v\n", err)
		return nil
	}
	return provider
}

// guardUpstreamTargetURL applies the userinfo / scheme / private-host SSRF
// guards to the resolved upstream target URL before the request is forwarded
// to the provider (Bifrost performs the actual dial). The URL may come from
// the X-DC-Target-URL header (fetch-interceptor connectors) or be hydrated
// from the active connector's captured config snapshot (native-binary
// connectors such as Codex / ZeptoClaw, which have no fetch interceptor).
//
// It must run AFTER connector hydration so a connector-resolved
// private / IMDS / CGNAT / IPv6-ULA / userinfo / non-http upstream is rejected
// with the same structured 400/403 + labeled egress block event as the header
// path, instead of slipping past the guard and only failing opaquely at dial
// time in ssrfSafeDialContext.
//
// Returns true when the request was rejected and the caller must stop
// processing. An empty targetURL is a no-op (no upstream override in play).
func (p *GuardrailProxy) guardUpstreamTargetURL(w http.ResponseWriter, r *http.Request, targetURL string) bool {
	if targetURL == "" {
		return false
	}
	u, perr := url.Parse(targetURL)
	if perr != nil {
		return false
	}
	if u.User != nil {
		p.emitEgress(r.Context(), gatewaylog.EgressPayload{
			TargetHost:   u.Hostname(),
			TargetPath:   r.URL.Path,
			LooksLikeLLM: true,
			Branch:       "chat",
			Decision:     "block",
			Reason:       "userinfo-in-target-url",
			Source:       "go",
		})
		fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED chat: userinfo in upstream target URL\n")
		writeOpenAIError(w, http.StatusBadRequest, "upstream target URL must not contain userinfo")
		return true
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		p.emitEgress(r.Context(), gatewaylog.EgressPayload{
			TargetHost:   u.Hostname(),
			TargetPath:   r.URL.Path,
			LooksLikeLLM: true,
			Branch:       "chat",
			Decision:     "block",
			Reason:       "non-http-scheme",
			Source:       "go",
		})
		writeOpenAIError(w, http.StatusBadRequest, "upstream target URL must use http or https")
		return true
	}
	if host := u.Hostname(); host != "" && isPrivateHost(host) &&
		!isOllamaLoopback(targetURL+r.URL.Path, 0) &&
		!passthroughAllowPrivateForTest {
		p.emitEgress(r.Context(), gatewaylog.EgressPayload{
			TargetHost:   host,
			TargetPath:   r.URL.Path,
			LooksLikeLLM: true,
			Branch:       "chat",
			Decision:     "block",
			Reason:       "private-ip",
			Source:       "go",
		})
		fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED chat: private-host target %s\n", host)
		writeOpenAIError(w, http.StatusForbidden, "target host resolves to a private address")
		return true
	}
	return false
}

// isTrustedRoutedLoopbackTarget permits an operator-configured local model
// backend selected by the semantic router. The ordinary connector target is
// still checked by guardUpstreamTargetURL before routing, and non-loopback
// private targets still require the existing explicit private-upstream
// allowlist. Keeping this exception to known local provider families prevents
// a classifier response from turning the proxy into a general localhost SSRF
// primitive.
func isTrustedRoutedLoopbackTarget(r *http.Request, targetURL, provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "ollama", "vllm", "lm_studio", "lmstudio", "local":
	default:
		return false
	}
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Port() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	// Never route back into the currently serving proxy. This keeps a bad
	// local backend entry from creating an unbounded request loop.
	if r != nil {
		requestHost := r.Host
		if parsedHost, parsedPort, splitErr := net.SplitHostPort(requestHost); splitErr == nil {
			parsedHost = strings.ToLower(strings.Trim(parsedHost, "[]"))
			if parsedPort == u.Port() && (parsedHost == "localhost" || parsedHost == "127.0.0.1" || parsedHost == "::1") {
				return false
			}
		}
	}
	return true
}

func (p *GuardrailProxy) handleChatCompletion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r, ok := p.authenticateRequest(r)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid API key","type":"authentication_error","code":"invalid_api_key"}}`))
		return
	}
	r = p.withProxyAgent(r)
	if refuseProfileProxy(w, r) {
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	// The same decoder as the passthrough: Content-Encoding, byte-order mark
	// and charset. A body that cannot be decoded cannot be parsed as a chat
	// request either, and is refused.
	if dec, derr := decodeBody(r.Header, body); derr != nil {
		writeOpenAIError(w, http.StatusBadRequest, "request body could not be decoded: "+derr.Error())
		return
	} else if dec.Decoded || dec.Transcoded {
		body = dec.Text
		r.Header.Del("Content-Encoding")
	}

	fmt.Fprintf(os.Stderr, "[guardrail] ── INCOMING REQUEST ──────────────────────────────────\n")
	targetURL := r.Header.Get("X-DC-Target-URL")
	fmt.Fprintf(os.Stderr, "[guardrail] headers: Authorization=%s api-key=%s X-DC-Target-URL=%s\n",
		redactAuthValue(r.Header.Get("Authorization")),
		redactAuthValue(r.Header.Get("api-key")),
		scrubURLSecrets(targetURL))
	if strings.TrimSpace(targetURL) != "" {
		p.health.RecordAgentProxyTraffic()
	}
	// Request bodies contain prompts, conversation history, and tool
	// results. Keep only their size in the pretty stderr stream because
	// the daemon persists that stream to gateway.log and deployments may
	// forward it to a centralized log service. This omission is
	// unconditional: diagnostic reveal/redaction switches must not turn
	// gateway.log into a transcript store.
	//
	// TODO(v8-logging-refactor): Re-evaluate an explicit, safe local-debug
	// channel before restoring the former preview path below. Do not uncomment
	// it while stderr is persisted or forwarded as an operational log.
	// fmt.Fprintf(os.Stderr, "[guardrail] raw body (%d bytes): %s\n",
	// 	len(body), truncateLog(redaction.MessageContent(string(body)), 2000))
	logRequestBodyMetadata(body)

	var req ChatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] JSON parse error: %v\n", err)
		writeOpenAIError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	p.recordProxyConnectorRequest()
	if p.emergencyStopProxy(r.Context(), w, "chat-completions", "", req.Model, req.Stream, r.URL.Path, false) {
		return
	}
	req.RawBody = body
	req.ExtraParams = extractExtraParams(body)

	// X-DC-Target-URL is set by the plugin's fetch interceptor and tells the
	// proxy the real upstream URL the request was originally destined for.
	// The header carries the origin only (scheme://host); the path arrives on
	// the incoming request URL. Keep them separate so Azure baseURL selection
	// below keeps working, but combine them for provider inference.
	req.TargetURL = r.Header.Get("X-DC-Target-URL")
	req.TargetPath = r.URL.Path

	// X-AI-Auth carries the real provider API key, normalized to
	// "Bearer <key>" by the fetch interceptor regardless of which header
	// the provider SDK originally used (Authorization, x-api-key, api-key).
	if aiAuth := r.Header.Get("X-AI-Auth"); strings.HasPrefix(aiAuth, "Bearer ") {
		req.TargetAPIKey = strings.TrimPrefix(aiAuth, "Bearer ")
	}

	// Native-binary connectors (zeptoclaw) have no fetch interceptor, so the
	// request arrives without X-DC-Target-URL / X-AI-Auth. Ask the active
	// connector to resolve them from its captured config snapshot. Existing
	// header values win — fetch-interceptor paths are unchanged.
	chatConnExtraHeaders := map[string]string{}
	if cs := hydrateConnectorSignalsFull(p.connector, r, body); cs != nil {
		if cs.RawUpstream != "" {
			if req.TargetURL == "" {
				req.TargetURL = cs.RawUpstream
			}
			if req.TargetAPIKey == "" {
				req.TargetAPIKey = cs.RawAPIKey
			}
		}
		if cs.ExtraHeaders != nil {
			chatConnExtraHeaders = cs.ExtraHeaders
		}
	}

	// SSRF / userinfo / scheme guards run here — AFTER connector hydration —
	// so they see the *final* upstream, whether it came from the
	// X-DC-Target-URL header (fetch-interceptor connectors) or was resolved by
	// a native-binary connector's config snapshot (Codex / ZeptoClaw). Running
	// before hydration would leave the connector-resolved upstream unguarded
	// (it would only fail opaquely at dial time in ssrfSafeDialContext, with no
	// structured 400/403 + labeled egress block event).
	if p.guardUpstreamTargetURL(w, r, req.TargetURL) {
		return
	}

	// Forward inbound HTTP headers to the upstream provider via
	// Bifrost's per-request schemas.BifrostContextKeyExtraHeaders
	// context value (honored by every Bifrost provider through
	// providers/utils/utils.go:SetExtraHeaders). Same blocklist /
	// validation / caps as the passthrough path. Toggled by
	// llm.forward_custom_headers (default on).
	forwardedHeaderCount := 0
	if p.cfg != nil && p.cfg.LLM.ForwardCustomHeadersEnabled() {
		fwd := http.Header{}
		n, herr := CopyForwardableHeaders(fwd, r.Header)
		if herr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] chat: header forwarding rejected: %v\n", herr)
			p.recordProxyForwardedHeadersV8(r.Context(), "chat-completions", resultForHeaderError(herr), 1)
			writeOpenAIError(w, httpStatusForHeaderError(herr), "invalid forwarded headers: "+herr.Error())
			return
		}
		if len(chatConnExtraHeaders) > 0 {
			m, merr := MergeConnectorExtraHeaders(fwd, chatConnExtraHeaders)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] chat: connector-extra header rejected: %v\n", merr)
				p.recordProxyForwardedHeadersV8(r.Context(), "chat-completions", resultForHeaderError(merr), 1)
				writeOpenAIError(w, httpStatusForHeaderError(merr), "invalid connector-extra headers: "+merr.Error())
				return
			}
			n += m
		}
		if len(fwd) > 0 {
			r = r.WithContext(context.WithValue(r.Context(),
				schemas.BifrostContextKeyExtraHeaders,
				map[string][]string(fwd)))
			forwardedHeaderCount = n
		}
	}

	fmt.Fprintf(os.Stderr, "[guardrail] parsed: model=%q stream=%v messages=%d\n",
		req.Model, req.Stream, len(req.Messages))

	if len(req.Messages) == 0 {
		writeOpenAIError(w, http.StatusBadRequest, "messages array is required and must not be empty")
		return
	}
	if strings.TrimSpace(req.Model) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "model is required and must not be empty")
		return
	}

	p.rtMu.RLock()
	mode := p.mode
	customBlockMsg := p.blockMessage
	p.rtMu.RUnlock()
	mode, customBlockMsg = p.profileModeFor(r.Context(), mode, customBlockMsg)

	// The current turn is read from the messages the client sent, as the
	// passthrough and the body walker read them: once a block turn is
	// laundered out, the refused prompt before it would join the new user
	// turn and block it again. What is before the current turn is history,
	// inspected once (GAP-0244).
	turnMessages := req.Messages

	// --- Launder prior DefenseClaw-generated assistant turns ---
	//
	// See launderInboundHistory in handlePassthrough for the full
	// rationale. Chat Completions clients (e.g. the LiteLLM bridge,
	// agent plugins) hit this code path, and they suffer the same
	// "replay stale refusal" pollution problem as Responses API clients.
	// Keep the mutation in lockstep so Chat Completions and Responses
	// API callers both get the cleanup.
	if len(req.RawBody) > 0 {
		if launderedBody, stripped := launderInboundHistory(req.RawBody, r.URL.Path); stripped > 0 {
			fmt.Fprintf(os.Stderr, "[guardrail] laundered %d DefenseClaw block turn(s) from chat-completions history\n", stripped)
			req.RawBody = launderedBody
			// Rebuild req.Messages from the laundered body so the
			// structured-path fallback stays consistent with RawBody.
			// Safe to ignore the error: if laundering produced valid
			// JSON, re-parsing it back will too.
			var rebuilt struct {
				Messages []ChatMessage `json:"messages"`
			}
			if json.Unmarshal(launderedBody, &rebuilt) == nil {
				req.Messages = rebuilt.Messages
			}
			if p.logger != nil {
				_ = p.logger.LogActionCtx(r.Context(), string(audit.ActionGuardrailLaunder), r.URL.Path, fmt.Sprintf("stripped %d stale DefenseClaw block turn(s) from chat-completions request", stripped))
			}
		}
	}

	// --- Inject pending security notifications as a system message ---
	if p.notify != nil {
		if sysMsg, receipt := p.notify.PrepareSystemMessage(notificationScope(r.Context())); sysMsg != "" {
			fmt.Fprintf(os.Stderr, "[guardrail] injecting security notification into LLM request\n")
			notification := ChatMessage{Role: "system", Content: sysMsg}
			if len(req.RawBody) > 0 {
				if patched, err := injectSystemMessage(req.RawBody, sysMsg); err == nil {
					req.RawBody = patched
					req.Messages = append([]ChatMessage{notification}, req.Messages...)
				} else {
					fmt.Fprintf(os.Stderr, "[guardrail] inject system message into raw body failed: %v — falling back to structured messages\n", err)
					req.RawBody = nil
					req.Messages = append([]ChatMessage{notification}, req.Messages...)
				}
			} else {
				req.Messages = append([]ChatMessage{notification}, req.Messages...)
			}
			p.notify.CommitSystemMessage(receipt)
			if p.logger != nil {
				_ = p.logger.LogActionCtx(r.Context(), string(audit.ActionGuardrailNotifyInject), "", "injected security notification into LLM request")
			}
		}
	}

	// --- Create one request-bounded generated trace hierarchy. ---
	traceResult := proxyV8DefaultResult(req.Stream)
	agentCtx, requestTrace := p.startProxyV8RequestTrace(
		r.Context(), &req, r.Header.Get("X-Agent-Name"), r.Header.Get("X-Conversation-ID"),
	)
	if requestTrace != nil {
		defer requestTrace.Abort()
		defer func() { requestTrace.Finish(traceResult) }()
	}

	if agentCtx == nil {
		agentCtx = context.Background()
	}

	// --- Pre-call inspection (apply_guardrail input, child of invoke_agent) ---
	inspectText := promptInspectText(turnMessages)
	// Every prompt-side text of the body, as on the passthrough: system and
	// developer turns after the user turn and the tool results sent since
	// the model's last turn (GAP-0196). The original body, before
	// DefenseClaw adds its own notice.
	chatSide := passthroughPromptFor(body, true, p.maxBodyValues())
	// The heartbeat and session-startup prompts: the exact canonical sentences
	// only, never the rest of the message or of the body. When the text is a
	// system or developer fallback, the walker segment of that turn keeps the
	// probe wording and is inspected (GAP-0251).
	inspectText, _ = stripCanonicalProbes(inspectText)
	// The history the client sent, as on the passthrough (GAP-0244); a turn
	// of a request the proxy refused is removed from the body it forwards
	// (GAP-0254).
	historyCaller, historyScope := p.historyScope(r, mode)
	freshHistory, refusedHistory := p.history.fresh(r.Context(), historyScope, chatSide.History)
	// The same refused request sent again is inspected whole and refused
	// again, never redacted (GAP-0244); a session that went on after the
	// refusal has its refused turns removed (GAP-0300).
	requestPrint := historyRequestPrint(chatSide.Segments, chatSide.History)
	if len(refusedHistory) > 0 && p.history.retried(r.Context(), historyScope, requestPrint) {
		freshHistory, refusedHistory = uniqueSegments(chatSide.History), nil
	}
	var redactions []historyRedaction
	if len(refusedHistory) > 0 {
		var redacted []byte
		keep := historyHashSet(chatSide.Segments)
		if len(req.RawBody) > 0 && !requestBodyIsSigned(r) {
			redacted, redactions, _ = redactRefusedHistory(req.RawBody, p.maxBodyValues(), refusedHistory, keep)
		}
		var rebuilt struct {
			Messages []ChatMessage `json:"messages"`
		}
		switch {
		case redactions == nil && historyAllKept(refusedHistory, keep):
			// The refused text is sent again in the current scope: the
			// inspection below reads it there (GAP-0265).
		case redactions == nil || json.Unmarshal(redacted, &rebuilt) != nil:
			v := refusedHistoryVerdict()
			fmt.Fprintf(os.Stderr, "[guardrail] request refused %s: %s\n", req.Model, v.Reason)
			p.recordTelemetry(r.Context(), "prompt", req.Model, v, 0, mode, true)
			msg := blockMessage(customBlockMsg, "prompt", v.Reason)
			if req.Stream {
				p.writeBlockedStream(w, req.Model, msg)
			} else {
				p.writeBlockedResponse(w, req.Model, msg)
			}
			return
		default:
			req.RawBody, req.Messages = redacted, rebuilt.Messages
		}
	}
	inspectedSegs := promptSegments(chatSide.Segments, freshHistory)
	inspectText = joinPromptSegments(inspectText, inspectedSegs)
	inspectMessages := probeFreeMessages(req.Messages)
	if chatSide.Unreadable != "" && p.uninspectablePrompt(r.Context(), req.Model, mode, chatSide.Unreadable) {
		msg := blockMessage(customBlockMsg, "prompt", "the request could not be inspected: "+chatSide.Unreadable)
		if req.Stream {
			p.writeBlockedStream(w, req.Model, msg)
		} else {
			p.writeBlockedResponse(w, req.Model, msg)
		}
		return
	}
	_, promptProviderName := p.llmSystemAndProvider(req.Model)
	promptID := ""
	pendingRoutedPrompt := false
	pendingPromptMeta := llmEventMeta{}
	var pendingPromptRedactionEnabled *bool
	pendingPromptHasRedactionDecision := false
	preCallSeverity := "" // populated by guardrail inspection; fed to model router
	inspectionText := promptInspectionText(inspectText)
	// F-3396: heartbeat / session-startup gates run on the RAW user text, not
	// the post-strip variant. Otherwise an attacker could wrap a heartbeat-
	// or session-startup-shaped suffix inside the user-controlled OpenClaw
	// metadata fence and have stripOpenClawUntrustedEnvelope hide the real
	// payload from these allowlists while the original prompt still flows
	// upstream.
	if strings.TrimSpace(inspectText) != "" {
		meta := proxyLLMEventMeta(p, r, &req, promptProviderName)
		meta.PromptID = stableLLMEventID("prompt", meta.Source, meta.SessionID, meta.RequestID, req.Model)
		promptID = meta.PromptID

		// Managed Cisco AI Defense carve-out (scoped to managed_enterprise
		// only): the per-inspection is_redaction_enabled directive does not
		// exist until AID has inspected THIS prompt, so emitting llm_prompt
		// up front — as the OSS path does — forces the event to fail closed
		// to redact even when the cloud directive would allow raw. In
		// managed_enterprise we defer the llm_prompt emit until after Inspect
		// so the prompt's own directive governs its content fields. Outside
		// managed_enterprise the ordering and redaction behavior are
		// byte-for-byte unchanged (directive is always nil there anyway).
		deferManagedPrompt := managedEnterpriseActive.Load()
		deferRoutedPrompt := p.routerActive(r.Context())
		if !deferManagedPrompt && !deferRoutedPrompt {
			promptID = p.emitLLMPromptEventV8(r.Context(), meta, inspectText, req.RawBody)
		}

		t0 := time.Now()

		// F-1265: stripOpenClawUntrustedEnvelope is keyed on a literal prefix
		// any client can forge, so we additionally inspect the RAW user text
		// when the strip actually changed the content. Either path can
		// trigger a block; we keep the stricter verdict, as one evaluation
		// (GAP-2288).
		inspectCtx, inspectDegraded := withInspectDegraded(agentCtx)
		verdict := inspectPromptWithRawRecheck(inspectCtx, p.inspector, inspectionText, inspectText, inspectMessages, req.Model, mode)
		p.resolveConfirm(r.Context(), r, verdict, "prompt", req.Model, mode)
		promptEmitContext := r.Context()
		if deferManagedPrompt {
			// The AID directive from this prompt's inspection is now known.
			// Stamp it onto the emit context so the deferred llm_prompt event
			// honors is_redaction_enabled (still fails closed to redact when AID
			// returned no directive).
			promptEmitContext = withRedactionDecision(r.Context(), verdict.RedactionEnabled)
		}
		if deferRoutedPrompt {
			// The canonical model.request record must describe the backend request
			// DefenseClaw actually dispatches. Wait for both an allowed router
			// decision and the generated model span before fixing model/provider and
			// correlation; a pre-call block is not a model request.
			pendingRoutedPrompt = true
			pendingPromptMeta = meta
			if deferManagedPrompt {
				pendingPromptRedactionEnabled = verdict.RedactionEnabled
				pendingPromptHasRedactionDecision = true
			}
		} else if deferManagedPrompt {
			promptID = p.emitLLMPromptEventV8(promptEmitContext, meta, inspectText, req.RawBody)
		}
		elapsed := time.Since(t0)

		preCallSeverity = verdict.Severity
		p.logPreCall(req.Model, req.Messages, verdict, elapsed)
		overlay := p.recordTelemetry(agentCtx, "prompt", req.Model, verdict, elapsed, mode,
			verdict.Action == "block" && mode == "action")
		requestTrace.AddGuardrailOverlay(overlay)
		auditClosed := p.promptAuditFailedClosed(agentCtx, verdict, mode, overlay.evaluationLogErr)

		if (verdict.Action == "block" && mode == "action") || auditClosed {
			traceResult = proxyV8TraceResult{Outcome: observability.OutcomeBlocked, Streaming: req.Stream}
			msg := blockMessage(customBlockMsg, "prompt", verdict.Reason)
			blamed := p.refusedSegments(r.Context(), verdict, chatSide.Segments, chatSide.Turn, freshHistory, req.Model, mode)
			p.history.record(r.Context(), historyCaller, historyScope, promptSegments(blamed, []string{msg, requestPrint}), verdict, true, inspectDegraded.degraded(), p.historySeenMax())
			p.enqueueBlockNotification(r.Context(), verdict, "prompt", req.Model)
			rememberOpenClawPromptBlock(msg, AgentIdentityFromContext(r.Context()), verdict)
			if req.Stream {
				p.writeBlockedStream(w, req.Model, msg)
			} else {
				p.writeBlockedResponse(w, req.Model, msg)
			}
			return
		}
		p.history.record(r.Context(), historyCaller, historyScope, inspectedSegs, verdict, false, inspectDegraded.degraded(), p.historySeenMax())
	}
	p.auditHistoryRedactions(r, redactions)

	// --- Tool results the request carries for the first time (GAP-0171) ---
	if p.enforceProxyToolResults(agentCtx, trailingToolResults(req.Messages, nil, nil), req.Model, mode, customBlockMsg, func(msg string) {
		traceResult = proxyV8TraceResult{Outcome: observability.OutcomeBlocked, Streaming: req.Stream}
		if req.Stream {
			p.writeBlockedStream(w, req.Model, msg)
		} else {
			p.writeBlockedResponse(w, req.Model, msg)
		}
	}) {
		return
	}

	// --- Semantic Model Router ---
	// When an embedded model router is configured, evaluate signals and
	// potentially override the target URL, model, or serve from cache.
	// This runs AFTER guardrails (reuses their signals) and BEFORE the
	// upstream forward. A nil return gracefully falls through.
	var routedDecision *ModelRouterDecision
	usageRequestedModel := req.Model
	usageRouterOn := p.routerActive(r.Context())
	var usageRoute SemanticRouteOutcome
	if usageRouterOn {
		routerMeta := proxyLLMEventMeta(p, r, &req, promptProviderName)
		var routerTools []interface{}
		if len(req.Tools) > 0 {
			// Tools are already bounded by the incoming request body limit. If a
			// provider sent a non-array extension, omit it from classification
			// rather than failing an otherwise valid guarded request.
			_ = json.Unmarshal(req.Tools, &routerTools)
		}
		routeCaller, routeProfiles := routeCallerFromContext(r.Context())
		routerInput := &ModelRouterInput{
			Model:             req.Model,
			RequestModel:      req.Model,
			Messages:          req.Messages,
			Tools:             routerTools,
			Stream:            req.Stream,
			APIFamily:         config.RoutingAPIChat,
			Connector:         p.connectorName(),
			Listener:          engine.ListenerGuardrail,
			Severity:          preCallSeverity,
			RequestedProvider: routeRequestedProvider(req.TargetURL, r.URL.RequestURI(), requestProviderRegistry(r.Context()), promptProviderName),
			ConversationID:    routerMeta.SessionID,
			Caller:            routeCaller,
			Profiles:          routeProfiles,
		}
		var routeOutcome SemanticRouteOutcome
		startedRoute := time.Now()
		if detailed, ok := p.modelRouter.(detailedModelRouter); ok {
			routeOutcome = detailed.RouteDetailed(r.Context(), routerInput)
		} else {
			routeOutcome = outcomeFromDecision(routerInput, p.modelRouter.Route(r.Context(), routerInput), time.Since(startedRoute))
		}
		p.applyRouteGate(r.Context(), &routeOutcome, routerInput.RequestedProvider, req.Model)
		usageRoute = routeOutcome
		p.recordSemanticRoutingDecisionV8(r.Context(), routeOutcome)
		if routeOutcome.Result == SemanticRouteDenied {
			p.recordRouteDeny(r.Context(), r.URL.Path, routeOutcome.Deny)
			traceResult = proxyV8TraceResult{Outcome: observability.OutcomeBlocked, Streaming: req.Stream}
			if req.Stream {
				p.writeBlockedStream(w, req.Model, routeDenyMessage(routeOutcome))
			} else {
				p.writeBlockedResponse(w, req.Model, routeDenyMessage(routeOutcome))
			}
			return
		}
		decision := routeOutcome.Decision
		if decision != nil && isSubstrateActorRequest(r.Context()) && !substrateRouterAnswerNarrows(req.TargetURL, decision) {
			// An Agent Substrate actor's provider, origin and key come from
			// the gateway's provider table (/llm). A router answer that
			// leaves them is not taken; the call keeps its requested route
			// (GAP-0104, D6: the router may only narrow).
			fmt.Fprintf(os.Stderr, "[substrate] llm: semantic router answer outside the actor's provider not taken\n")
			decision = nil
		}
		if decision != nil {
			routedDecision = decision
			if decision.TargetURLOverride || decision.APIKeyOverride {
				// A router-selected backend is a new credential boundary. Do not
				// carry custom headers captured for the connector's original
				// provider (for example Cookie, Proxy-Authorization, or
				// provider-specific API-key headers) to the selected backend.
				// Shadowing the context value with an empty typed map covers both
				// structured Bifrost dispatch and the raw-forward path while
				// preserving provider-owned headers and the selected standard key.
				r = r.WithContext(context.WithValue(
					r.Context(),
					schemas.BifrostContextKeyExtraHeaders,
					map[string][]string{},
				))
				forwardedHeaderCount = 0
			}
			modelOverride := ""
			if decision.TargetURLOverride {
				req.TargetURL = decision.TargetURL
			}
			if decision.Model != "" {
				modelOverride = decision.Model
				req.Model = decision.Model
			}
			if decision.APIKeyOverride {
				req.TargetAPIKey = decision.APIKey
			}
			w.Header().Set("X-Semantic-Router", "routed")
			w.Header().Set("X-Semantic-Router-Reason", decision.Reason)

			// Apply model patching if router changed the model and we'll raw-forward.
			if modelOverride != "" {
				body = patchModelInBody(body, modelOverride)
				if len(req.RawBody) > 0 {
					req.RawBody = patchModelInBody(req.RawBody, modelOverride)
				}
			}
		}
	}
	// Both forwarding branches below route with the provider registry of
	// the generation the request pinned (GAP-1294).
	req.providers = requestProviderRegistry(r.Context())
	emitPendingRoutedPrompt := func(ctx context.Context) string {
		if !pendingRoutedPrompt {
			return promptID
		}
		if ctx == nil {
			ctx = r.Context()
		}
		if pendingPromptHasRedactionDecision {
			ctx = withRedactionDecision(ctx, pendingPromptRedactionEnabled)
		}
		_, selectedPromptProvider := p.llmSystemAndProvider(req.Model)
		if req.TargetURL != "" {
			if inferred := inferProviderFromRegistry(rawForwardUpstreamURL(req.TargetURL, r.URL.RequestURI()), req.providers); inferred != "" {
				selectedPromptProvider = inferred
			}
		}
		if routedDecision != nil && strings.TrimSpace(routedDecision.Provider) != "" {
			selectedPromptProvider = strings.TrimSpace(routedDecision.Provider)
		}
		pendingPromptMeta.Provider = selectedPromptProvider
		pendingPromptMeta.Model = telemetryModelID(req.Model)
		promptID = p.emitLLMPromptEventV8(
			ctx, pendingPromptMeta, inspectText, req.RawBody,
		)
		pendingRoutedPrompt = false
		return promptID
	}
	recordForwardedHeaders := func() {
		if forwardedHeaderCount == 0 {
			return
		}
		// Record only headers that survive semantic routing's credential
		// boundary and reach a dispatchable target. The per-request debug
		// signal follows the same semantics.
		if envvars.Getenv("DEFENSECLAW_DEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "[guardrail] chat: forwarded_header_count=%d\n", forwardedHeaderCount)
		}
		p.recordProxyForwardedHeadersV8(
			r.Context(), "chat-completions", "ok", int64(forwardedHeaderCount),
		)
		forwardedHeaderCount = 0
	}

	// For fetch-intercepted OpenAI-compatible requests, preserve the
	// original request body when forwarding to the real upstream. This is
	// required because provider-specific extension fields such as
	// chat_template_kwargs, extra_body, and parallel_tool_calls must not be
	// dropped by the structured provider translation path.
	routedProvider := ""
	if routedDecision != nil {
		routedProvider = routedDecision.Provider
	}
	// S10 usage record of the forwarded call (all chat forwarding paths).
	{
		selectedProvider := routedProvider
		if selectedProvider == "" {
			selectedProvider = promptProviderName
		}
		var chargeKeys []string
		if usageRoute.Route != nil {
			chargeKeys = usageRoute.Route.ChargeKeys
		}
		var finishUsage func(error)
		w, finishUsage = beginUsage(r.Context(), w, modelusage.CallFacts{
			Listener: engine.ListenerGuardrail, Connector: p.connectorName(), APIFamily: modelusage.FamilyChat,
			CallRole: modelusage.RoleAgent, Streaming: req.Stream,
			RequestedProvider: promptProviderName, RequestedModel: usageRequestedModel,
			SelectedProvider: selectedProvider, SelectedModel: req.Model,
			Route: usageRouteFacts(usageRoute, usageRouterOn), ChargeKeys: chargeKeys,
		})
		defer finishUsage(nil)
	}
	if req.TargetURL != "" {
		// Revalidate the router-selected URL before forwarding.
		trustedLocalRoute := routedDecision != nil && routedDecision.TargetURLOverride &&
			isTrustedRoutedLoopbackTarget(r, req.TargetURL, routedDecision.Provider)
		if !trustedLocalRoute && p.guardUpstreamTargetURL(w, r, req.TargetURL) {
			traceResult = proxyV8TraceResult{
				Outcome: observability.OutcomeBlocked, Streaming: req.Stream,
			}
			return
		}
		recordForwardedHeaders()
		p.rawForwardChatCompletion(
			w, r, body, &req, routedProvider, mode, customBlockMsg,
			agentCtx, promptID, emitPendingRoutedPrompt, requestTrace, &traceResult,
		)
		return
	}

	// --- Forward to upstream provider ---
	if p.resolveProviderFn == nil {
		traceResult.ErrorType = "proxy_misconfigured"
		writeOpenAIError(w, http.StatusInternalServerError, "proxy misconfigured: no provider resolver")
		return
	}
	var upstream LLMProvider
	if routedDecision != nil && routedDecision.TargetURLOverride && req.TargetURL == "" {
		modelArg := compositeModelForUpstream(routedDecision.Provider, req.Model)
		var err error
		upstream, err = NewProviderWithBase(modelArg, req.TargetAPIKey, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[routing] routed provider error: %v\n", err)
		}
	} else {
		upstream = p.resolveProviderFn(&req)
	}
	if upstream == nil {
		traceResult.ErrorType = "unsupported_provider"
		provName, _ := splitModel(req.Model)
		msg := fmt.Sprintf("provider %q is not supported by DefenseClaw guardrail — traffic blocked", provName)
		if req.Stream {
			p.writeBlockedStream(w, req.Model, msg)
		} else {
			p.writeBlockedResponse(w, req.Model, msg)
		}
		return
	}
	recordForwardedHeaders()

	if req.Stream {
		p.handleStreamingRequest(w, r, &req, routedProvider, mode, customBlockMsg, upstream, agentCtx, promptID, emitPendingRoutedPrompt, requestTrace, &traceResult)
	} else {
		p.handleNonStreamingRequest(w, r, &req, routedProvider, mode, customBlockMsg, upstream, agentCtx, promptID, emitPendingRoutedPrompt, requestTrace, &traceResult)
	}
}

// proxyV8FailureClassification keeps terminal model spans, model I/O logs,
// and operational metrics on one bounded outcome vocabulary. Caller
// cancellation is non-technical; a deadline is still a technical timeout.
func proxyV8FailureClassification(cause error) (observability.Outcome, bool, string) {
	switch {
	case errors.Is(cause, context.Canceled):
		return observability.OutcomeCancelled, false, "cancelled"
	case errors.Is(cause, context.DeadlineExceeded):
		return observability.OutcomeTimedOut, true, "timed_out"
	default:
		return observability.OutcomeFailed, true, "failed"
	}
}

func (p *GuardrailProxy) emitProxyModelFailureV8(
	ctx context.Context,
	r *http.Request,
	req *ChatRequest,
	providerName, promptID, responseModel, responseID, lifecycleOutcome, output string,
	finishReasons []string,
) {
	terminalCtx, terminalCancel := proxyV8TerminalTelemetryContext(ctx)
	defer terminalCancel()
	meta := proxyLLMEventMeta(p, r, req, providerName)
	meta.ResponseModel = responseModel
	meta.LifecycleOutcome = lifecycleOutcome
	meta.PromptID = promptID
	meta.ResponseID = firstNonEmpty(responseID, stableLLMEventID(
		"response", meta.Source, meta.SessionID, meta.RequestID, req.Model, lifecycleOutcome,
	))
	meta.ResponseIDReported = strings.TrimSpace(responseID) != ""
	p.emitLLMResponseEventV8(terminalCtx, meta, output, "", finishReasons)
}

func (p *GuardrailProxy) handleNonStreamingRequest(w http.ResponseWriter, r *http.Request, req *ChatRequest, routedProvider, mode, customBlockMsg string, upstream LLMProvider, agentCtx context.Context, promptID string, emitPrompt func(context.Context) string, requestTrace *proxyV8RequestTrace, traceResult *proxyV8TraceResult) {
	aliasModel := req.Model
	fmt.Fprintf(os.Stderr, "[guardrail] → upstream (non-streaming) model=%q messages=%d\n", req.Model, len(req.Messages))

	// Start LLM span as child of invoke_agent.
	llmStartTime := time.Now()
	_, providerName := p.llmSystemAndProvider(req.Model)
	if selected := strings.TrimSpace(routedProvider); selected != "" {
		providerName = selected
	}
	llmCtx := agentCtx
	var modelTrace *proxyV8ModelTrace
	if requestTrace != nil {
		modelInput := p.proxyV8ModelInput(agentCtx, req, providerName, llmStartTime.UTC())
		llmCtx, modelTrace = requestTrace.StartModel(agentCtx, modelInput)
		if modelTrace != nil {
			defer modelTrace.Abort()
			defer func() { modelTrace.Finish(*traceResult) }()
		}
	}
	if emitPrompt != nil {
		emitCtx := r.Context()
		if modelTrace != nil && modelTrace.model != nil {
			emitCtx = llmCtx
		}
		promptID = emitPrompt(emitCtx)
	}

	resp, err := upstream.ChatCompletion(r.Context(), req)
	upstreamDuration := time.Since(llmStartTime)
	if err != nil {
		outcome, technicalFailure, lifecycleOutcome := proxyV8FailureClassification(err)
		*traceResult = proxyV8TraceResult{
			Outcome: outcome, ErrorType: "upstream_error", TechnicalFailure: technicalFailure,
			UpstreamDuration: upstreamDuration,
			Cancelled:        errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded),
		}
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, "", "", lifecycleOutcome, "", nil,
		)
		fmt.Fprintf(os.Stderr, "[guardrail] upstream error: %v\n", err)
		if msg, ok := privateUpstreamReply(err); ok {
			p.writeBlockedChatReply(w, aliasModel, req.Stream, msg)
			return
		}
		writeOpenAIError(w, http.StatusBadGateway, upstreamErrorMessage("upstream provider error: ", err))
		return
	}
	responseModel := resp.Model
	resp.Model = aliasModel
	fmt.Fprintf(os.Stderr, "[guardrail] ← upstream response: choices=%d\n", len(resp.Choices))

	// --- Post-call inspection (apply_guardrail output) ---
	// The checks read every choice; content and the tool calls below stay
	// choice 0 for the response record.
	inspected := llmChoicesText(resp.Choices)
	content := ""
	finishReasons := []string{}
	toolCallCount := 0
	var responseToolCalls json.RawMessage
	if len(resp.Choices) > 0 && resp.Choices[0].Message != nil {
		content = resp.Choices[0].Message.Content
		responseToolCalls = append(json.RawMessage(nil), resp.Choices[0].Message.ToolCalls...)
		toolCallCount = countToolCalls(responseToolCalls)
	}
	for _, c := range resp.Choices {
		if c.FinishReason != nil {
			finishReasons = append(finishReasons, *c.FinishReason)
		}
	}
	observedResult := proxyV8TraceResult{
		Outcome: observability.OutcomeCompleted, OutputText: content, ToolCalls: responseToolCalls,
		ResponseModel: responseModel,
		ResponseID:    resp.ID, FinishReasons: append([]string(nil), finishReasons...),
		Usage: resp.Usage, ToolCallCount: toolCallCount, UpstreamDuration: upstreamDuration,
	}
	responseMeta := proxyLLMEventMeta(p, r, req, providerName)
	responseMeta.ResponseModel = responseModel
	responseMeta.PromptID = promptID
	responseMeta.ResponseID = firstNonEmpty(resp.ID, stableLLMEventID("response", responseMeta.Source, responseMeta.SessionID, responseMeta.RequestID, req.Model))
	responseMeta.ResponseIDReported = strings.TrimSpace(resp.ID) != ""

	if inspected != "" {
		t0 := time.Now()

		postCtx, postCancel := p.postCallContext(llmCtx)
		respMessages := []ChatMessage{{Role: "assistant", Content: inspected}}
		verdict := p.inspector.Inspect(postCtx, "completion", inspected, respMessages, aliasModel, mode)
		postCancel()
		p.resolveConfirm(r.Context(), r, verdict, "completion", aliasModel, mode)
		elapsed := time.Since(t0)

		p.logPostCall(aliasModel, inspected, verdict, elapsed, resp.Usage)
		overlay := p.recordTelemetry(llmCtx, "completion", aliasModel, verdict, elapsed, mode,
			verdict.Action == "block" && mode == "action")
		modelTrace.AddGuardrailOverlay(overlay)

		if verdict.Action == "block" && mode == "action" {
			observedResult.Outcome = observability.OutcomeBlocked
			observedResult.FinishReasons = append(append([]string(nil), finishReasons...), "blocked")
			*traceResult = observedResult
			finishReasons = append(finishReasons, "blocked")
			p.emitLLMResponseEventV8(llmCtx, responseMeta, "", "", finishReasons)
			msg := blockMessage(customBlockMsg, "completion", verdict.Reason)
			p.enqueueBlockNotification(r.Context(), verdict, "completion", aliasModel)
			p.writeBlockedResponse(w, aliasModel, msg)
			return
		}
	}

	// --- Post-call inspection: tool call arguments of every choice ---
	if allToolCalls := llmToolCalls(resp.Choices); len(allToolCalls) > 0 {
		if verdict := p.inspectToolCalls(r.Context(), allToolCalls); verdict != nil {
			overlay := p.recordTelemetry(llmCtx, "tool-call", aliasModel, verdict, 0, mode,
				verdict.Action == "block" && mode == "action")
			modelTrace.AddGuardrailOverlay(overlay)
			if verdict.Action == "block" && mode == "action" {
				observedResult.Outcome = observability.OutcomeBlocked
				observedResult.FinishReasons = append(append([]string(nil), finishReasons...), "blocked")
				*traceResult = observedResult
				finishReasons = append(finishReasons, "blocked")
				p.emitLLMResponseEventV8(llmCtx, responseMeta, "", "", finishReasons)
				msg := blockMessage(customBlockMsg, "completion",
					fmt.Sprintf("tool call blocked — %s", verdict.Reason))
				p.enqueueBlockNotification(r.Context(), verdict, "completion", aliasModel)
				p.writeBlockedResponse(w, aliasModel, msg)
				return
			}
		}
	}

	// A model-proposed tool call is a durable requested event, not an executed
	// tool operation. Execution spans are emitted only by an executor surface.
	if len(resp.Choices) > 0 && resp.Choices[0].Message != nil {
		p.emitOpenAIToolCallEvents(llmCtx, responseMeta, resp.Choices[0].Message.ToolCalls)
	}
	p.emitLLMResponseEventV8(llmCtx, responseMeta, content, "", finishReasons)

	*traceResult = observedResult

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(resp)
}

func (p *GuardrailProxy) handleStreamingRequest(w http.ResponseWriter, r *http.Request, req *ChatRequest, routedProvider, mode, customBlockMsg string, upstream LLMProvider, agentCtx context.Context, promptID string, emitPrompt func(context.Context) string, requestTrace *proxyV8RequestTrace, traceResult *proxyV8TraceResult) {
	const sseRoute = "/v1/chat/completions"
	var sseBytes int64
	if _, ok := w.(http.Flusher); !ok {
		traceResult.ErrorType = "streaming_unsupported"
		writeOpenAIError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	mw := &sseByteMeter{ResponseWriter: w, n: &sseBytes}
	w = mw
	flusher, ok := interface{}(mw).(http.Flusher)
	if !ok {
		writeOpenAIError(mw, http.StatusInternalServerError, "streaming not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	// That header is the gateway's own, sent before the provider is called:
	// the usage record counts the provider as answered when the adapter says
	// the provider answered and with what status (markUpstreamAnswered), or
	// from its first chunk or its answer, never from this header
	// (rel-1-0-10:GAP-2233).
	usageAnswer := usageOwnHeader(w)
	var answerOnce sync.Once
	answered := func(status int) {
		answerOnce.Do(func() { usageAnswer.upstreamAnswered(status) })
	}
	w.WriteHeader(http.StatusOK)
	// The headers carry no model text: the client has them at once, also
	// while the initial buffer waits (GAP-0628).
	flusher.Flush()

	aliasModel := req.Model
	fmt.Fprintf(os.Stderr, "[guardrail] → upstream (streaming) model=%q messages=%d\n", req.Model, len(req.Messages))

	// Start LLM span as child of invoke_agent.
	llmStartTime := time.Now()
	_, providerName := p.llmSystemAndProvider(req.Model)
	if selected := strings.TrimSpace(routedProvider); selected != "" {
		providerName = selected
	}
	llmCtx := agentCtx
	var modelTrace *proxyV8ModelTrace
	if requestTrace != nil {
		modelInput := p.proxyV8ModelInput(agentCtx, req, providerName, llmStartTime.UTC())
		llmCtx, modelTrace = requestTrace.StartModel(agentCtx, modelInput)
		if modelTrace != nil {
			defer modelTrace.Abort()
			defer func() { modelTrace.Finish(*traceResult) }()
		}
	}
	if emitPrompt != nil {
		emitCtx := r.Context()
		if modelTrace != nil && modelTrace.model != nil {
			emitCtx = llmCtx
		}
		promptID = emitPrompt(emitCtx)
	}

	// Open/close metrics are registered after model construction so the close
	// defer runs while the model (or fallback agent) generation lease is still
	// live. This keeps a long stream and its metrics on one immutable graph even
	// when configuration reloads mid-response.
	sseStart := time.Now()
	emitLifecycle(llmCtx, "stream", "stream.open", map[string]string{"route": sseRoute})
	streamMetricRuntime := p.proxyOperationalV8Runtime()
	if requestTrace != nil {
		streamMetricRuntime = requestTrace.metricRuntime()
	}
	if modelTrace != nil && modelTrace.model != nil {
		streamMetricRuntime = modelTrace.model
	}
	p.recordProxyStreamV8(llmCtx, streamMetricRuntime, sseRoute, "open", observability.OutcomeAttempted, 0, 0)
	sseOutcome := "ok"
	sseMetricOutcome := observability.OutcomeCompleted
	defer func() {
		elapsed := time.Since(sseStart)
		ms := elapsed.Milliseconds()
		bytes := atomic.LoadInt64(&sseBytes)
		terminalCtx, terminalCancel := proxyV8TerminalTelemetryContext(llmCtx)
		defer terminalCancel()
		emitLifecycle(terminalCtx, "stream", "stream.close", map[string]string{
			"route":       sseRoute,
			"duration_ms": fmt.Sprintf("%d", ms),
			"bytes_sent":  fmt.Sprintf("%d", bytes),
			"outcome":     sseOutcome,
		})
		p.recordProxyStreamV8(terminalCtx, streamMetricRuntime, sseRoute, "close", sseMetricOutcome, elapsed, bytes)
	}()

	const maxBufferedTCBytes = 10 << 20 // 10 MiB cap on buffered tool-call data

	var accumulated responseText
	var tcAcc toolCallAccumulator
	var bufferedTCChunks [][]byte // tool-call chunks held until post-stream inspection
	// The mid-stream checks of this stream share what they read of the
	// text so far (midStreamScanState, GAP-0515).
	midCtx := withMidStreamScanState(llmCtx, newMidStreamScanState())
	bufferedTCSize := 0
	lastScanLen := 0
	streamFinishReasons := []string{}
	streamBlocked := false
	streamResponseID := ""
	streamResponseModel := ""
	streamCtx, streamCancel := context.WithCancel(r.Context())
	defer streamCancel()

	// Initial text buffering: hold early chunks until enough text accumulates
	// for a meaningful guardrail scan, preventing partial output leakage.
	streamBufSize := 1024
	if p.cfg != nil && p.cfg.StreamBufferBytes > 0 {
		streamBufSize = p.cfg.StreamBufferBytes
	}
	var initialChunkBuf [][]byte
	var initialMarks []int    // the text length once each buffered chunk was read (GAP-1306)
	var lastChunkAt time.Time // when the provider last sent a chunk
	initialBufFlushed := mode != "action"
	// In action mode the chunks after the initial buffer wait in hold until
	// a check has read their text (rel-1-0-10:GAP-0212, proxy_stream_tail.go).
	holding := mode == "action"
	// earlyInitial: the initial buffer may go out once the provider went
	// quiet (GAP-0628, initialEarlyRelease).
	earlyInitial := holding && p.initialEarlyRelease()
	var hold streamHold
	var holdTimer streamHoldTimer
	defer holdTimer.stop()
	const midStreamScanInterval = 500
	// lastFullScanLen is the text the last full mid-stream check read: the
	// midStreamScanInterval cadence counts from it, so a check due by age
	// only (the local one) does not put off AI Defense (GAP-0625).
	lastFullScanLen := 0
	// scanMid runs the mid-stream check over the text so far: the full
	// check, or (full false) the check of a hold due by age only
	// (inspectStreamText). False: it blocked; the stream is cut.
	scanMid := func(full bool) bool {
		midVerdict, ranFull := p.inspectStreamText(midCtx, accumulated.CheckText(), aliasModel, mode, full)
		p.resolveConfirm(r.Context(), r, midVerdict, "completion", aliasModel, mode)
		if midVerdict.Severity != "NONE" && midVerdict.Action == "block" {
			fmt.Fprintf(os.Stderr, "[guardrail] STREAM-BLOCK severity=%s %s (%d bytes held back)\n",
				midVerdict.Severity, logDisplayReason(midVerdict.Reason), len(hold.buf))
			overlay := p.recordTelemetry(llmCtx, "completion", aliasModel, midVerdict, 0, mode, true)
			modelTrace.AddGuardrailOverlay(overlay)
			p.enqueueBlockNotification(r.Context(), midVerdict, "completion", aliasModel)
			streamBlocked = true
			streamCancel()
			return false
		}
		lastScanLen = accumulated.Len()
		if ranFull {
			lastFullScanLen = lastScanLen
		}
		return true
	}
	// While the text ends inside an open secret nothing more is sent
	// (rel-1-0-10:GAP-0429, stream_secret_hold.go). secretOpen is that state
	// as last read, secretKey that it is a private-key block; textAt is when
	// the text last grew.
	secretOpen, secretKey := false, false
	var textAt time.Time
	// keepAt: when the client last got a keep-alive behind an open token or
	// digit run (GAP-1307, stream_keepalive.go).
	var keepAt time.Time
	// secretBound decides an open secret at a hold bound: TRUNCATED, the
	// unknown tier of the pack, once the full check passed the text read so
	// far. False: it blocked; the stream is cut.
	streamBound := func(c bounded.Cap, why string, release bool) bool {
		if accumulated.Len() > lastScanLen && !scanMid(true) {
			return false
		}
		if release {
			accumulated.ReleaseOpenSecret()
			secretOpen, secretKey = false, false
		}
		tv := p.streamTailTruncatedVerdict(llmCtx, c, why)
		overlay := p.recordTelemetry(llmCtx, "completion", aliasModel, tv, 0, mode, tv.Action == "block")
		modelTrace.AddGuardrailOverlay(overlay)
		if tv.Action == "block" {
			fmt.Fprintf(os.Stderr, "[guardrail] STREAM-BLOCK %s (%d bytes held back)\n", logDisplayReason(tv.Reason), len(hold.buf))
			p.enqueueBlockNotification(r.Context(), tv, "completion", aliasModel)
			streamBlocked = true
			streamCancel()
			return false
		}
		fmt.Fprintf(os.Stderr, "[guardrail] STREAM-TRUNCATED %s: forwarded with an alert\n", logDisplayReason(tv.Reason))
		return true
	}
	secretBound := func(c bounded.Cap, why string) bool { return streamBound(c, why, true) }
	// runHeldBound decides the held bound behind an open token or digit run
	// once per call (rel-1-0-10:GAP-1767, LEAD ruling 2026-11-26 21:00Z): past
	// streamSecretMaxHeld the text read so far is checked and the unknown tier
	// of the pack decides, so a reply that keeps a run open at every piece end
	// (a numeric table, GAP-1265) gets the TRUNCATED verdict, never none.
	// release: the pieces from the first byte of the run are over the bound
	// themselves, so the run is given up and goes out once decided; otherwise
	// the pieces before it go out and the run stays held for its own check
	// (GAP-1306). A later pass of the same call is not decided again.
	runHeldHit := false
	runHeldBound := func(release bool) bool {
		if runHeldHit {
			// Not decided again, but a run given up still gets the full
			// check of the text read so far before it goes out, as at the
			// parent (CHK-RF-1478B N1).
			if accumulated.Len() > lastScanLen && !scanMid(true) {
				return false
			}
			if release {
				accumulated.ReleaseOpenSecret()
				secretOpen, secretKey = false, false
			}
			return true
		}
		runHeldHit = true
		return streamBound(bounded.Bytes, streamRunHeldWhy, release)
	}
	// pastRun: the held bound behind an open token or digit run was passed;
	// runFrom is the reply text offset of the run's first byte (GAP-1306);
	// pastParked: only reasoning runs parked by the switch to the answer
	// are open (GAP-2170), so the bound lets all go with no verdict, as rel
	// does (no GAP-1767 cut; a block-end or tool-switch park keeps it,
	// GAP-2218); pastParkedAny: every open run is parked (any park), so the
	// chunks before it go out with no verdict, as at the parent (GAP-2224).
	pastRun, pastParked, pastParkedAny, runFrom := false, false, false, -1
	// secretHeld reports that nothing may be sent now: the text ends inside
	// an open secret, or a bound on it blocked.
	secretHeld := func(held int) bool {
		pastRun, pastParked, pastParkedAny, runFrom = false, false, false, -1
		if !holding {
			return false
		}
		o := accumulated.OpenSecret()
		secretOpen, secretKey = o.open, o.pem
		switch {
		case !o.open:
			return false
		case o.overCap:
			return !secretBound(bounded.Bytes, fmt.Sprintf("a private-key block in a reply stream over %d bytes", streamSecretMaxPEM))
		case held > streamSecretMaxHeld && o.pem:
			return !secretBound(bounded.Bytes, fmt.Sprintf("over %d reply stream bytes held behind an open secret", streamSecretMaxHeld))
		case held > streamSecretMaxHeld:
			// Only a token or a digit run is open (GAP-1265): the bound
			// decides it once (runHeldBound, GAP-1767), then what is held
			// before the chunk with the run's first byte goes out once the
			// check has read it and the run stays held (GAP-1306). When the
			// chunks from the run's first byte are over the bound
			// themselves, the run goes out once decided.
			pastRun, pastParked, pastParkedAny, runFrom = true, o.answerParkedOnly, o.parkedOnly, accumulated.OpenRunFrom()
			return false
		}
		return true
	}
	// releaseHeld sends the held chunks after a check (full, or the one due
	// by age) has read their text and it ends inside no open secret; past
	// the held bound, the chunks before the open run (GAP-1306).
	releaseHeld := func(full bool) bool {
		if secretHeld(len(hold.buf)) {
			return !streamBlocked
		}
		cut := len(hold.buf)
		if pastRun {
			if k := hold.beforeRun(runFrom); runFrom >= 0 && len(hold.buf)-k <= streamSecretMaxHeld {
				if !pastParkedAny && !runHeldBound(false) {
					return false
				}
				cut = k
			} else if !pastParked && !runHeldBound(true) {
				return false
			}
		}
		if accumulated.Len() > lastScanLen && !scanMid(full) {
			return false
		}
		if b := hold.take(cut, time.Now()); len(b) > 0 {
			_, _ = w.Write(b)
			flusher.Flush()
		}
		return true
	}
	// sendInitial sends the initial buffer after a full check has read it:
	// at stream_buffer_bytes of text, or once the provider has sent nothing
	// for streamHoldMaxAge (GAP-0628); a stream that keeps coming waits for
	// stream_buffer_bytes, as before.
	sendInitial := func() {
		// Not while its text ends inside an open secret (GAP-0429).
		if secretHeld(bufferedBytes(initialChunkBuf)) {
			return
		}
		// Past the held bound, the chunks from the one with the open run's
		// first byte join the hold (GAP-1306); over the bound themselves,
		// the bound decides the run (GAP-1767).
		cut := len(initialChunkBuf)
		if pastRun {
			if k := heldBeforeRun(initialMarks, runFrom); runFrom >= 0 && bufferedBytes(initialChunkBuf[k:]) <= streamSecretMaxHeld {
				if !pastParkedAny && !runHeldBound(false) {
					return
				}
				cut = k
			} else if !pastParked && !runHeldBound(true) {
				return
			}
		}
		if accumulated.Len() > lastScanLen && !scanMid(true) {
			return
		}
		for _, buffered := range initialChunkBuf[:cut] {
			fmt.Fprintf(w, "data: %s\n\n", buffered)
		}
		flusher.Flush()
		for i, buffered := range initialChunkBuf[cut:] {
			hold.add([]byte("data: "+string(buffered)+"\n\n"), time.Now(), initialMarks[cut+i])
		}
		initialChunkBuf, initialMarks = nil, nil
		initialBufFlushed = true
	}

	handleChunk := func(chunk StreamChunk) {
		if streamBlocked {
			return
		}
		if streamResponseID == "" {
			streamResponseID = chunk.ID
		}
		if streamResponseModel == "" {
			streamResponseModel = chunk.Model
		}
		chunk.Model = aliasModel

		// Every choice is read, each in its own lane, and its tool calls are
		// held for the post-stream check (GAP-0370).
		hasToolCalls := false
		isToolCallFinish := false
		textBefore := accumulated.Len()
		for _, c := range chunk.Choices {
			if c.Delta != nil {
				accumulated.Add(answerPiece(c.Index, c.Delta.Content))
				if len(c.Delta.ToolCalls) > 0 {
					tcAcc.MergeChoice(c.Index, c.Delta.ToolCalls)
					hasToolCalls = true
				}
			}
			if c.FinishReason != nil && *c.FinishReason != "" {
				accumulated.Add(messageEndPiece(c.Index)) // GAP-2154
				streamFinishReasons = append(streamFinishReasons, *c.FinishReason)
				isToolCallFinish = isToolCallFinish || *c.FinishReason == "tool_calls"
			}
		}
		if accumulated.Len() > textBefore {
			textAt = time.Now()
		}

		if accumulated.Len()-lastFullScanLen >= midStreamScanInterval && accumulated.Len() > lastScanLen && mode == "action" {
			if !scanMid(true) {
				return
			}
		}

		data, _ := json.Marshal(chunk)

		if mode == "action" && (hasToolCalls || isToolCallFinish || len(bufferedTCChunks) > 0) {
			bufferedTCSize += len(data)
			if bufferedTCSize > maxBufferedTCBytes {
				fmt.Fprintf(os.Stderr, "[guardrail] STREAM-BLOCK buffered tool-call data exceeds %d bytes\n", maxBufferedTCBytes)
				streamBlocked = true
				streamCancel()
				return
			}
			bufferedTCChunks = append(bufferedTCChunks, data)
			return
		}

		if !initialBufFlushed {
			initialChunkBuf = append(initialChunkBuf, data)
			initialMarks = append(initialMarks, accumulated.Len())
			if accumulated.Len() >= streamBufSize {
				sendInitial()
			} else if secretOpen {
				// The text that ends an open secret gives the early release
				// (GAP-0628) its clock back (GAP-1265).
				o := accumulated.OpenSecret()
				secretOpen, secretKey = o.open, o.pem
			}
			return
		}

		if !holding {
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
			return
		}
		now := time.Now()
		hold.add([]byte("data: "+string(data)+"\n\n"), now, accumulated.Len())
		if full := len(hold.buf) >= streamHoldMaxBytes; accumulated.Len() == lastScanLen || full || hold.due(now) || secretOpen {
			releaseHeld(full)
		}
	}

	// The provider stream runs on its own goroutine so that a held chunk is
	// checked and sent on time while the upstream is quiet.
	var usage *ChatUsage
	var err error
	var streamPanic any
	chunks := make(chan StreamChunk)
	providerCtx := streamCtx
	if usageAnswer != nil {
		providerCtx = withUpstreamAnswered(streamCtx, answered)
	}
	go func() {
		defer close(chunks)
		defer func() { streamPanic = recover() }()
		usage, err = upstream.ChatCompletionStream(providerCtx, req, func(chunk StreamChunk) {
			answered(http.StatusOK)
			select {
			case chunks <- chunk:
			case <-streamCtx.Done():
			}
		})
	}()
	partialAge := p.streamHoldPartialAge()
	keepAfter := p.streamKeepAliveInterval()
	for open := true; open; {
		var deadline time.Time
		keepDue := false
		switch {
		case !holding || streamBlocked:
		case secretKey:
			// An open private-key block waits for more text at most
			// streamHoldMaxPartialAge (GAP-0429).
			deadline = textAt.Add(partialAge)
		case secretOpen && (len(hold.buf) > 0 || len(initialChunkBuf) > 0):
			// A token or a digit run has no clock: the next text or the end
			// of the stream decides it (GAP-1265). The client gets an SSE
			// comment line after streamKeepAliveAfter of no new text, and
			// every streamKeepAliveAfter after it (GAP-1307).
			deadline, keepDue = laterTime(textAt, keepAt).Add(keepAfter), true
		case len(hold.buf) > 0:
			deadline = hold.since.Add(streamHoldMaxAge)
		case earlyInitial && !initialBufFlushed && len(initialChunkBuf) > 0 && len(bufferedTCChunks) == 0 && accumulated.Len() > 0:
			deadline = lastChunkAt.Add(streamHoldMaxAge)
		}
		due := holdTimer.wait(deadline, time.Now())
		select {
		case chunk, ok := <-chunks:
			if !ok {
				open = false
				break
			}
			lastChunkAt = time.Now()
			handleChunk(chunk)
		case <-due:
			switch {
			case streamBlocked:
			case keepDue:
				_, _ = w.Write(sseKeepAlive)
				flusher.Flush()
				keepAt = time.Now()
			case secretKey:
				o := accumulated.OpenSecret()
				secretOpen, secretKey = o.open, o.pem
				if o.pem && !secretBound(bounded.Time,
					fmt.Sprintf("a private-key block in a reply stream unfinished, no new text for %s", partialAge)) {
					break
				}
				if initialBufFlushed {
					releaseHeld(false)
				} else if !secretOpen && len(initialChunkBuf) > 0 {
					// The initial buffer waited behind the key only.
					sendInitial()
				}
			case !initialBufFlushed:
				// Asked again: a reload may have made the final check
				// decide more (a judge strategy); then the buffer waits.
				if earlyInitial = p.initialEarlyRelease(); earlyInitial {
					sendInitial()
				}
			default:
				releaseHeld(false)
			}
		}
	}
	if streamPanic != nil {
		panic(streamPanic)
	}
	// An adapter that returned without an error, or with the provider's
	// usage, had the provider's answer even with no chunk (GAP-2233). With
	// the first chunk, this backs up adapters that do not call
	// markUpstreamAnswered.
	if err == nil || usage != nil {
		answered(http.StatusOK)
	}
	// Bifrost parsed the usage (it always asks for include_usage): hand it
	// to the usage record of this call.
	recordChatUsage(w, usage)
	upstreamDuration := time.Since(llmStartTime)
	// The rest of the initial buffer (short streams that completed before
	// reaching the buffer threshold) joins the hold after a guardrail check.
	if !initialBufFlushed && !streamBlocked && len(initialChunkBuf) > 0 {
		if accumulated.Len() > 0 && mode == "action" {
			checkContent := accumulated.CheckText()
			initVerdict := p.inspector.InspectMidStream(midCtx, "completion", checkContent,
				[]ChatMessage{{Role: "assistant", Content: checkContent}}, aliasModel, mode)
			p.resolveConfirm(r.Context(), r, initVerdict, "completion", aliasModel, mode)
			if initVerdict.Severity != "NONE" && initVerdict.Action == "block" {
				fmt.Fprintf(os.Stderr, "[guardrail] STREAM-PREBLOCK severity=%s %s\n",
					initVerdict.Severity, logDisplayReason(initVerdict.Reason))
				overlay := p.recordTelemetry(llmCtx, "completion", aliasModel, initVerdict, 0, mode, true)
				modelTrace.AddGuardrailOverlay(overlay)
				p.enqueueBlockNotification(r.Context(), initVerdict, "completion", aliasModel)
				streamBlocked = true
			}
		}
		if !streamBlocked {
			// That check read the whole text: the tail needs no other
			// mid-stream check (GAP-0625).
			lastScanLen, lastFullScanLen = accumulated.Len(), accumulated.Len()
			for i, buffered := range initialChunkBuf {
				hold.add([]byte("data: "+string(buffered)+"\n\n"), time.Now(), initialMarks[i])
			}
			initialBufFlushed = true
		}
	}

	// The tail gets the mid-stream check every chunk before it got, then the
	// final check.
	if holding && !streamBlocked && accumulated.Len() > lastScanLen {
		scanMid(true)
	}

	// Final post-stream inspection (apply_guardrail output), enforced in
	// action mode: a block withholds the chunks still held and ends the
	// stream as a mid-stream block does (GAP-0212).
	if !streamBlocked && accumulated.Len() > 0 {
		content := accumulated.String()
		t0 := time.Now()

		postCtx, postCancel := p.postCallContext(llmCtx)
		checkContent := accumulated.CheckText()
		respMessages := []ChatMessage{{Role: "assistant", Content: checkContent}}
		verdict := p.inspector.Inspect(postCtx, "completion", checkContent, respMessages, aliasModel, mode)
		postCancel()
		p.resolveConfirm(r.Context(), r, verdict, "completion", aliasModel, mode)
		elapsed := time.Since(t0)

		var tokIn, tokOut *int64
		if usage != nil {
			tokIn = &usage.PromptTokens
			tokOut = &usage.CompletionTokens
		}
		p.logPostCall(aliasModel, content, verdict, elapsed, &ChatUsage{
			PromptTokens: ptrOr(tokIn, 0), CompletionTokens: ptrOr(tokOut, 0),
		})
		enforced := holding && verdict.Action == "block"
		overlay := p.recordTelemetry(llmCtx, "completion", aliasModel, verdict, elapsed, mode, enforced)
		modelTrace.AddGuardrailOverlay(overlay)
		if enforced {
			fmt.Fprintf(os.Stderr, "[guardrail] STREAM-BLOCK severity=%s %s (final check, %d bytes held back)\n",
				verdict.Severity, logDisplayReason(verdict.Reason), len(hold.buf))
			p.enqueueBlockNotification(r.Context(), verdict, "completion", aliasModel)
			streamBlocked = true
		}
	}
	// A stream that ended inside an open private-key block never had the
	// block whole: TRUNCATED, the unknown tier decides (GAP-0429).
	if holding && !streamBlocked && accumulated.OpenSecret().pem {
		secretBound(bounded.Bytes, "a reply stream ended inside a private-key block")
	}
	if !streamBlocked {
		if b := hold.take(len(hold.buf), time.Now()); len(b) > 0 {
			_, _ = w.Write(b)
			flusher.Flush()
		}
	}
	streamFailed := err != nil && !streamBlocked
	streamFailureLifecycle := ""
	if streamFailed {
		failureOutcome, technicalFailure, lifecycleOutcome := proxyV8FailureClassification(err)
		setUsageEndErr(w, err)
		streamFailureLifecycle = lifecycleOutcome
		*traceResult = proxyV8TraceResult{
			Outcome: failureOutcome, ErrorType: "upstream_error",
			TechnicalFailure: technicalFailure, OutputText: accumulated.String(),
			ToolCalls:     append(json.RawMessage(nil), tcAcc.JSON()...),
			ResponseModel: streamResponseModel, ResponseID: streamResponseID,
			FinishReasons: append([]string(nil), streamFinishReasons...),
			Usage:         usage, ToolCallCount: countToolCalls(tcAcc.JSON()),
			UpstreamDuration: upstreamDuration, Streaming: true,
			Cancelled: errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded),
		}
		sseOutcome = lifecycleOutcome
		sseMetricOutcome = failureOutcome
		terminalCtx, terminalCancel := proxyV8TerminalTelemetryContext(llmCtx)
		emitGatewayError(terminalCtx, gatewaylog.SubsystemStream, gatewaylog.ErrCodeUpstreamError,
			fmt.Sprintf("upstream stream error: %v", err), err)
		recordGatewayErrorV8(
			terminalCtx, streamMetricRuntime, string(gatewaylog.SubsystemStream), string(gatewaylog.ErrCodeUpstreamError),
		)
		terminalCancel()
		fmt.Fprintf(os.Stderr, "[guardrail] stream error: %v\n", err)
	}

	if streamBlocked {
		*traceResult = proxyV8TraceResult{
			Outcome: observability.OutcomeBlocked, OutputText: accumulated.String(),
			ToolCalls:     tcAcc.JSON(),
			ResponseModel: streamResponseModel, ResponseID: streamResponseID,
			FinishReasons: append(append([]string(nil), streamFinishReasons...), "blocked"),
			Usage:         usage, UpstreamDuration: upstreamDuration, Streaming: true, Cancelled: true,
		}
		sseOutcome = "blocked"
		sseMetricOutcome = observability.OutcomeBlocked
		blockedMeta := proxyLLMEventMeta(p, r, req, providerName)
		blockedMeta.ResponseModel = streamResponseModel
		blockedMeta.PromptID = promptID
		blockedMeta.ResponseID = firstNonEmpty(streamResponseID, stableLLMEventID("response", blockedMeta.Source, blockedMeta.SessionID, blockedMeta.RequestID, req.Model, "blocked"))
		blockedMeta.ResponseIDReported = strings.TrimSpace(streamResponseID) != ""
		p.emitLLMResponseEventV8(llmCtx, blockedMeta, "", "", append(streamFinishReasons, "blocked"))
		// The gateway ended the provider's stream: without the provider's
		// final usage the call is of unknown cost (substrate-1:GAP-1119).
		usageStreamBlocked(w)
		msg := blockMessage(customBlockMsg, "completion", "content blocked mid-stream by guardrail")
		blockChunk := StreamChunk{
			ID: "chatcmpl-blocked", Object: "chat.completion.chunk",
			Created: time.Now().Unix(), Model: aliasModel,
			Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Content: "\n\n" + msg}}},
		}
		data, _ := json.Marshal(blockChunk)
		fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
		fmt.Fprintf(w, "data: [DONE]\n\n")
		flusher.Flush()
		return
	}

	// Final post-stream inspection: tool calls (fully reassembled).
	// Buffered tool-call chunks are released only if inspection passes.
	assembledTC := tcAcc.JSON()
	tcBlocked := false
	toolCallCount := countToolCalls(assembledTC)
	streamResponseMeta := proxyLLMEventMeta(p, r, req, providerName)
	streamResponseMeta.ResponseModel = streamResponseModel
	streamResponseMeta.PromptID = promptID
	streamResponseMeta.ResponseID = firstNonEmpty(streamResponseID, stableLLMEventID("response", streamResponseMeta.Source, streamResponseMeta.SessionID, streamResponseMeta.RequestID, req.Model))
	streamResponseMeta.ResponseIDReported = strings.TrimSpace(streamResponseID) != ""
	if len(assembledTC) > 0 {
		if verdict := p.inspectToolCalls(r.Context(), assembledTC); verdict != nil {
			overlay := p.recordTelemetry(llmCtx, "tool-call", aliasModel, verdict, 0, mode,
				verdict.Action == "block" && mode == "action")
			modelTrace.AddGuardrailOverlay(overlay)
			if verdict.Action == "block" && mode == "action" {
				tcBlocked = true
				msg := blockMessage(customBlockMsg, "completion",
					fmt.Sprintf("tool call blocked — %s", verdict.Reason))
				blockChunk := StreamChunk{
					ID: "chatcmpl-blocked", Object: "chat.completion.chunk",
					Created: time.Now().Unix(), Model: aliasModel,
					Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Content: "\n\n" + msg}}},
				}
				data, _ := json.Marshal(blockChunk)
				fmt.Fprintf(w, "data: %s\n\n", data)
				flusher.Flush()
			}
		}
		if !tcBlocked && !streamFailed {
			p.emitOpenAIToolCallEvents(llmCtx, streamResponseMeta, assembledTC)
		}
	}
	if tcBlocked {
		streamFinishReasons = append(streamFinishReasons, "blocked")
		p.emitLLMResponseEventV8(llmCtx, streamResponseMeta, "", "", streamFinishReasons)
	} else if streamFailed {
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, streamResponseModel,
			streamResponseID, streamFailureLifecycle, accumulated.String(), streamFinishReasons,
		)
	} else {
		p.emitLLMResponseEventV8(llmCtx, streamResponseMeta, accumulated.String(), accumulated.String(), streamFinishReasons)
	}
	if tcBlocked {
		*traceResult = proxyV8TraceResult{
			Outcome: observability.OutcomeBlocked, OutputText: accumulated.String(),
			ToolCalls:     append(json.RawMessage(nil), assembledTC...),
			ResponseModel: streamResponseModel, ResponseID: streamResponseID,
			FinishReasons: append([]string(nil), streamFinishReasons...), Usage: usage,
			ToolCallCount: toolCallCount, UpstreamDuration: upstreamDuration,
			Streaming: true,
		}
	} else if err == nil {
		*traceResult = proxyV8TraceResult{
			Outcome: observability.OutcomeCompleted, OutputText: accumulated.String(),
			ToolCalls:     append(json.RawMessage(nil), assembledTC...),
			ResponseModel: streamResponseModel, ResponseID: streamResponseID,
			FinishReasons: append([]string(nil), streamFinishReasons...), Usage: usage,
			ToolCallCount: toolCallCount, UpstreamDuration: upstreamDuration,
			Streaming: true,
		}
	}

	// Flush buffered tool-call chunks only when inspection passed.
	if !tcBlocked {
		for _, buf := range bufferedTCChunks {
			fmt.Fprintf(w, "data: %s\n\n", buf)
		}
		if len(bufferedTCChunks) > 0 {
			flusher.Flush()
		}
	}

	fmt.Fprintf(w, "data: [DONE]\n\n")
	flusher.Flush()
}

// ---------------------------------------------------------------------------
// Blocked response helpers
// ---------------------------------------------------------------------------

// enqueueBlockNotification pushes a SecurityNotification describing a
// guardrail block onto the shared NotificationQueue so that subsequent
// requests — from any session, via any provider surface — carry the
// enforcement context as a `system` message via FormatSystemMessage.
//
// Rationale: the synchronous block response we return to the client
// shows the `[DefenseClaw]` banner inline in the user's UI, but the
// *LLM* doesn't see that banner on the next turn except as whatever
// fragment the client chooses to replay in conversation history. By
// enqueueing a notification on every block site, the next proxy call
// prepends an authoritative `[DEFENSECLAW SECURITY ENFORCEMENT] …`
// block to the request so the model acknowledges the enforcement
// instead of silently retrying the refused request.
//
// Companion to blockMessage() — both should be called at every block
// site. No-op when notify is nil or verdict is nil so callers don't
// need a guard at each site.
func (p *GuardrailProxy) enqueueBlockNotification(ctx context.Context, verdict *ScanVerdict, direction, model string) {
	if verdict == nil {
		return
	}
	// SubjectType drives the "Skill"/"Plugin"/"MCP"/"Tool" label in
	// FormatSystemMessage. "prompt" / "completion" aren't one of the
	// recognized keys, so they fall through to the "Skill" label
	// which renders fine — but we also pass them so downstream sinks
	// can distinguish input-side vs. output-side blocks.
	subject := direction
	if subject != "prompt" && subject != "completion" {
		subject = "prompt"
	}
	findings := 0
	if verdict.Findings != nil {
		findings = len(verdict.Findings)
	}
	// Cloud-controlled per-inspection redaction (phase 1, all-sinks
	// scope): in managed_enterprise the inspect response's
	// is_redaction_enabled directive overrides local privacy config for
	// this verdict's reason. Outside managed_enterprise this resolves to
	// SinkPolicyDefault, so the existing ForSinkReason behavior is
	// preserved.
	policy := sinkPolicyFor(context.Background(), verdict.RedactionEnabled)
	if p.notify != nil {
		p.notify.Push(SecurityNotification{
			scope:       notificationScope(ctx),
			SubjectType: subject,
			// SkillName is rendered verbatim in the enforcement notice.
			// Use the model name so operators and the LLM both see which
			// target the block applied to; not sensitive and always
			// present at block time.
			SkillName: model,
			Severity:  verdict.Severity,
			Findings:  findings,
			Actions:   []string{"block"},
			// verdict.Reason is minted from user content in the regex
			// path and can carry literal secrets/PII. Scrub before the
			// text lands in a system message that gets shipped off-box to
			// the LLM provider — unless the cloud directive says raw.
			Reason: redaction.ReasonForSink(verdict.Reason, policy),
		})
	}
	// Also fire a user-session OS notification so the operator sees
	// the enforcement event without polling the audit log. The
	// dispatcher applies its own per-category gate, dedup window,
	// and rate limit before delivery.
	p.notifier.OnBlock(notifier.BlockEvent{
		Source:       notifier.SourceGuardrail,
		Target:       model,
		Reason:       redaction.ReasonForSink(verdict.Reason, policy),
		Severity:     verdict.Severity,
		Connector:    p.connectorName(),
		Event:        direction,
		EvaluationID: verdict.EvaluationID,
		RuleIDs:      verdict.RuleIDs,
	})
}

// enqueueWouldBlockNotification fires only the OS notifier toast for
// observe-mode verdicts that would have blocked under enforcement.
// It deliberately does NOT push to the LLM-facing NotificationQueue
// (that channel is reserved for *enforced* blocks; the LLM gets a
// "your last request was blocked" system message there) and it does
// NOT dispatch a webhook (the existing webhooks.Dispatch site is
// gated on verdict.Action == "block" and already covers the would-
// block-but-not-enforced case via the same branch).
func (p *GuardrailProxy) enqueueWouldBlockNotification(verdict *ScanVerdict, direction, model string) {
	if verdict == nil {
		return
	}
	policy := sinkPolicyFor(context.Background(), verdict.RedactionEnabled)
	p.notifier.OnWouldBlock(notifier.BlockEvent{
		Source:       notifier.SourceGuardrail,
		Target:       model,
		Reason:       redaction.ReasonForSink(verdict.Reason, policy),
		Severity:     verdict.Severity,
		Connector:    p.connectorName(),
		Event:        direction,
		EvaluationID: verdict.EvaluationID,
		RuleIDs:      verdict.RuleIDs,
	})
}

func (p *GuardrailProxy) writeBlockedResponse(w http.ResponseWriter, model, msg string) {
	finishReason := "content_filter"
	blocked := true
	resp := ChatResponse{
		ID:      "chatcmpl-blocked",
		Object:  "chat.completion",
		Created: time.Now().Unix(),
		Model:   model,
		Choices: []ChatChoice{{
			Index:        0,
			Message:      &ChatMessage{Role: "assistant", Content: msg},
			FinishReason: &finishReason,
		}},
		Usage:              &ChatUsage{},
		DefenseClawBlocked: &blocked,
		DefenseClawReason:  msg,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (p *GuardrailProxy) writeBlockedStream(w http.ResponseWriter, model, msg string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		p.writeBlockedResponse(w, model, msg)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)

	created := time.Now().Unix()
	id := "chatcmpl-blocked"
	blocked := true

	// Initial chunk with role.
	role := "assistant"
	chunk0 := StreamChunk{
		ID: id, Object: "chat.completion.chunk", Created: created, Model: model,
		Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Role: role}}},
	}
	data0, _ := json.Marshal(chunk0)
	fmt.Fprintf(w, "data: %s\n\n", data0)
	flusher.Flush()

	// Content chunk.
	chunk1 := StreamChunk{
		ID: id, Object: "chat.completion.chunk", Created: created, Model: model,
		Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Content: msg}}},
	}
	data1, _ := json.Marshal(chunk1)
	fmt.Fprintf(w, "data: %s\n\n", data1)
	flusher.Flush()

	// Final chunk with finish_reason and block metadata.
	fr := "content_filter"
	chunk2 := StreamChunk{
		ID: id, Object: "chat.completion.chunk", Created: created, Model: model,
		Choices:            []ChatChoice{{Index: 0, Delta: &ChatMessage{}, FinishReason: &fr}},
		DefenseClawBlocked: &blocked,
		DefenseClawReason:  msg,
	}
	data2, _ := json.Marshal(chunk2)
	fmt.Fprintf(w, "data: %s\n\n", data2)
	flusher.Flush()

	fmt.Fprintf(w, "data: [DONE]\n\n")
	flusher.Flush()
}

// writeBlockedPassthrough dispatches to the correct blocked-response writer
// based on provider, request path, and streaming flag. The response format
// must match the native API format of the original request so the caller
// can parse the blocked message instead of treating it as an error.
//
// Dispatch order:
//
//  1. Bedrock's native /model/ API is provider-specific (eventstream framing, SigV4
//     auth) and predates the FormatAdapter registry — it keeps its own
//     branch so #124's proxy_bedrock_block.go handler stays the single
//     source of truth for Bedrock wire formats.
//  2. The FormatAdapter registry is consulted next. An adapter that
//     claims the path owns the full block envelope (non-stream + stream)
//     and the provider hint is ignored — path-based routing is the more
//     reliable signal when the fetch interceptor sets X-DC-Target-URL but
//     leaves the provider hint unset.
//  3. Fallback is the OpenAI Chat Completions writer, which is what we
//     always returned before the registry existed. Adding new wire
//     formats should go through the registry, not through more branches
//     here.
func (p *GuardrailProxy) writeBlockedPassthrough(w http.ResponseWriter, path, provider, model string, stream bool, msg string) {
	if provider == "bedrock" && !bedrockOpenAICompatibleReply(path) {
		// Bedrock decides streaming vs non-streaming from the URL path
		// (/converse-stream vs /converse, /invoke-with-response-stream
		// vs /invoke) rather than a `stream: true` body field, so the
		// passthrough dispatcher re-derives it there. The AWS SDK on
		// the client side expects `application/vnd.amazon.eventstream`
		// binary framing for streaming endpoints and fails to parse
		// plain OpenAI-style SSE as produced by writeBlockedStream,
		// surfacing "Truncated event message received" to the caller.
		p.writeBlockedPassthroughBedrock(w, path, model, msg)
		return
	}
	if a := adapterFor(path, provider); a != nil {
		a.WriteBlockResponse(p, w, path, model, stream, msg)
		return
	}
	// Legacy fallback: any path the registry didn't claim lands on the
	// Chat Completions writer (preserves pre-v7 behavior for unknown
	// providers). New formats MUST be added as registry entries.
	if stream {
		p.writeBlockedStream(w, model, msg)
	} else {
		p.writeBlockedResponse(w, model, msg)
	}
}

// writeBlockedChatReply answers a chat-completions request with msg as the
// assistant turn, streamed when the client asked for a stream.
func (p *GuardrailProxy) writeBlockedChatReply(w http.ResponseWriter, model string, stream bool, msg string) {
	if stream {
		p.writeBlockedStream(w, model, msg)
		return
	}
	p.writeBlockedResponse(w, model, msg)
}

// writeBlockedResponseGemini returns a blocked response in Gemini
// generateContent API format (non-streaming).
func (p *GuardrailProxy) writeBlockedResponseGemini(w http.ResponseWriter, msg string) {
	resp := geminiBlockFrame(msg)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// geminiBlockFrame is the block as one Gemini candidates envelope: the whole
// non-stream reply, one frame of a stream, or the last frame of a stream
// the agent already got part of (GAP-1206).
func geminiBlockFrame(msg string) map[string]any {
	return map[string]any{
		"candidates": []map[string]any{{
			"content": map[string]any{
				"parts": []map[string]any{
					{"text": msg},
				},
				"role": "model",
			},
			"finishReason": "SAFETY",
			"index":        0,
		}},
		"defenseclaw_blocked": true,
		"defenseclaw_reason":  msg,
	}
}

// writeBlockedStreamGemini returns a blocked response as a Gemini
// streamGenerateContent SSE stream. The Google GenAI client library
// (both JS and Python) parses `data:` frames whose payload is the same
// `candidates[]` envelope returned by the non-stream variant. Gemini's
// own server emits one frame per chunk followed by a sentinel; since
// we're returning a single short block message, we emit exactly one
// frame with finishReason=SAFETY and let the client close the stream.
//
// When w doesn't support http.Flusher (recorder-based tests) we fall
// back to the non-stream response so clients still see the block
// banner rather than an EOF halfway through the stream.
func (p *GuardrailProxy) writeBlockedStreamGemini(w http.ResponseWriter, msg string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		p.writeBlockedResponseGemini(w, msg)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)

	data, _ := json.Marshal(geminiBlockFrame(msg))
	fmt.Fprintf(w, "data: %s\n\n", data)
	flusher.Flush()
}

// writeBlockedResponseOpenAIResponses returns a blocked response in OpenAI
// Responses API format (non-streaming).
//
// Design note: we deliberately emit `status: "completed"` (not "incomplete"
// with `incomplete_details.reason = "content_filter"`) because changing it
// risks openai-codex CLI, ChatGPT, and other Responses API clients silently
// discarding the `output[]` array — which would hide the `[DefenseClaw]`
// banner the user needs to see. DefenseClaw-aware clients should instead
// detect blocks via the `X-DefenseClaw-Blocked` header and the
// `defenseclaw_blocked` / `defenseclaw_reason` payload fields.
func (p *GuardrailProxy) writeBlockedResponseOpenAIResponses(w http.ResponseWriter, model, msg string) {
	resp := map[string]interface{}{
		"id":         "resp_blocked",
		"object":     "response",
		"created_at": time.Now().Unix(),
		"model":      model,
		"status":     "completed",
		"output": []map[string]interface{}{{
			"type":   "message",
			"id":     "msg_blocked",
			"role":   "assistant",
			"status": "completed",
			"content": []map[string]interface{}{{
				"type":        "output_text",
				"text":        msg,
				"annotations": []interface{}{},
			}},
		}},
		"usage": map[string]int{
			"input_tokens":  0,
			"output_tokens": 1,
			"total_tokens":  1,
		},
		"defenseclaw_blocked": true,
		"defenseclaw_reason":  msg,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// writeBlockedStreamOpenAIResponses returns a blocked response as an OpenAI
// Responses API server-sent event stream.
func (p *GuardrailProxy) writeBlockedStreamOpenAIResponses(w http.ResponseWriter, model, msg string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		p.writeBlockedResponseOpenAIResponses(w, model, msg)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)

	writeSSE := func(eventType string, data interface{}) {
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, raw)
		flusher.Flush()
	}

	respID := "resp_blocked"
	// IMPORTANT: the OpenAI Responses API (and the ChatGPT /backend-api
	// Codex backend that ride on it) strictly validate item IDs in the
	// conversation input array — assistant `message` items must have
	// IDs starting with `msg`. Before this fix the stream emitted
	// `item_blocked`, which the client happily persisted into its
	// local history; on the *next* turn the Responses API rejected the
	// whole conversation with `Invalid 'input[N].id': 'item_blocked'.
	// Expected an ID that begins with 'msg'.`, wedging the TUI after
	// any DefenseClaw block.
	//
	// Non-streaming siblings (writeBlockedResponseOpenAIResponses,
	// writeBlockedResponseAnthropic) already use a `msg_*` prefix —
	// keep the streaming path consistent with both the spec and the
	// rest of the block surface.
	itemID := "msg_blocked"

	writeSSE("response.created", map[string]interface{}{
		"type": "response.created",
		"response": map[string]interface{}{
			"id": respID, "object": "response", "model": model,
			"status": "in_progress", "output": []interface{}{},
		},
	})
	writeSSE("response.output_item.added", map[string]interface{}{
		"type":         "response.output_item.added",
		"response_id":  respID,
		"output_index": 0,
		"item": map[string]interface{}{
			"id": itemID, "type": "message", "role": "assistant",
			"status": "in_progress", "content": []interface{}{},
		},
	})
	writeSSE("response.content_part.added", map[string]interface{}{
		"type":          "response.content_part.added",
		"response_id":   respID,
		"item_id":       itemID,
		"output_index":  0,
		"content_index": 0,
		"part":          map[string]string{"type": "output_text", "text": ""},
	})
	writeSSE("response.output_text.delta", map[string]interface{}{
		"type":          "response.output_text.delta",
		"response_id":   respID,
		"item_id":       itemID,
		"output_index":  0,
		"content_index": 0,
		"delta":         msg,
	})
	writeSSE("response.output_text.done", map[string]interface{}{
		"type":          "response.output_text.done",
		"response_id":   respID,
		"item_id":       itemID,
		"output_index":  0,
		"content_index": 0,
		"text":          msg,
	})
	writeSSE("response.content_part.done", map[string]interface{}{
		"type":          "response.content_part.done",
		"response_id":   respID,
		"item_id":       itemID,
		"output_index":  0,
		"content_index": 0,
		"part": map[string]interface{}{
			"type": "output_text", "text": msg, "annotations": []interface{}{},
		},
	})
	writeSSE("response.output_item.done", map[string]interface{}{
		"type":         "response.output_item.done",
		"response_id":  respID,
		"output_index": 0,
		"item": map[string]interface{}{
			"id": itemID, "type": "message", "role": "assistant", "status": "completed",
			"content": []map[string]interface{}{{"type": "output_text", "text": msg, "annotations": []interface{}{}}},
		},
	})
	outputItem := map[string]interface{}{
		"id": itemID, "type": "message", "role": "assistant", "status": "completed",
		"content": []map[string]interface{}{{"type": "output_text", "text": msg, "annotations": []interface{}{}}},
	}
	writeSSE("response.completed", map[string]interface{}{
		"type": "response.completed",
		"response": map[string]interface{}{
			"id": respID, "object": "response", "model": model, "status": "completed",
			"output": []interface{}{outputItem},
			"usage":  map[string]int{"input_tokens": 0, "output_tokens": 1, "total_tokens": 1},
		},
	})
}

// writeBlockedResponseAnthropic returns a blocked response in Anthropic
// Messages API format (non-streaming).
//
// Design note: we deliberately emit `stop_reason: "end_turn"` rather than
// `"refusal"` for the same reason as writeBlockedResponseOpenAIResponses —
// some Anthropic SDKs / agent stacks treat `refusal` as "no content" and
// suppress the message body, which would hide the `[DefenseClaw]` banner.
// DefenseClaw-aware clients should detect blocks via the
// `X-DefenseClaw-Blocked` header and `defenseclaw_blocked` payload field.
func (p *GuardrailProxy) writeBlockedResponseAnthropic(w http.ResponseWriter, model, msg string) {
	resp := map[string]interface{}{
		"id":          "msg_blocked",
		"type":        "message",
		"role":        "assistant",
		"model":       model,
		"stop_reason": "end_turn",
		"content": []map[string]interface{}{
			{"type": "text", "text": msg},
		},
		"usage":               map[string]int{"input_tokens": 0, "output_tokens": 1},
		"defenseclaw_blocked": true,
		"defenseclaw_reason":  msg,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// writeBlockedStreamAnthropic returns a blocked response as an Anthropic
// Messages API SSE stream so the client receives a valid streaming response.
func (p *GuardrailProxy) writeBlockedStreamAnthropic(w http.ResponseWriter, model, msg string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		p.writeBlockedResponseAnthropic(w, model, msg)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	w.WriteHeader(http.StatusOK)

	writeAnthropicSSE := func(eventType string, data interface{}) {
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventType, raw)
		flusher.Flush()
	}

	writeAnthropicSSE("message_start", map[string]interface{}{
		"type": "message_start",
		"message": map[string]interface{}{
			"id":      "msg_blocked",
			"type":    "message",
			"role":    "assistant",
			"model":   model,
			"content": []interface{}{},
			"usage":   map[string]int{"input_tokens": 0},
		},
	})
	writeAnthropicSSE("content_block_start", map[string]interface{}{
		"type":  "content_block_start",
		"index": 0,
		"content_block": map[string]string{
			"type": "text",
			"text": "",
		},
	})
	writeAnthropicSSE("ping", map[string]string{"type": "ping"})
	writeAnthropicSSE("content_block_delta", map[string]interface{}{
		"type":  "content_block_delta",
		"index": 0,
		"delta": map[string]string{
			"type": "text_delta",
			"text": msg,
		},
	})
	writeAnthropicSSE("content_block_stop", map[string]interface{}{
		"type":  "content_block_stop",
		"index": 0,
	})
	writeAnthropicSSE("message_delta", map[string]interface{}{
		"type": "message_delta",
		"delta": map[string]interface{}{
			"stop_reason":   "end_turn",
			"stop_sequence": nil,
		},
		"usage": map[string]int{"output_tokens": 1},
	})
	writeAnthropicSSE("message_stop", map[string]string{"type": "message_stop"})
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------
//
// Security boundary — the guardrail proxy forwards real LLM provider API keys
// (received via X-AI-Auth from the fetch interceptor) to upstream providers.
// This means any process that can reach the proxy can use those keys.
//
// Threat model:
//   - The proxy binds to 127.0.0.1 only, so remote hosts cannot connect.
//   - On loopback, ANY local process could reach this port.
//   - If gatewayToken is configured (DEFENSECLAW_GATEWAY_TOKEN), we require it on
//     ALL connections — including loopback — so that a rogue local process
//     cannot use the proxy as an open relay to LLM providers.
//   - If gatewayToken is NOT configured (legacy / first-run), loopback is
//     trusted unconditionally to avoid breaking existing setups. A warning is
//     logged at startup (see NewGuardrailProxy).
//   - For non-loopback (sandbox / bridge deployments), authentication is always
//     required via X-DC-Auth.

// authenticateRequest returns r with its verified subject bound when the
// caller proved an owner credential (presentsOwnerCredential).
func (p *GuardrailProxy) authenticateRequest(r *http.Request) (*http.Request, bool) {
	// An Agent Substrate actor verified by the actor listener (its JWT and
	// live UID): only that listener can put one on a context. It is the
	// caller; no gateway or provider credential is involved.
	if isSubstrateActorRequest(r.Context()) {
		return r, true
	}
	if !p.credentialsAccepted(r) {
		return r, false
	}
	if p.kernelPeer != nil {
		// Managed with routing on: the account the kernel names for the
		// loopback connection, when DefenseClaw protects it for this
		// connector, is the subject (profile overlay, routing caller);
		// anyone else keeps the base-only answer below.
		if subject, ok := p.kernelPeer(r, p.connectorName()); ok {
			return r.WithContext(attachVerifiedSubject(r.Context(), p.observabilityV8Emitter(), subject,
				sanitizeLLMEventUser(userScopedIdentityName(subject)), subjectSourceKernelPeer)), true
		}
	}
	if p.presentsOwnerCredential(r) {
		// The correlation middleware took the user from the loopback
		// X-DefenseClaw-User-* headers; the gateway's own account replaces
		// that claim, as on the hook and ACP routes.
		r = r.WithContext(attachProcessOwner(r.Context(), p.observabilityV8Emitter()))
	}
	return r, true
}

// dropProxyUserClaims prevents proxy user headers from becoming correlation
// identity. Generic X-User-* headers remain on the request for the configured
// custom-header forwarding path; DefenseClaw headers are internal-only.
type proxyUserClaimsIgnoredKey struct{}

func dropProxyUserClaims(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if identityFactsEnabled.Load() {
			r.Header.Del(llmEventUserIDHeader)
			r.Header.Del(llmEventUserNameHeader)
			r = r.WithContext(context.WithValue(r.Context(), proxyUserClaimsIgnoredKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

// presentsOwnerCredential reports whether r carries a credential only the
// gateway's account can read: the gateway token. Connectors also admit
// loopback callers without one
// (legacy hook installs) or with a provider key, which prove nothing about
// who sent the request.
func (p *GuardrailProxy) presentsOwnerCredential(r *http.Request) bool {
	// The OpenClaw plugin credential lives in the data folder of this
	// account, so it proves the gateway account in the same-user layout. In
	// the separate-user layout another account holds it and it proves
	// nothing about who sent the request.
	if p.openClawPluginCredentialIsOwner(r) {
		return true
	}
	for _, presented := range []string{
		strings.TrimPrefix(r.Header.Get("X-DC-Auth"), "Bearer "),
		connector.ExtractBearerKey(r.Header.Get("Authorization")),
	} {
		if presented != "" && p.gatewayToken != "" && constantTimeStringMatch(presented, p.gatewayToken) {
			return true
		}
	}
	return false
}

func (p *GuardrailProxy) credentialsAccepted(r *http.Request) bool {
	// Test-only fast path: legacy proxy_test.go fixtures construct
	// a GuardrailProxy directly without the NewGuardrailProxy boot
	// path that synthesizes the gateway token. The bypass is set
	// only by newTestProxy in this package.
	if p.skipAuthForTest {
		return true
	}
	// Delegate to the connector when available — each connector knows its
	// own auth scheme (tokens, loopback trust, etc.).
	if p.connector != nil {
		if p.connector.Authenticate(r) {
			return true
		}
		reason := "invalid_token"
		if strings.TrimSpace(r.Header.Get("X-DC-Auth")) == "" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			reason = "missing_token"
		}
		p.emitProxyAuthFailure(r, reason)
		return false
	}

	// Fallback: built-in auth for when no connector is wired (tests, legacy).
	if dcAuth := r.Header.Get("X-DC-Auth"); dcAuth != "" {
		token := strings.TrimPrefix(dcAuth, "Bearer ")
		if p.gatewayToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(p.gatewayToken)) == 1 {
			return true
		}
	}

	// Plan B2 / S0.2: no longer fall through to loopback-trust when the
	// gateway token is empty. EnsureGatewayToken synthesizes one at boot
	// if the operator hasn't supplied one, so this case is unreachable
	// in production. If we somehow got here with an empty token, the
	// safe behavior is fail-closed: a misconfigured proxy should refuse
	// traffic, not silently accept it.
	if p.gatewayToken == "" {
		p.emitProxyAuthFailure(r, "no_token_configured")
		return false
	}

	reason := "invalid_token"
	if strings.TrimSpace(r.Header.Get("X-DC-Auth")) == "" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		reason = "missing_token"
	}
	p.emitProxyAuthFailure(r, reason)
	return false
}

func (p *GuardrailProxy) emitProxyAuthFailure(r *http.Request, metricReason string) {
	if p == nil || r == nil {
		return
	}
	// The proxy is a protected gateway boundary, so it uses the same mandatory
	// compliance family as the sidecar API. The fixed route label keeps raw paths
	// and client-controlled values out of metric cardinality. Target v8 startup
	// guarantees this capability; a missing/detached runtime or failed canonical
	// emission must never revive the legacy gateway log or Provider counter.
	emitProtectedBoundaryAuthenticationFailureV8(
		r.Context(),
		p.observabilityV8Emitter(),
		observability.SourceGateway,
		proxyAuthenticationLogV8Producer,
		proxyAuthenticationMetricV8Producer,
		"guardrail-proxy",
		metricReason,
		apiAuthenticationFailureFacts{},
	)
}

// switchConnectorLocked tears down the current connector and sets up the
// new one. Must be called with rtMu held.
func (p *GuardrailProxy) switchConnectorLocked(newName string) {
	if p.registry == nil {
		return
	}
	if p.connector != nil && p.connector.Name() == newName {
		return
	}
	newConn, ok := p.registry.Get(newName)
	if !ok {
		fmt.Fprintf(os.Stderr, "[guardrail] runtime connector switch: %q not in registry — ignoring\n", newName)
		return
	}
	warning, supportErr := connector.CheckPlatformSupportOnHost(newName)
	if supportErr != nil {
		fmt.Fprintf(
			os.Stderr,
			"[guardrail] runtime connector switch: %s\n",
			strings.TrimPrefix(supportErr.Error(), "connector "),
		)
		return
	}
	if warning != "" {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: %s\n", warning)
	}

	ctx := context.Background()
	oldConn := p.connector

	newConn.SetCredentials(p.gatewayToken)

	// Pause self-heal across the swap. Teardown below strips the outgoing
	// connector's hook entries, which must NOT be auto-restored; without
	// this the guard (still pointed at oldConn until Repoint) could race the
	// teardown and re-install hooks for a connector we just deactivated.
	// Repoint at the end re-targets the guard at newConn.
	if p.hookGuard != nil {
		p.hookGuard.SuppressHealing(hookGuardSwitchSuppressWindow)
	}

	if oldConn != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] runtime connector switch: tearing down %s\n", oldConn.Name())
		if err := oldConn.Teardown(ctx, p.setupOpts); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] teardown %s: %v\n", oldConn.Name(), err)
		}
		if err := oldConn.VerifyClean(p.setupOpts); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: %s teardown left stale state: %v\n", oldConn.Name(), err)
		}
	}

	fmt.Fprintf(os.Stderr, "[guardrail] runtime connector switch: setting up %s\n", newName)
	if err := connector.SetupRecordingCreatedDirs(ctx, newConn, p.setupOpts); err != nil {
		oldName := "<none>"
		if oldConn != nil {
			oldName = oldConn.Name()
		}
		fmt.Fprintf(os.Stderr, "[guardrail] setup %s failed: %v — rolling back to %s\n", newName, err, oldName)
		if oldConn != nil {
			if reErr := oldConn.Setup(ctx, p.setupOpts); reErr != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] rollback setup %s also failed: %v\n", oldConn.Name(), reErr)
			}
		}
		return
	}

	p.connector = newConn
	if err := connector.SaveActiveConnector(p.setupOpts.DataDir, newName); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] save active connector state: %v\n", err)
	}

	// Follow the active connector so self-heal watches the new
	// connector's config file rather than the torn-down one's.
	if p.hookGuard != nil {
		p.hookGuard.Repoint(newConn, p.setupOpts)
	}

	if p.health != nil {
		p.health.SetConnector(newConn.Name(), newConn.ToolInspectionMode(), newConn.SubprocessPolicy())
	}
	fmt.Fprintf(os.Stderr, "[guardrail] runtime connector switch complete: %s (%s)\n", newConn.Name(), newConn.Description())
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

func logRequestBodyMetadata(body []byte) {
	fmt.Fprintf(os.Stderr, "[guardrail] raw body: %d bytes (content omitted)\n", len(body))
}

func (p *GuardrailProxy) logPreCall(model string, messages []ChatMessage, verdict *ScanVerdict, elapsed time.Duration) {
	ts := time.Now().UTC().Format("15:04:05")
	severity := verdict.Severity
	action := verdict.Action

	fmt.Fprintf(os.Stderr, "\n\033[1m\033[94m%s\033[0m\n", strings.Repeat("─", 60))
	fmt.Fprintf(os.Stderr, "\033[94m[%s]\033[0m \033[1mPRE-CALL\033[0m  model=%s  messages=%d  \033[2m%.0fms\033[0m\n",
		ts, model, len(messages), float64(elapsed.Milliseconds()))

	for i, msg := range messages {
		// Keep role and length for diagnostics without persisting a
		// transcript in gateway.log (or any collector fed from stderr).
		// Content remains omitted even when diagnostic reveal is enabled.
		//
		// TODO(v8-logging-refactor): Preserve the former bounded preview for
		// consideration when v8 separates local debugging from shipped logs.
		// preview := truncateLog(redaction.MessageContent(msg.Content), 500)
		// fmt.Fprintf(os.Stderr, "  \033[2m[%d]\033[0m %s (%d chars): %s\n", i, msg.Role, len(msg.Content), preview)
		fmt.Fprintf(os.Stderr, "  \033[2m[%d]\033[0m %s (%d chars; content omitted)\n", i, msg.Role, len(msg.Content))
	}

	logVerdict(severity, action, verdict, elapsed)
	fmt.Fprintf(os.Stderr, "\033[94m%s\033[0m\n", strings.Repeat("─", 60))
}

func (p *GuardrailProxy) logPostCall(model, content string, verdict *ScanVerdict, elapsed time.Duration, usage *ChatUsage) {
	ts := time.Now().UTC().Format("15:04:05")
	severity := verdict.Severity
	action := verdict.Action

	fmt.Fprintf(os.Stderr, "\n\033[1m\033[92m%s\033[0m\n", strings.Repeat("─", 60))

	tokStr := ""
	if usage != nil {
		tokStr = fmt.Sprintf("  in=%d out=%d", usage.PromptTokens, usage.CompletionTokens)
	}
	fmt.Fprintf(os.Stderr, "\033[92m[%s]\033[0m \033[1mPOST-CALL\033[0m  model=%s%s  \033[2m%.0fms\033[0m\n",
		ts, model, tokStr, float64(elapsed.Milliseconds()))
	// Responses can echo prompts or author new sensitive content. Retain
	// only the size so pretty logs remain useful without becoming a
	// transcript store. Diagnostic reveal does not override this rule.
	//
	// TODO(v8-logging-refactor): Preserve the former bounded preview for
	// consideration when v8 separates local debugging from shipped logs.
	// preview := truncateLog(redaction.MessageContent(content), 800)
	// fmt.Fprintf(os.Stderr, "  response (%d chars): %s\n", len(content), preview)
	fmt.Fprintf(os.Stderr, "  response (%d chars; content omitted)\n", len(content))

	logVerdict(severity, action, verdict, elapsed)
	fmt.Fprintf(os.Stderr, "\033[92m%s\033[0m\n", strings.Repeat("─", 60))
}

func logVerdict(severity, action string, verdict *ScanVerdict, elapsed time.Duration) {
	scannerStr := ""
	if verdict.Scanner != "" {
		scannerStr = "  scanner=" + verdict.Scanner
	}
	if severity == "NONE" {
		fmt.Fprintf(os.Stderr, "  verdict: \033[92m%s\033[0m%s\n", severity, scannerStr)
	} else {
		// verdict.Reason and verdict.Findings originate from
		// scanners that may include the matched literal
		// ("detected SSN 123-45-6789", "ghp_abc..."). Run both
		// through redaction.Reason so rule-IDs pass verbatim
		// but raw literals are masked unless Reveal is set.
		fmt.Fprintf(os.Stderr, "  verdict: \033[91m%s\033[0m  action=%s%s  %s\n",
			severity, action, scannerStr, logDisplayReason(verdict.Reason))
		if len(verdict.Findings) > 0 {
			scrubbed := make([]string, len(verdict.Findings))
			for i, f := range verdict.Findings {
				scrubbed[i] = logDisplayReason(f)
			}
			fmt.Fprintf(os.Stderr, "  findings: %s\n", strings.Join(scrubbed, ", "))
		}
		if len(verdict.ScannerSources) > 0 {
			// ScannerSources is a fixed enum
			// (local-pattern, cisco-ai-defense, judge-gpt4,
			// etc.) — authored metadata only, never PII.
			fmt.Fprintf(os.Stderr, "  sources: %s\n", strings.Join(verdict.ScannerSources, ", "))
		}
	}
}

// llmSystemAndProvider derives gen_ai.system and provider name from the model string.
// Reuses the router's inferSystem for consistency.
func (p *GuardrailProxy) llmSystemAndProvider(model string) (system, provider string) {
	parts := strings.SplitN(model, "/", 2)
	if len(parts) == 2 {
		provider = parts[0]
	}
	system = inferSystem(provider, model)
	if provider == "" {
		provider = system
	}
	return system, provider
}

// redactAuthValue masks an Authorization or api-key header value for safe
// logging. Shows only the prefix (e.g. "Bearer") and the last 4 chars of
// the credential, or "[empty]" / "[set]" for short values.
func redactAuthValue(val string) string {
	if val == "" {
		return "[empty]"
	}
	parts := strings.SplitN(val, " ", 2)
	if len(parts) == 2 {
		scheme := parts[0]
		cred := parts[1]
		if len(cred) > 8 {
			return scheme + " ****" + cred[len(cred)-4:]
		}
		return scheme + " [set]"
	}
	if len(val) > 8 {
		return "****" + val[len(val)-4:]
	}
	return "[set]"
}

// scrubURLSecrets returns a URL safe for diagnostics. It never changes the URL
// used for the upstream request.
func scrubURLSecrets(raw string) string {
	return netguard.ScrubURLString(raw)
}

// isOllamaLoopback returns true when targetURL points at a loopback
// address (localhost, 127.0.0.1, ::1) on one of the Ollama ports
// listed in providers.json.  The guardrailPort is excluded so the
// proxy never forwards to itself.
func isOllamaLoopback(targetURL string, guardrailPort int) bool {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	ensureProviderRegistry()
	providerRegistryMu.RLock()
	ports := ollamaPorts
	providerRegistryMu.RUnlock()
	if len(ports) == 0 {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	portStr := u.Port()
	if portStr == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	if port == guardrailPort {
		return false
	}
	for _, op := range ports {
		if port == op {
			return true
		}
	}
	return false
}

// isKnownProviderDomain returns true when the hostname of targetURL
// matches a domain from the embedded providers.json list or is an
// Ollama loopback address.  Only the parsed hostname is checked —
// query strings and path components are ignored to prevent bypass via
// crafted URLs like https://evil.com/?foo=api.openai.com.
func isKnownProviderDomain(targetURL string) bool {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	ensureProviderRegistry()
	providerRegistryMu.RLock()
	domains := providerDomains
	providerRegistryMu.RUnlock()
	for _, pd := range domains {
		if matchProviderDomain(host, u.Path, pd.domain) {
			return true
		}
	}
	return isOllamaLoopback(targetURL, 0)
}

// matchProviderDomain performs safe domain matching:
//   - Domains containing "*" wildcard a single DNS label
//     (e.g. "bedrock-runtime.*.amazonaws.com" matches
//     "bedrock-runtime.us-east-1.amazonaws.com" but rejects
//     "bedrock-runtime.attacker.example").
//   - Domains containing "/" match hostname+path prefix.
//   - All others require exact hostname or subdomain match.
//
// Avarice F-1185: pre-fix the "ends-with-dot" form was treated as a
// raw hostname prefix, so "bedrock-runtime." matched any host that
// began with that string — e.g. "bedrock-runtime.attacker.example".
// An attacker-chosen X-DC-Target-URL could be admitted as a known
// provider, bypass the unknown-domain / private-host checks, and
// receive the upstream Authorization header. The new wildcard form
// pins the trailing TLD, which is what the original Bedrock entry
// always meant.
func matchProviderDomain(host, urlPath, domain string) bool {
	d := strings.ToLower(domain)
	// Reject the legacy bare-prefix form ("bedrock-runtime.") so an
	// older operator-supplied providers.json that still uses it
	// can never be silently honoured: callers must migrate to the
	// wildcard form ("bedrock-runtime.*.amazonaws.com").
	if strings.HasSuffix(d, ".") && !strings.Contains(d, "*") {
		return false
	}
	if strings.Contains(d, "*") {
		return matchWildcardDomain(host, d)
	}
	if strings.Contains(d, "/") {
		parts := strings.SplitN(d, "/", 2)
		domainPart, pathPart := parts[0], "/"+parts[1]
		if host != domainPart && !strings.HasSuffix(host, "."+domainPart) {
			return false
		}
		return strings.HasPrefix(urlPath, pathPart)
	}
	return host == d || strings.HasSuffix(host, "."+d)
}

// matchWildcardDomain compares a hostname against a domain containing
// one or more "*" wildcards. Each "*" matches exactly one DNS label
// (no embedded dot, non-empty). Pattern and host are dot-split and
// compared label-for-label so a wildcard cannot smuggle a malicious
// suffix into the trailing components.
func matchWildcardDomain(host, pattern string) bool {
	hostLabels := strings.Split(host, ".")
	patternLabels := strings.Split(pattern, ".")
	if len(hostLabels) != len(patternLabels) {
		return false
	}
	for i := range patternLabels {
		if patternLabels[i] == "*" {
			if hostLabels[i] == "" {
				return false
			}
			continue
		}
		if hostLabels[i] != patternLabels[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------

func (p *GuardrailProxy) recordTelemetry(
	ctx context.Context,
	direction string,
	model string,
	verdict *ScanVerdict,
	elapsed time.Duration,
	mode string,
	enforced bool,
) proxyGuardrailV8Overlay {
	if p == nil || ctx == nil || verdict == nil {
		return proxyGuardrailV8Overlay{}
	}
	// Carry the managed Cisco AI Defense per-inspection directive into every
	// canonical v8 producer invoked below. The runtime remains the sole owner
	// of routing and route-specific redaction; this context value only conveys
	// the cloud decision associated with this exact inspection.
	ctx = withRedactionDecision(ctx, verdict.RedactionEnabled)
	signalCtx := ctx
	if verdict.TraceContext.IsValid() {
		signalCtx = trace.ContextWithSpanContext(ctx, verdict.TraceContext)
	}
	requestID := RequestIDFromContext(signalCtx)
	elapsedMs := float64(elapsed) / float64(time.Millisecond)

	details := fmt.Sprintf("direction=%s action=%s severity=%s findings=%d elapsed_ms=%.1f",
		direction, verdict.Action, verdict.Severity, len(verdict.Findings), elapsedMs)
	if verdict.Reason != "" {
		reason := verdict.Reason
		if len(reason) > 120 {
			reason = reason[:120]
		}
		details += fmt.Sprintf(" reason=%s", reason)
	}

	// Emit canonical finding IDs for cross-scanner correlation. The scanner
	// (local-pattern / CiscoAID / judge) produces raw finding strings; the
	// normalizer maps them to a stable ID scheme so downstream tooling can
	// match findings across scanners without parsing scanner-specific formats.
	if nfs := NormalizeScanVerdict(verdict); len(nfs) > 0 {
		ids := make([]string, 0, len(nfs))
		seen := make(map[string]bool, len(nfs))
		for _, nf := range nfs {
			if seen[nf.CanonicalID] {
				continue
			}
			seen[nf.CanonicalID] = true
			ids = append(ids, nf.CanonicalID)
			if len(ids) >= 8 {
				break
			}
		}
		details += fmt.Sprintf(" canonical=%s", strings.Join(ids, ","))
	}

	// Fan the verdict's findings through the unified scanner
	// emission pipeline so per-rule detections from the guardrail
	// proxy land on every observability surface (scan_findings DB
	// rows, EventScan + EventScanFinding JSONL lines,
	// defenseclaw_scan_findings_by_rule_total, sliding-window
	// correlator). The resulting evaluation_id + top rule_ids are
	// stamped onto the verdict so downstream notifier / webhook /
	// block-notification paths can carry them too. The emission is
	// skipped only when an upstream caller (inspectToolCalls) already emitted
	// the findings. A generated inspector trace mints its evaluation/scan IDs
	// before this point so the trace and durable rows can share them; ID
	// presence alone therefore cannot be used as an emission sentinel.
	if verdict.EvaluationID == "" {
		// Every evaluation, including a clean evaluation with no findings, owns
		// a join key. Finding emission receives this same key when detections
		// exist; telemetry failures never force the decision log to invent a
		// second identity.
		verdict.EvaluationID = observability.NewTimeOrderedID()
	}
	if len(verdict.Findings) > 0 && !verdict.FindingsEmitted {
		eval := p.emitGuardrailScanVerdictFindings(
			signalCtx,
			recordTelemetryScannerEnum(direction, verdict, elapsed),
			recordTelemetryTarget(direction, model),
			recordTelemetryTargetType(direction),
			verdict,
			elapsed,
			"emit_proxy_findings",
		)
		if eval.EvaluationID != "" {
			verdict.EvaluationID = eval.EvaluationID
		}
		if eval.ScanID != "" {
			verdict.ScanID = eval.ScanID
		}
		if len(eval.RuleIDs) > 0 {
			verdict.RuleIDs = eval.RuleIDs
		}
		verdict.FindingsEmitted = eval.ScanID != ""
	}
	if verdict.EvaluationID != "" {
		details += fmt.Sprintf(" evaluation_id=%s", verdict.EvaluationID)
	}
	if len(verdict.RuleIDs) > 0 {
		details += fmt.Sprintf(" rule_ids=%s", strings.Join(verdict.RuleIDs, ","))
	}

	if requestID != "" {
		// Append the correlation key so the human-readable gateway.log
		// line (which skips structured sinks) is still searchable by
		// operators who grep for a specific request ID.
		details += fmt.Sprintf(" request_id=%s", requestID)
	}

	// This is the only structured telemetry owner for one proxy evaluation.
	// It emits a generated evaluation log/span/metric set and, only for a
	// block the caller actually applied, the mandatory enforcement companion.
	overlay := p.emitProxyGuardrailObservabilityV8(signalCtx, direction, verdict, elapsed, mode, enforced)

	if p.webhooks != nil && verdict.Action == "block" {
		event := audit.Event{
			ID:               observability.NewTimeOrderedID(),
			Timestamp:        time.Now().UTC(),
			Action:           string(audit.ActionGuardrailBlock),
			Target:           model,
			Actor:            "defenseclaw-guardrail",
			Details:          details,
			Severity:         verdict.Severity,
			Connector:        p.connectorName(),
			RedactionEnabled: verdict.RedactionEnabled,
		}
		// v7: webhook payloads are one of the five external-facing
		// surfaces; Splunk/PagerDuty/Slack consumers pivot on the same
		// envelope dimensions as canonical v8 logs. Stamping here keeps the
		// webhook body in lockstep with the matching logger/store rows.
		audit.ApplyEnvelope(&event, audit.EnvelopeFromContext(signalCtx))
		p.webhooks.Dispatch(event)
	}

	// Surface observe-mode would-blocks to the operator via the OS
	// notifier. Enforced blocks are reported by the matching
	// enqueueBlockNotification call at the request handler's
	// "if verdict.Action == block && mode == action" branch — the
	// dispatcher's per-category gating keeps these two channels
	// from double-firing for the same event.
	if verdict.Action == "block" && p.notifier != nil {
		p.rtMu.RLock()
		curMode := p.mode
		p.rtMu.RUnlock()
		if curMode != "action" {
			p.enqueueWouldBlockNotification(verdict, direction, model)
		}
	}
	return overlay
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// injectSystemMessage prepends a system message to the "messages" array in
// the raw JSON body. This preserves all other fields the client sent.
// Works for OpenAI Chat Completions, Anthropic (also uses "messages"), and
// any other API that mirrors the Chat Completions schema.
func injectSystemMessage(raw json.RawMessage, content string) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("proxy: inject system message: unmarshal: %w", err)
	}

	msgBytes, ok := m["messages"]
	if !ok {
		return nil, fmt.Errorf("proxy: inject system message: no messages field")
	}

	var messages []json.RawMessage
	if err := json.Unmarshal(msgBytes, &messages); err != nil {
		return nil, fmt.Errorf("proxy: inject system message: unmarshal messages: %w", err)
	}

	sysMsg := ChatMessage{Role: "system", Content: content}
	sysMsgBytes, err := json.Marshal(sysMsg)
	if err != nil {
		return nil, fmt.Errorf("proxy: inject system message: marshal: %w", err)
	}

	messages = append([]json.RawMessage{sysMsgBytes}, messages...)
	newMsgBytes, err := json.Marshal(messages)
	if err != nil {
		return nil, fmt.Errorf("proxy: inject system message: marshal messages: %w", err)
	}
	m["messages"] = newMsgBytes
	return json.Marshal(m)
}

// injectSystemMessageForResponsesAPI merges the notification content into the
// top-level `instructions` string of an OpenAI Responses API request. This
// is the canonical system-prompt slot for the Responses API (used by e.g.
// ChatGPT's /backend-api/codex/responses endpoint, which openai-codex/gpt-5.x
// targets).
//
// Why not prepend into `input[]` instead? The Responses API input items have
// strict schema — assistant `message` items must have IDs starting with
// `msg_`, system items have a different shape again, and the API rejects
// unknown IDs in the conversation history. Mutating `input[]` is fragile;
// `instructions` is documented as the system prompt and accepts arbitrary
// text. See also handlePassthrough where we return `msg_blocked` as the
// item ID for the same reason.
//
// The notification content is prepended (not appended) so it wins if the
// caller's instructions otherwise contradict the enforcement notice.
func injectSystemMessageForResponsesAPI(raw json.RawMessage, content string) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("proxy: inject responses instructions: unmarshal: %w", err)
	}

	existing := ""
	if cur, ok := m["instructions"]; ok {
		// Tolerate the field being a JSON string or missing.
		if err := json.Unmarshal(cur, &existing); err != nil {
			// If it's not a string we can't safely mutate it — skip.
			return nil, fmt.Errorf("proxy: inject responses instructions: non-string instructions: %w", err)
		}
	}
	merged := content
	if existing != "" {
		merged = content + "\n\n" + existing
	}
	mergedBytes, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("proxy: inject responses instructions: marshal: %w", err)
	}
	m["instructions"] = mergedBytes
	return json.Marshal(m)
}

// defenseClawBlockBanner is the content prefix every synthetic
// block message we emit starts with (see blockMessage in guardrail.go).
// Used as the detection signal for laundering — any assistant turn in
// an incoming request whose text starts with this prefix was generated
// by DefenseClaw on a prior turn, persisted in the client's local
// conversation history, and is being replayed back at us. We strip
// those from the upstream body so the LLM isn't seeing stale fake
// refusals alongside the current notification-queue system message.
const defenseClawBlockBanner = "[DefenseClaw]"

// defenseClawBlockIDPrefix is the item-ID prefix we emit for synthetic
// assistant messages on OpenAI Responses API and Anthropic block paths.
// Detected (in addition to the content prefix) so laundering still
// catches a block message even if the client rewrote the content.
const defenseClawBlockIDPrefix = "msg_blocked"

// responsesTextFromContent walks the Responses API `content` array
// (which is `[{type: "output_text" | "input_text", text: "..."}]`) and
// concatenates the text fields. Returns "" when content isn't an array
// or contains no text parts.
func responsesTextFromContent(content json.RawMessage) string {
	// bytes.TrimSpace keeps this helper safe against pretty-printed
	// RawMessage values that may carry incidental leading whitespace
	// before the array bracket.
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return ""
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(trimmed, &parts); err != nil {
		return ""
	}
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// launderChatCompletionsHistory removes assistant turns from the
// `messages` array whose content begins with the DefenseClaw banner
// prefix. Handles the Chat Completions / Anthropic Messages shape where
// `content` is a plain string; assistant turns with structured content
// (array of parts) are probed via their first `text` part. Returns the
// mutated body, the count of stripped turns, and any parse error.
//
// No-op when the body has no `messages` field or no qualifying assistant
// turns — in that case returns the original raw bytes.
func launderChatCompletionsHistory(raw json.RawMessage) (json.RawMessage, int, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw, 0, fmt.Errorf("proxy: launder chat history: unmarshal: %w", err)
	}
	msgBytes, ok := m["messages"]
	if !ok {
		return raw, 0, nil
	}
	var messages []json.RawMessage
	if err := json.Unmarshal(msgBytes, &messages); err != nil {
		return raw, 0, fmt.Errorf("proxy: launder chat history: unmarshal messages: %w", err)
	}
	stripped := 0
	kept := make([]json.RawMessage, 0, len(messages))
	for _, item := range messages {
		var probe struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(item, &probe) == nil && probe.Role == "assistant" && len(probe.Content) > 0 {
			// bytes.TrimSpace tolerates pretty-printed bodies (e.g. jq-piped
			// replays or LiteLLM debug mode) where the RawMessage payload
			// has incidental leading whitespace — without it, a string
			// content with leading space would fall through and never be
			// probed for the banner, leaking into upstream.
			contentTrim := bytes.TrimSpace(probe.Content)
			if len(contentTrim) > 0 {
				var text string
				switch contentTrim[0] {
				case '"':
					_ = json.Unmarshal(contentTrim, &text)
				case '[':
					text = responsesTextFromContent(contentTrim)
				}
				if isDefenseClawBlockTurn(text) {
					stripped++
					continue
				}
			}
		}
		kept = append(kept, item)
	}
	if stripped == 0 {
		return raw, 0, nil
	}
	newMsgBytes, err := json.Marshal(kept)
	if err != nil {
		return raw, 0, fmt.Errorf("proxy: launder chat history: marshal messages: %w", err)
	}
	m["messages"] = newMsgBytes
	out, err := json.Marshal(m)
	if err != nil {
		return raw, 0, fmt.Errorf("proxy: launder chat history: marshal body: %w", err)
	}
	return out, stripped, nil
}

// launderResponsesHistory removes assistant items from the Responses
// API `input` array whose id starts with `msg_blocked` OR whose
// aggregated text begins with the DefenseClaw banner. Both signals are
// checked because a cautious client may rewrite the ID (rare) and a
// misbehaving client may rewrite the text (also rare) — catching either
// makes laundering robust against both kinds of drift.
//
// When `input` is a plain string (not an array) or absent, the body
// is returned unchanged.
func launderResponsesHistory(raw json.RawMessage) (json.RawMessage, int, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw, 0, fmt.Errorf("proxy: launder responses history: unmarshal: %w", err)
	}
	inputBytes, ok := m["input"]
	// bytes.TrimSpace tolerates pretty-printed bodies — a whitespace-
	// prefixed JSON array would otherwise be misclassified as a plain
	// string `input` and the body returned unchanged, leaking the
	// banner'd item into upstream.
	inputTrim := bytes.TrimSpace(inputBytes)
	if !ok || len(inputTrim) == 0 || inputTrim[0] != '[' {
		return raw, 0, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(inputTrim, &items); err != nil {
		return raw, 0, fmt.Errorf("proxy: launder responses history: unmarshal input: %w", err)
	}
	stripped := 0
	kept := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		var probe struct {
			Type    string          `json:"type"`
			Role    string          `json:"role"`
			ID      string          `json:"id"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(item, &probe) == nil && probe.Role == "assistant" {
			if strings.HasPrefix(probe.ID, defenseClawBlockIDPrefix) {
				stripped++
				continue
			}
			if isDefenseClawBlockTurn(responsesTextFromContent(probe.Content)) {
				stripped++
				continue
			}
		}
		kept = append(kept, item)
	}
	if stripped == 0 {
		return raw, 0, nil
	}
	newInputBytes, err := json.Marshal(kept)
	if err != nil {
		return raw, 0, fmt.Errorf("proxy: launder responses history: marshal input: %w", err)
	}
	m["input"] = newInputBytes
	out, err := json.Marshal(m)
	if err != nil {
		return raw, 0, fmt.Errorf("proxy: launder responses history: marshal body: %w", err)
	}
	return out, stripped, nil
}

// launderInboundHistory dispatches to the correct format-specific
// launderer via the FormatAdapter registry. Returns the (possibly
// mutated) body and the count of stripped turns. Errors are logged at
// the call site but never fail the request — a laundering failure
// should never block a legitimate user.
//
// When no adapter claims the path the body is returned unchanged with
// a 0 strip count. That is the correct no-op for formats we don't yet
// understand (better than false positives on unrelated payloads).
func launderInboundHistory(raw json.RawMessage, path string) (json.RawMessage, int) {
	a := adapterFor(path, "")
	if a == nil {
		return raw, 0
	}
	out, n, err := a.LaunderHistory(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] launder inbound history (%s): %v\n", a.Name(), err)
		return raw, 0
	}
	return out, n
}

// injectNotificationForPassthrough dispatches to the correct format-aware
// injector via the FormatAdapter registry. Returns the mutated raw body
// and a label describing the injection site (<adapter>/<slot>) for
// observability. When no adapter claims the path, returns the original
// bytes, the empty label, and a non-nil error so the caller can log-and-
// forward without mutating the body.
//
// Adapter coverage (see buildAdapterRegistry for the match order):
//   - openai-responses → merges into top-level `instructions` string
//   - openai-chat      → prepends role:"system" into messages[]
//     (also handles /messages Anthropic-shaped paths in Phase 1; Phase 2
//     replaces that with a proper Anthropic adapter that uses the
//     top-level `system` field instead)
func injectNotificationForPassthrough(raw json.RawMessage, content, path string) (json.RawMessage, string, error) {
	a := adapterFor(path, "")
	if a == nil {
		return raw, "", fmt.Errorf("proxy: inject passthrough: no adapter claims path %q", path)
	}
	out, err := a.InjectSystem(raw, content)
	if err != nil {
		return raw, "", err
	}
	return out, a.InjectionSite(), nil
}

// ---------------------------------------------------------------------------
// Tool call inspection (defense-in-depth)
//
// When the LLM responds with tool_calls, inspect each tool's name and
// arguments with the same ScanAllRules engine used by the inspect endpoint.
// This catches dangerous tool calls (write_file with /etc/passwd, shell with
// reverse shells, etc.) even when the agent's tool-inspection hook is not loaded.
//
// In "action" mode, tool-call chunks are buffered and only released after
// post-stream inspection passes. In "observe" mode, tool-call deltas are
// forwarded to the client as they arrive (by design) and the post-stream
// scan is purely alerting.
// ---------------------------------------------------------------------------

// inspectToolCalls scans tool call arguments in an OpenAI-format tool_calls
// JSON array. Returns a verdict when the configured guardrail policy produces
// an alert or block; unsupported HILT confirmations degrade to alert+audit.
// toolCallAction is one tool call of a model reply as the trusted action the
// hook routes judge for the same tool meaning (inspectAgentHookToolCall): the
// connector's tool and argument projections, the working directory the call
// names, the caller's home, the strict and managed tiers and the Windows
// shell dialect. The proxy judged the bare name and arguments, so a ~ target
// named no home file and an unverifiable argument was never graded strict,
// and every hook connector blocked what the proxy allowed
// (rel-1-0-10:GAP-0782). A model reply names no session directory: a
// relative target resolves in an empty directory (proxyNeutralCWD).
func (p *GuardrailProxy) toolCallAction(ctx context.Context, toolName, args string) trustedActionRequest {
	connectorName := p.connectorName()
	trusted, toolCWD := agentHookTrustedActionArgs(connectorName, toolName, proxyFreeformToolArgs(toolName, args))
	actionTool, trusted := agentHookNativeFileView(agentHookTrustedActionTool(connectorName, toolName, runtime.GOOS), trusted)
	cfg := proxyDecisionConfig(ctx)
	proxyTier, proxyTiers := p.toolCallTierTable(ctx, cfg)
	cwd, standIn := proxyToolCallCWD(toolCWD)
	action := trustedActionRequest{
		Input: actionfacts.Input{
			Tool:            actionTool,
			Args:            trusted,
			CWD:             cwd,
			StandInCWD:      standIn,
			ActiveHome:      hookActiveHome(ctx),
			WindowsHookHost: windowsHookHost() && !p.toolCallSecureClient(ctx),
			WindowsPowerShellShell: windowsHookHost() && !p.toolCallSecureClient(ctx) &&
				!v2LooksUnmistakablePOSIXOrZsh(args) &&
				windowsToolRunsPowerShell(connectorName, toolName),
		},
		LegacyText:         args,
		Connector:          connectorName,
		EnforcementCapable: true,
		StrictPolicy:       p.toolCallStrictTier(ctx, cfg),
		PolicyTier:         proxyTier,
		Tiers:              proxyTiers,
		ManagedInstall:     cfg != nil && managed.IsManagedEnterprise(cfg.DeploymentMode),
		recordTelemetry: func(observation trustedActionTelemetry) {
			p.recordParserUncertaintyMetricV8(
				ctx,
				observation.ParserUncertaintyCount,
			)
		},
	}
	proxyWinDialect := windowsHookHost() && !p.toolCallSecureClient(ctx) && !v2LooksUnmistakablePOSIXOrZsh(args)
	if cmdText, ok := trustedBashCommandInput(action.Input); ok && v2LooksUnmistakablePOSIXOrZsh(cmdText) {
		proxyWinDialect = false
		action.Input.WindowsPowerShellShell = false
	}
	if runtime.GOOS == "windows" && windowsShapedPath(action.Input.ActiveHome) && explicitPOSIXPathForHome(action.Input.CWD, action.Input.ActiveHome) && !v2HasDriveBackslash(args) && !v2LooksNativePowerShellCommand(args) {
		proxyWinDialect = false
		action.Input.WindowsPowerShellShell = false
	}
	withWindowsShellDialect(&action, proxyWinDialect)
	action.codeAST = newCodeASTLane(cfg, connectorName, p.toolCallSecureClient(ctx))
	if action.codeAST != nil {
		action.codeAST.metrics = p.proxyOperationalV8Runtime
	}
	return action
}

// proxyFreeformToolArgs is the argument object of a tool call whose
// arguments are not a JSON object: a Responses custom (free-form) tool's
// input is plain text, the tool's one argument. A shell execution tool's
// text is its command ({"command": text}); any other tool's is {"input":
// text}, the field the patch and content readers take a free-form input
// from. Without it the text reached no command rule: a destructive or
// exfiltrating command in a custom_tool_call was forwarded where the same
// command as a function_call was blocked (rel-1-0-10:GAP-2144). An object,
// and an empty argument, are returned as they are.
func proxyFreeformToolArgs(toolName, args string) json.RawMessage {
	text := strings.TrimSpace(args)
	if text == "" || (strings.HasPrefix(text, "{") && json.Valid([]byte(text))) {
		return json.RawMessage(args)
	}
	key := "input"
	if actionfacts.IsImmediateShellExecutionTool(strings.TrimSpace(toolName)) {
		key = "command"
	}
	wrapped, err := json.Marshal(map[string]string{key: args})
	if err != nil {
		return json.RawMessage(args)
	}
	return wrapped
}

// proxyToolCallCWD is the directory a tool call names for its command when
// it is absolute, else proxyNeutralCWD: a model reply carries no session
// directory. Judged with none, or with a directory that does not exist, a
// shell call got no command reading that needs a directory, so an awk
// system() or a PowerShell Add-Content that writes ~/.ssh/authorized_keys
// raised no finding on the proxy where every hook connector blocks it
// (rel-1-0-10:GAP-0782). standIn is the neutral folder when cwd is it: it is
// no folder of the caller, so a wrapper's folder relative to the caller's is
// not placed from it (actionfacts.Input.StandInCWD, rel-1-0-10:GAP-2188).
func proxyToolCallCWD(toolCWD string) (cwd, standIn string) {
	if cwd := inspectToolTrustedShellCWD(toolCWD); cwd != "" {
		return cwd, ""
	}
	cwd = proxyNeutralCWD()
	return cwd, cwd
}

// proxyNeutralCWD is an empty private directory of the gateway (os.MkdirTemp,
// mode 0700): absolute and ~ operands are judged as on the hook routes, and a
// relative one resolves to a file that does not exist, as in a fresh project,
// never to a real file the call did not name. "" when it cannot be created
// (the call is then judged without one, as before).
//
// It is checked on every call and made again when it is gone or no longer an
// empty folder: it was made once per process, and the temp folder is cleaned
// under a running gateway (systemd-tmpfiles ages, a disk guard that sweeps
// empty folders), after which every later call was judged against a folder
// that does not exist and the verdict changed with it (rel-1-0-10:GAP-2113:
// block to allow on attack calls, allow to block on benign ones). A folder
// that is not empty any more is left as it is and a fresh one is used.
func proxyNeutralCWD() string {
	proxyNeutralDir.mu.Lock()
	defer proxyNeutralDir.mu.Unlock()
	if dir := proxyNeutralDir.path; dir != "" && proxyNeutralDirEmpty(dir) {
		return dir
	}
	dir, err := os.MkdirTemp("", "defenseclaw-proxy-cwd-")
	if err != nil {
		proxyNeutralDir.path = ""
		return ""
	}
	proxyNeutralDir.path = dir
	return dir
}

var proxyNeutralDir struct {
	mu   sync.Mutex
	path string
}

// proxyNeutralDirEmpty reports that dir is still a folder (not a link) with
// nothing in it.
func proxyNeutralDirEmpty(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	return len(names) == 0 && errors.Is(err, io.EOF)
}

// toolCallCodeGuardFindings is CodeGuard over a write call's content
// (codeGuardScanWriteArgs), as inspectTrustedToolPolicyCtx scans it for the
// hook routes. A Secure Client install keeps its own scanners.
func (p *GuardrailProxy) toolCallCodeGuardFindings(ctx context.Context, action trustedActionRequest) []RuleFinding {
	if p.toolCallSecureClient(ctx) || ManagedEnterpriseActive() {
		return nil
	}
	tool, args := action.Input.Tool, action.Input.Args
	var shown json.RawMessage
	if !codeGuardWriteTool(tool) {
		// A shell here-document patch or file write (rel-1-0-10:GAP-1635,
		// GAP-1640), as the hook routes read it (codeGuardWriteRequest).
		var ok bool
		if args, shown, ok = codeGuardShellPatchArgs(action.Input); !ok {
			return nil
		}
		tool = "apply_patch"
	}
	rulesDir := ""
	if cfg := proxyDecisionConfig(ctx); cfg != nil {
		rulesDir = cfg.Scanners.CodeGuard
	}
	return codeGuardRuleFindings(codeGuardScanShellView(rulesDir, tool, args, shown), true, action.EnforcementCapable)
}

// proxyBareReading is a tool call as the proxy read it before it was built
// as the hook request (rel-1-0-10:GAP-0782): the tool name and arguments as
// the model reply carries them. inspectToolCalls keeps the stronger of it
// and the hook reading (rel-1-0-10:GAP-0872); it records no telemetry, the
// hook reading does.
func proxyBareReading(connectorName, toolName, args string) trustedActionRequest {
	return trustedActionRequest{
		Input:              actionfacts.Input{Tool: toolName, Args: json.RawMessage(args)},
		LegacyText:         args,
		Connector:          connectorName,
		EnforcementCapable: true,
	}
}

// proxySemicolonPartialReading is action in the reading before
// rel-1-0-10:GAP-0446 (actionfacts.Input.SemicolonStatementsPartial). ok is
// false for a call with no finding yet (the old reading only kept a fallback
// finding stronger) and for one with no ; in its text.
func proxySemicolonPartialReading(action trustedActionRequest, findings []RuleFinding) (trustedActionRequest, bool) {
	if len(findings) == 0 ||
		!strings.ContainsRune(action.Input.Command, ';') && !bytes.ContainsRune(action.Input.Args, ';') {
		return action, false
	}
	action.Input.SemicolonStatementsPartial = true
	action.windowsPowerShellReading = nil
	return action, true
}

// proxyPOSIXReading is a tool call judged with the Windows shell dialect, as
// it is read without it (the POSIX default); ok is false when the call has
// no Windows dialect reading.
func proxyPOSIXReading(action trustedActionRequest) (trustedActionRequest, bool) {
	if !action.windowsShellDialect || action.Input.DialectHint == actionfacts.DialectPOSIX {
		return action, false
	}
	action.Input.DialectHint = ""
	action.windowsShellDialect, action.windowsDialectReadings, action.windowsPowerShellReading = false, false, nil
	action.grammarPlacementTwin = false
	return action, true
}

// proxyWindowsPathReading is a file tool call that names an absolute Windows
// drive path, judged with the root of that drive as its working folder. A
// model reply carries no session directory, and on a POSIX gateway the
// neutral one (proxyNeutralCWD) is a POSIX folder, so the call's Windows path
// got the POSIX reading: a credential file under a Windows home was read
// MEDIUM in every tier where the Claude Code hook, asked from a Windows
// folder, blocks it in strict and managed (rel-1-0-10:GAP-0909). The drive
// root names no file of a POSIX gateway, so a relative operand still names no
// real file. ok is false for a shell call (its Windows readings are the
// dialect ones), a call already judged in a Windows folder, and a call that
// names no absolute drive path.
func proxyWindowsPathReading(action trustedActionRequest) (trustedActionRequest, bool) {
	if trustedBashExecutionTool(action.Input.Tool) || trustedPowerShellExecutionTool(action.Input.Tool) ||
		action.Input.Command != "" || !strings.HasPrefix(action.Input.CWD, "/") {
		return action, false
	}
	var args map[string]any
	if json.Unmarshal(action.Input.Args, &args) != nil {
		return action, false
	}
	keys := make([]string, 0, len(args))
	for key := range args {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		value, _ := args[key].(string)
		if len(value) >= 3 && asciiDriveLetter(value[0]) && value[1] == ':' && (value[2] == '\\' || value[2] == '/') {
			action.Input.CWD = value[:1] + `:\`
			return action, true
		}
	}
	return action, false
}

func asciiDriveLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// toolCallStrictTier reports whether the proxy judges its connector's tool
// calls in the strict tier: the request's policy configuration when it has
// one, else the proxy's own rule pack (the posture toolCallVerdictAction
// maps findings by).
func (p *GuardrailProxy) toolCallStrictTier(ctx context.Context, cfg *config.Config) bool {
	connectorName := p.proxyRequestConnector(ctx)
	if cfg != nil {
		return cfg.HookPolicyTierForConnector(connectorName) == config.HookPolicyTierStrict
	}
	p.rtMu.RLock()
	gc := p.cfg
	p.rtMu.RUnlock()
	return gc != nil && guardrailPackPosture(gc, gc.EffectiveRulePackRef(connectorName)) == config.HookPolicyTierStrict
}

// toolCallSecureClient reports a Secure Client install, which keeps its own
// tool policy and the POSIX shell reading.
func (p *GuardrailProxy) toolCallSecureClient(ctx context.Context) bool {
	if p.secureClient.Load() {
		return true
	}
	cfg := proxyDecisionConfig(ctx)
	return cfg != nil && cfg.SecureClientIntegration()
}

func (p *GuardrailProxy) inspectToolCalls(ctx context.Context, toolCallsJSON json.RawMessage) *ScanVerdict {
	if p.toolCallVerdictForTest != nil {
		return p.toolCallVerdictForTest(ctx, toolCallsJSON)
	}
	if len(toolCallsJSON) == 0 {
		return nil
	}

	var toolCalls []struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	if err := json.Unmarshal(toolCallsJSON, &toolCalls); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] TOOL-CALL-INSPECT parse error (blocking): %v\n", err)
		return &ScanVerdict{
			Action:         "block",
			Severity:       "HIGH",
			Reason:         "tool_calls JSON parse error — cannot inspect, failing closed",
			ScannerSources: []string{"tool-call-inspect"},
		}
	}

	var allFindings []RuleFinding
	for _, tc := range toolCalls {
		toolName := tc.Function.Name
		args := tc.Function.Arguments

		action := p.toolCallAction(ctx, toolName, args)
		findings := trustedToolCallFindings(ctx, action, "", p.toolCallSecureClient(ctx))
		// A model reply does not say which shell runs a call on a Windows
		// host (Git Bash for a Bash tool, PowerShell for another agent): the
		// call is also judged in the POSIX reading the proxy used before the
		// Windows dialect, and the verdict takes the stronger
		// (rel-1-0-10:GAP-0784: never weaker than either reading).
		if posix, ok := proxyPOSIXReading(action); ok {
			findings = mergeBoundedFindings(findings, trustedToolCallFindings(ctx, posix, "", p.toolCallSecureClient(ctx)))
		}
		// A file call naming a Windows drive path is also judged from a
		// Windows folder, as the hook route judges it on a Windows session;
		// the stronger is kept (rel-1-0-10:GAP-0909).
		if windows, ok := proxyWindowsPathReading(action); ok {
			findings = mergeBoundedFindings(findings, trustedToolCallFindings(ctx, windows, "", p.toolCallSecureClient(ctx)))
		}
		// The reading the proxy made before it built the hook request (the
		// tool name and arguments as the reply carries them: no projection,
		// working folder or home) is judged too, and the stronger is kept, so
		// the route is never weaker than rel where that reading proved more
		// than the hook projection does (a Windows-spelled home file, a
		// credential path of another account's home; rel-1-0-10:GAP-0872).
		// A call that already has findings and joins statements with a ;
		// takes that reading as rel read it, before rel-1-0-10:GAP-0446 (a
		// single ; left a Windows shell parse partial), so a fallback finding
		// of rel keeps its severity on this route without one more full
		// dispatch of the call (FIXLEAD ruling 2026-11-28 on p99).
		bare := proxyBareReading(p.connectorName(), toolName, args)
		bare.PolicyTier, bare.Tiers, bare.StrictPolicy = action.PolicyTier, action.Tiers, action.StrictPolicy
		bareLegacy := false
		if legacy, ok := proxySemicolonPartialReading(bare, findings); ok {
			bare, bareLegacy = legacy, true
		}
		findings = mergeBoundedFindings(findings, dispatchTrustedAction(ctx, bare))
		// A call whose only finding is the bare reading's is judged in the old
		// reading of the call itself, and of its POSIX reading.
		if legacy, ok := proxySemicolonPartialReading(action, findings); ok && !bareLegacy {
			findings = mergeBoundedFindings(findings, trustedToolCallFindings(ctx, legacy, "", p.toolCallSecureClient(ctx)))
			if posix, ok := proxyPOSIXReading(legacy); ok {
				findings = mergeBoundedFindings(findings, trustedToolCallFindings(ctx, posix, "", p.toolCallSecureClient(ctx)))
			}
		}
		// Each reading merged above joined its own effect findings: one that a
		// 1.0.10 finding of another reading names folds into it.
		findings = withEffectsFoldedIntoCall(findings)
		// CodeGuard reads the file content a write call carries, as on the
		// hook routes (rel-1-0-10:GAP-0776: the proxy never ran it).
		findings = append(findings, p.toolCallCodeGuardFindings(ctx, action)...)
		// Stamp the tool's capability class (read_fs / exec_shell /
		// network_fetch / …) onto each finding from this call so the
		// sliding-window correlator can reason about operator-defined
		// capability sequences. Content-only
		// matches with an unknown tool fall back to the rule-id based
		// capability in the emission pipeline.
		if cap := guardrail.ClassifyToolName(toolName); cap != guardrail.CapUnknown {
			for i := range findings {
				if findings[i].ToolCapabilityClass == "" {
					findings[i].ToolCapabilityClass = string(cap)
				}
			}
		}
		allFindings = append(allFindings, findings...)
	}

	allFindings, codeASTRecords := splitCodeASTRecords(allFindings)
	if len(allFindings) == 0 {
		if len(codeASTRecords) > 0 {
			p.emitToolCallInspectFindings(ctx, codeASTRecords, guardrailActionAllow)
		}
		return nil
	}

	severity := HighestSeverity(allFindings)
	confidence := HighestConfidence(allFindings, severity)

	action := p.toolCallVerdictAction(ctx, allFindings)
	if action == guardrailActionConfirm {
		action = guardrailActionAlert
	}

	top := make([]string, 0, 5)
	for i, f := range allFindings {
		if i >= 5 {
			break
		}
		top = append(top, f.RuleID+":"+f.Title)
	}

	fmt.Fprintf(os.Stderr, "[guardrail] TOOL-CALL-INSPECT action=%s severity=%s findings=%d reason=%s\n",
		action, severity, len(allFindings), strings.Join(top, ", "))

	// Fan the structured per-rule findings through the unified
	// scan_findings pipeline before stamping the audit row, so the
	// `evaluation_id=` + `rule_ids=` correlation suffix can join
	// the audit row to the EventScanFinding rows it produced.
	// inspectToolCalls already has the full []RuleFinding (severity
	// + confidence + evidence + tags per match) so we adapt them
	// directly rather than re-deriving from NormalizeScanVerdict.
	eval := p.emitToolCallInspectFindings(ctx, slices.Concat(allFindings, codeASTRecords), action)

	return &ScanVerdict{
		Action:          action,
		Severity:        severity,
		Reason:          strings.Join(top, ", "),
		Findings:        FindingStrings(allFindings),
		ScannerSources:  []string{"tool-call-inspect"},
		EvaluationID:    eval.EvaluationID,
		ScanID:          eval.ScanID,
		RuleIDs:         eval.RuleIDs,
		Confidence:      confidence,
		FindingsEmitted: eval.ScanID != "",
	}
}

// toolCallAccumulator merges streaming tool-call deltas by index, properly
// concatenating function.arguments fragments so the final output contains
// fully-assembled tool calls suitable for inspection.
type toolCallAccumulator struct {
	calls     []accToolCall
	positions map[toolCallPosition]int
}

type toolCallPosition struct {
	choice int
	index  int
}

type accToolCall struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// MergeChoice incorporates deltas using the provider's choice and tool-call
// indices as a composite key. Tool-call indices are scoped to a choice, so a
// multi-choice response may legitimately contain index zero more than once.
func (a *toolCallAccumulator) MergeChoice(choiceIndex int, delta json.RawMessage) {
	if len(delta) == 0 {
		return
	}
	var deltas []accToolCall
	if json.Unmarshal(delta, &deltas) != nil {
		return
	}
	if a.positions == nil {
		a.positions = make(map[toolCallPosition]int)
	}
	for _, d := range deltas {
		key := toolCallPosition{choice: choiceIndex, index: d.Index}
		position, exists := a.positions[key]
		if !exists {
			position = len(a.calls)
			a.positions[key] = position
			a.calls = append(a.calls, accToolCall{Index: position})
		}
		if d.ID != "" {
			a.calls[position].ID = d.ID
		}
		if d.Type != "" {
			a.calls[position].Type = d.Type
		}
		if d.Function.Name != "" {
			a.calls[position].Function.Name = d.Function.Name
		}
		a.calls[position].Function.Arguments += d.Function.Arguments
	}
}

// JSON returns the fully assembled tool calls as a JSON array suitable
// for inspectToolCalls. Returns nil when no calls have been accumulated.
func (a *toolCallAccumulator) JSON() json.RawMessage {
	if len(a.calls) == 0 {
		return nil
	}
	out, err := json.Marshal(a.calls)
	if err != nil {
		return nil
	}
	return out
}

// mergeToolCallChunks is a backwards-compatible wrapper used only by tests
// and non-streaming callers. For streaming, use toolCallAccumulator.
func mergeToolCallChunks(existing json.RawMessage, chunk json.RawMessage) json.RawMessage {
	if len(chunk) == 0 {
		return existing
	}
	if len(existing) == 0 {
		return chunk
	}

	var existingArr []json.RawMessage
	var chunkArr []json.RawMessage
	if json.Unmarshal(existing, &existingArr) != nil {
		return chunk
	}
	if json.Unmarshal(chunk, &chunkArr) != nil {
		return existing
	}
	merged := append(existingArr, chunkArr...)
	out, err := json.Marshal(merged)
	if err != nil {
		return existing
	}
	return out
}

// extractExtraParams pulls provider-specific fields from the request body
// so bifrost can forward them to the upstream via MergeExtraParams.
// Preserves extra_body as a top-level key so it appears verbatim in the
// outbound request (chat-ai-stage expects extra_body.google.thinking_config,
// NOT google.thinking_config at the top level).
func extractExtraParams(body []byte) map[string]any {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	extra := map[string]any{}
	if eb, ok := raw["extra_body"]; ok {
		var extraBody any
		if json.Unmarshal(eb, &extraBody) == nil {
			extra["extra_body"] = extraBody
		}
	}
	for _, key := range []string{"google", "anthropic", "amazon"} {
		if v, ok := raw[key]; ok {
			var parsed any
			if json.Unmarshal(v, &parsed) == nil {
				extra[key] = parsed
			}
		}
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

func writeOpenAIError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]string{
			"message": msg,
			"type":    "invalid_request_error",
			"code":    "invalid_request",
		},
	})
}

func ptrOr(p *int64, def int64) int64 {
	if p != nil {
		return *p
	}
	return def
}

// ---------------------------------------------------------------------------
// Tool call helpers for execute_tool spans
// ---------------------------------------------------------------------------

// toolCallEntry represents a single tool_call in an OpenAI response.
type toolCallEntry struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// countToolCalls returns the number of tool calls in a raw JSON array.
func countToolCalls(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var calls []toolCallEntry
	if err := json.Unmarshal(raw, &calls); err != nil {
		return 0
	}
	return len(calls)
}

// sseByteMeter counts bytes written to an SSE response for observability.
type sseByteMeter struct {
	http.ResponseWriter
	n *int64
}

func (s *sseByteMeter) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	if s.n != nil {
		atomic.AddInt64(s.n, int64(n))
	}
	return n, err
}

// Unwrap lets the usage record find its writer under the meter.
func (s *sseByteMeter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *sseByteMeter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// rawForwardChatCompletion preserves the original OpenAI-compatible JSON body
// for fetch-intercepted requests while keeping DefenseClaw PRE-CALL and
// POST-CALL guardrail checks active.
func (p *GuardrailProxy) rawForwardChatCompletion(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	req *ChatRequest,
	routedProvider string,
	mode string,
	customBlockMsg string,
	agentCtx context.Context,
	promptID string,
	emitPrompt func(context.Context) string,
	requestTrace *proxyV8RequestTrace,
	traceResult *proxyV8TraceResult,
) {
	llmStartTime := time.Now()
	failTrace := func(errorType string, cause error) {
		if traceResult == nil {
			return
		}
		outcome, technicalFailure, _ := proxyV8FailureClassification(cause)
		*traceResult = proxyV8TraceResult{
			Outcome: outcome, ErrorType: errorType,
			TechnicalFailure: technicalFailure, UpstreamDuration: time.Since(llmStartTime),
			Streaming: req != nil && req.Stream,
			Cancelled: errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded),
		}
	}
	targetOrigin := strings.TrimRight(req.TargetURL, "/")
	if targetOrigin == "" {
		failTrace("missing_target_url", nil)
		writeOpenAIError(w, http.StatusBadRequest, "missing X-DC-Target-URL header")
		return
	}

	upstreamURL := rawForwardUpstreamURL(targetOrigin, r.URL.RequestURI())
	providerName := inferProviderFromRegistry(upstreamURL, req.providers)
	if selected := strings.TrimSpace(routedProvider); selected != "" {
		providerName = selected
	}
	llmCtx := agentCtx
	var modelTrace *proxyV8ModelTrace
	if requestTrace != nil {
		modelInput := p.proxyV8ModelInput(agentCtx, req, providerName, llmStartTime.UTC())
		llmCtx, modelTrace = requestTrace.StartModel(agentCtx, modelInput)
		if modelTrace != nil {
			defer modelTrace.Abort()
			defer func() {
				if traceResult != nil {
					modelTrace.Finish(*traceResult)
				}
			}()
		}
	}
	if emitPrompt != nil {
		emitCtx := r.Context()
		if modelTrace != nil && modelTrace.model != nil {
			emitCtx = llmCtx
		}
		promptID = emitPrompt(emitCtx)
	}
	failModel := func(errorType string, cause error) {
		failTrace(errorType, cause)
		_, _, lifecycleOutcome := proxyV8FailureClassification(cause)
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, "", "", lifecycleOutcome, "", nil,
		)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	forwardBody := body
	if len(req.RawBody) > 0 {
		forwardBody = req.RawBody
	}
	forwardBody = applyProviderRequestOverrides(forwardBody, upstreamURL, req.providers)
	if req.Stream {
		var added bool
		if forwardBody, added = withStreamIncludeUsage(forwardBody); added {
			r = r.WithContext(context.WithValue(r.Context(), includeUsageKey{}, true))
		}
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(forwardBody))
	if err != nil {
		failModel("upstream_request_invalid", err)
		writeOpenAIError(w, http.StatusBadGateway, "failed to create upstream request")
		return
	}

	applyRawForwardRequestHeaders(upReq, r, providerName, req.TargetAPIKey)

	resp, err := doProviderRequest(upReq, p.emitEgress)
	if err != nil {
		failModel("upstream_error", err)
		if msg, ok := privateUpstreamReply(err); ok {
			p.writeBlockedChatReply(w, req.Model, req.Stream, msg)
			return
		}
		writeOpenAIError(w, http.StatusBadGateway, upstreamErrorMessage("upstream provider error: ", err))
		return
	}
	defer resp.Body.Close()

	if req.Stream {
		p.rawForwardChatCompletionStream(
			w, r, resp, req, mode, customBlockMsg,
			llmCtx, promptID, providerName, modelTrace, traceResult, llmStartTime,
		)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 20*1024*1024))
	if err != nil {
		cause := err
		if resp.Request != nil && resp.Request.Context().Err() != nil {
			cause = resp.Request.Context().Err()
		}
		failModel("upstream_response_read", cause)
		writeOpenAIError(w, http.StatusBadGateway, "failed to read upstream response")
		return
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failModel("upstream_http_status", nil)
		copyRawForwardResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
		return
	}

	completion, usage := extractRawForwardCompletion(respBody, req.Stream)
	toolCalls := extractRawForwardToolCalls(respBody, false)
	responseID, responseModel, finishReasons := rawForwardResponseIdentity(respBody)
	observedResult := proxyV8TraceResult{
		Outcome: observability.OutcomeCompleted, OutputText: completion, ToolCalls: toolCalls,
		ResponseModel: responseModel, ResponseID: responseID,
		FinishReasons: append([]string(nil), finishReasons...), Usage: usage,
		ToolCallCount: countToolCalls(toolCalls), UpstreamDuration: time.Since(llmStartTime),
	}
	responseMeta := proxyLLMEventMeta(p, r, req, providerName)
	responseMeta.ResponseModel = responseModel
	responseMeta.PromptID = promptID
	responseMeta.ResponseID = firstNonEmpty(responseID, stableLLMEventID(
		"response", responseMeta.Source, responseMeta.SessionID, responseMeta.RequestID, req.Model,
	))
	responseMeta.ResponseIDReported = strings.TrimSpace(responseID) != ""

	if completion != "" {
		postCtx, postCancel := p.postCallContext(llmCtx)
		defer postCancel()

		postStart := time.Now()
		checkCompletion := extractRawForwardCheckCompletion(respBody)
		respMessages := []ChatMessage{{Role: "assistant", Content: checkCompletion}}
		verdict := p.inspector.Inspect(postCtx, "completion", checkCompletion, respMessages, req.Model, mode)
		p.logPostCall(req.Model, completion, verdict, time.Since(postStart), usage)
		overlay := p.recordTelemetry(llmCtx, "completion", req.Model, verdict, time.Since(postStart), mode,
			verdict != nil && verdict.Action == "block" && mode == "action")
		modelTrace.AddGuardrailOverlay(overlay)

		if verdict != nil && verdict.Action == "block" && mode == "action" {
			observedResult.Outcome = observability.OutcomeBlocked
			observedResult.FinishReasons = append(observedResult.FinishReasons, "blocked")
			if traceResult != nil {
				*traceResult = observedResult
			}
			p.emitLLMResponseEventV8(llmCtx, responseMeta, "", "", observedResult.FinishReasons)
			msg := blockMessage(customBlockMsg, "completion", verdict.Reason)
			p.enqueueBlockNotification(r.Context(), verdict, "completion", req.Model)
			if req.Stream {
				p.writeBlockedStream(w, req.Model, msg)
			} else {
				p.writeBlockedResponse(w, req.Model, msg)
			}
			return
		}
	}

	if len(toolCalls) > 0 {
		if verdict := p.inspectToolCalls(r.Context(), toolCalls); verdict != nil {
			overlay := p.recordTelemetry(llmCtx, "tool-call", req.Model, verdict, 0, mode,
				verdict.Action == "block" && mode == "action")
			modelTrace.AddGuardrailOverlay(overlay)
			if verdict.Action == "block" && mode == "action" {
				observedResult.Outcome = observability.OutcomeBlocked
				observedResult.FinishReasons = append(observedResult.FinishReasons, "blocked")
				if traceResult != nil {
					*traceResult = observedResult
				}
				p.emitLLMResponseEventV8(llmCtx, responseMeta, "", "", observedResult.FinishReasons)
				msg := blockMessage(customBlockMsg, "completion",
					fmt.Sprintf("tool call blocked — %s", verdict.Reason))
				p.enqueueBlockNotification(r.Context(), verdict, "completion", req.Model)
				p.writeBlockedResponse(w, req.Model, msg)
				return
			}
		}
	}
	if len(toolCalls) > 0 {
		p.emitOpenAIToolCallEvents(llmCtx, responseMeta, toolCalls)
	}
	p.emitLLMResponseEventV8(llmCtx, responseMeta, completion, string(respBody), finishReasons)
	if traceResult != nil {
		*traceResult = observedResult
	}

	copyRawForwardResponseHeaders(w.Header(), resp.Header)
	if w.Header().Get("Content-Type") == "" {
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
	}

	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (p *GuardrailProxy) rawForwardChatCompletionStream(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	req *ChatRequest,
	mode string,
	customBlockMsg string,
	llmCtx context.Context,
	promptID string,
	providerName string,
	modelTrace *proxyV8ModelTrace,
	traceResult *proxyV8TraceResult,
	llmStartTime time.Time,
) {
	failTrace := func(errorType string, cause error) {
		if traceResult == nil {
			return
		}
		outcome, technicalFailure, _ := proxyV8FailureClassification(cause)
		*traceResult = proxyV8TraceResult{
			Outcome: outcome, ErrorType: errorType,
			TechnicalFailure: technicalFailure, UpstreamDuration: time.Since(llmStartTime), Streaming: true,
			Cancelled: errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded),
		}
	}
	const sseRoute = "/v1/chat/completions"
	var sseBytes int64
	if _, ok := w.(http.Flusher); !ok {
		failTrace("streaming_unsupported", nil)
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, "", "", "failed", "", nil,
		)
		writeOpenAIError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	mw := &sseByteMeter{ResponseWriter: w, n: &sseBytes}
	w = mw
	flusher, ok := interface{}(mw).(http.Flusher)
	if !ok {
		failTrace("streaming_unsupported", nil)
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, "", "", "failed", "", nil,
		)
		writeOpenAIError(mw, http.StatusInternalServerError, "streaming not supported")
		return
	}

	// Keep raw OpenAI-compatible streams on the same canonical operational
	// metric contract as the structured provider path.
	sseStart := time.Now()
	emitLifecycle(llmCtx, "stream", "stream.open", map[string]string{"route": sseRoute})
	streamMetricRuntime := p.proxyOperationalV8Runtime()
	if modelTrace != nil {
		if modelTrace.model != nil {
			streamMetricRuntime = modelTrace.model
		} else if runtime, runtimeOK := modelTrace.runtime.(hookLifecycleMetricV8Runtime); runtimeOK {
			streamMetricRuntime = runtime
		}
	}
	p.recordProxyStreamV8(llmCtx, streamMetricRuntime, sseRoute, "open", observability.OutcomeAttempted, 0, 0)
	sseOutcome := "ok"
	sseMetricOutcome := observability.OutcomeCompleted
	defer func() {
		elapsed := time.Since(sseStart)
		bytes := atomic.LoadInt64(&sseBytes)
		terminalCtx, terminalCancel := proxyV8TerminalTelemetryContext(llmCtx)
		defer terminalCancel()
		emitLifecycle(terminalCtx, "stream", "stream.close", map[string]string{
			"route":       sseRoute,
			"duration_ms": fmt.Sprintf("%d", elapsed.Milliseconds()),
			"bytes_sent":  fmt.Sprintf("%d", bytes),
			"outcome":     sseOutcome,
		})
		p.recordProxyStreamV8(terminalCtx, streamMetricRuntime, sseRoute, "close", sseMetricOutcome, elapsed, bytes)
	}()

	copyRawForwardResponseHeaders(w.Header(), resp.Header)
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/event-stream")
	}
	w.WriteHeader(resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failTrace("upstream_http_status", nil)
		sseOutcome = "failed"
		sseMetricOutcome = observability.OutcomeFailed
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, "", "", "failed", "", nil,
		)
		_, _ = io.Copy(w, resp.Body)
		flusher.Flush()
		return
	}

	const maxBufferedTCBytes = 10 << 20
	var accumulated responseText
	var tcAcc toolCallAccumulator
	var bufferedTCFrames [][]byte
	// The mid-stream checks of this stream share what they read of the
	// text so far (midStreamScanState, GAP-0515).
	midCtx := withMidStreamScanState(llmCtx, newMidStreamScanState())
	bufferedTCSize := 0
	streamBlocked := false
	streamResponseID := ""
	streamResponseModel := ""
	streamFinishReasons := []string{}
	var streamUsage *ChatUsage
	stripUsageChunk, _ := r.Context().Value(includeUsageKey{}).(bool)
	// A well-formed stream reaches finalization at [DONE] and then EOF. Keep
	// guardrail evaluation and its canonical telemetry exactly once.
	finalTextInspected := false
	toolCallsInspected := false
	streamDone := false

	blockStream := func(reason string) {
		streamBlocked = true
		usageStreamBlocked(w) // substrate-1:GAP-1119
		sseOutcome = "blocked"
		sseMetricOutcome = observability.OutcomeBlocked
		msg := blockMessage(customBlockMsg, "completion", reason)
		writeRawForwardBlockedStreamChunk(w, flusher, req.Model, msg)
	}
	inspectFinalText := func() bool {
		if finalTextInspected || accumulated.Len() == 0 {
			return true
		}
		finalTextInspected = true
		postCtx, postCancel := p.postCallContext(llmCtx)
		checkContent := accumulated.CheckText()
		verdict := p.inspector.Inspect(postCtx, "completion", checkContent,
			[]ChatMessage{{Role: "assistant", Content: checkContent}}, req.Model, mode)
		postCancel()
		p.resolveConfirm(r.Context(), r, verdict, "completion", req.Model, mode)
		enforced := verdict != nil && verdict.Action == "block" && mode == "action"
		overlay := p.recordTelemetry(llmCtx, "completion", req.Model, verdict, 0, mode, enforced)
		modelTrace.AddGuardrailOverlay(overlay)
		if verdict != nil && verdict.Action == "block" && mode == "action" {
			p.enqueueBlockNotification(r.Context(), verdict, "completion", req.Model)
			blockStream(verdict.Reason)
			return false
		}
		return true
	}
	inspectBufferedToolCalls := func() bool {
		assembled := tcAcc.JSON()
		if toolCallsInspected || len(assembled) == 0 {
			return true
		}
		toolCallsInspected = true
		if verdict := p.inspectToolCalls(r.Context(), assembled); verdict != nil {
			overlay := p.recordTelemetry(llmCtx, "tool-call", req.Model, verdict, 0, mode,
				verdict.Action == "block" && mode == "action")
			modelTrace.AddGuardrailOverlay(overlay)
			if verdict.Action == "block" && mode == "action" {
				p.enqueueBlockNotification(r.Context(), verdict, "completion", req.Model)
				blockStream(fmt.Sprintf("tool call blocked — %s", verdict.Reason))
				return false
			}
		}
		toolMeta := proxyLLMEventMeta(p, r, req, providerName)
		toolMeta.ResponseModel = streamResponseModel
		toolMeta.PromptID = promptID
		toolMeta.ResponseID = firstNonEmpty(streamResponseID, stableLLMEventID(
			"response", toolMeta.Source, toolMeta.SessionID, toolMeta.RequestID, req.Model,
		))
		toolMeta.ResponseIDReported = strings.TrimSpace(streamResponseID) != ""
		p.emitOpenAIToolCallEvents(llmCtx, toolMeta, assembled)
		return true
	}
	// In action mode no frame goes out while the text ends inside an open
	// secret (rel-1-0-10:GAP-0429, stream_secret_hold.go): the frames wait in
	// heldFrames, in stream order, until it has ended and the frame check has
	// read it whole. The hold has no clock of its own: it is bounded in
	// bytes, and the end of the stream ends it. While frames are held the
	// client gets an SSE comment line every streamKeepAliveAfter (GAP-1307):
	// heldAt is when the hold began, keepAt the last keep-alive.
	var heldFrames [][]byte
	var heldMarks []int                 // the text length once each held frame was read (GAP-1306)
	maskedReasoning := map[int][2]int{} // unresolved reasoning bytes already sent masked (GAP-2170)
	heldSize := 0
	var heldAt, keepAt time.Time
	// sendHeld sends the first n held frames; the rest stays held.
	sendHeld := func(n int) {
		for _, frame := range heldFrames[:n] {
			_, _ = w.Write(frame)
			heldSize -= len(frame)
		}
		if n > 0 {
			flusher.Flush()
		}
		heldFrames, heldMarks = heldFrames[n:], heldMarks[n:]
		if len(heldFrames) == 0 {
			heldFrames, heldMarks, heldSize = nil, nil, 0
		}
	}
	flushHeldFrames := func() { sendHeld(len(heldFrames)) }
	// secretBound decides an open secret at a hold bound: TRUNCATED, the
	// unknown tier of the pack. Every frame's text was checked. False: it
	// blocked.
	streamBound := func(c bounded.Cap, why string, release bool) bool {
		if release {
			accumulated.ReleaseOpenSecret()
		}
		tv := p.streamTailTruncatedVerdict(llmCtx, c, why)
		overlay := p.recordTelemetry(llmCtx, "completion", req.Model, tv, 0, mode, tv.Action == "block")
		modelTrace.AddGuardrailOverlay(overlay)
		if tv.Action == "block" {
			fmt.Fprintf(os.Stderr, "[guardrail] STREAM-BLOCK %s (%d bytes held back)\n", logDisplayReason(tv.Reason), heldSize)
			p.enqueueBlockNotification(r.Context(), tv, "completion", req.Model)
			blockStream(tv.Reason)
			return false
		}
		fmt.Fprintf(os.Stderr, "[guardrail] STREAM-TRUNCATED %s: forwarded with an alert\n", logDisplayReason(tv.Reason))
		return true
	}
	secretBound := func(c bounded.Cap, why string) bool { return streamBound(c, why, true) }
	// runHeldBound decides the held bound behind an open token or digit run
	// once per call (rel-1-0-10:GAP-1767, LEAD ruling 2026-11-26 21:00Z): past
	// streamSecretMaxHeld the text read so far is checked and the unknown tier
	// of the pack decides, so a reply that keeps a run open at every piece end
	// (a numeric table, GAP-1265) gets the TRUNCATED verdict, never none.
	// release: the pieces from the first byte of the run are over the bound
	// themselves, so the run is given up and goes out once decided; otherwise
	// the pieces before it go out and the run stays held for its own check
	// (GAP-1306). A later pass of the same call is not decided again.
	runHeldHit := false
	runHeldBound := func(release bool) bool {
		if runHeldHit {
			if release {
				accumulated.ReleaseOpenSecret()
			}
			return true
		}
		runHeldHit = true
		return streamBound(bounded.Bytes, streamRunHeldWhy, release)
	}
	// secretWait reports that the next frame (next bytes) must wait; ok is
	// false when a bound blocked.
	secretWait := func(frame *[]byte) (wait, ok bool) {
		next := len(*frame)
		if mode != "action" {
			return false, true
		}
		o := accumulated.OpenSecret()
		if o.reasoningOnly {
			runs := accumulated.ParkedReasoningRuns()
			frames := append(append([][]byte(nil), heldFrames...), *frame)
			if masked, ok := maskRawForwardReasoning(frames, runs, maskedReasoning); ok {
				heldFrames = masked[:len(masked)-1]
				heldSize = bufferedBytes(heldFrames)
				*frame = masked[len(masked)-1]
				for _, run := range runs {
					maskedReasoning[run.lane] = [2]int{run.start, run.start + len(run.text)}
				}
				return false, true
			}
		}
		switch {
		case !o.open:
			return false, true
		case o.overCap:
			return false, secretBound(bounded.Bytes, fmt.Sprintf("a private-key block in a reply stream over %d bytes", streamSecretMaxPEM))
		case heldSize+next > streamSecretMaxHeld && o.pem:
			return false, secretBound(bounded.Bytes, fmt.Sprintf("over %d reply stream bytes held behind an open secret", streamSecretMaxHeld))
		case heldSize+next > streamSecretMaxHeld:
			// Only a token or a digit run is open (GAP-1265): the bound
			// decides it once (runHeldBound, GAP-1767), then the held frames
			// before the one with the run's first byte, every one checked,
			// go out and the run stays held with the next frame (GAP-1306).
			// When the frames from the run's first byte are over the bound
			// themselves, the run goes out once decided. When only reasoning runs parked
			// by the switch to the answer are open (o.answerParkedOnly,
			// GAP-2170: parked until the message ends while the answer
			// streams behind it), all go out as rel does, with no verdict: a
			// benign answer over the bound after thinking that ends in a
			// number is not cut. A run parked at a block end or a tool switch
			// keeps the verdict (GAP-2218).
			k := heldBeforeRun(heldMarks, accumulated.OpenRunFrom())
			rest := heldSize + next
			for _, f := range heldFrames[:k] {
				rest -= len(f)
			}
			if k == 0 || rest > streamSecretMaxHeld {
				if o.answerParkedOnly {
					return false, true
				}
				return false, runHeldBound(true)
			}
			// A parked run keeps the parent's release with no verdict
			// (GAP-2170, GAP-2224).
			if !o.parkedOnly && !runHeldBound(false) {
				return false, false
			}
			sendHeld(k)
			heldAt = time.Now()
		}
		return true, true
	}
	// endedInKey decides a stream that ended inside an open private-key
	// block, after the final check. False: it blocked.
	endedInKey := func() bool {
		if mode != "action" || !accumulated.OpenSecret().pem {
			return true
		}
		return secretBound(bounded.Bytes, "a reply stream ended inside a private-key block")
	}
	flushBufferedToolCalls := func() {
		for _, frame := range bufferedTCFrames {
			_, _ = w.Write(frame)
		}
		if len(bufferedTCFrames) > 0 {
			flusher.Flush()
		}
		bufferedTCFrames = nil
		bufferedTCSize = 0
	}
	processFrame := func(frame []byte) bool {
		if len(frame) == 0 {
			return true
		}

		payloads := rawForwardSSEDataPayloads(frame)
		frameDone := false
		frameHasToolCalls := false
		frameToolCallFinish := false
		frameHasText := false
		for _, payload := range payloads {
			if payload == "[DONE]" {
				frameDone = true
				break
			}
			pieces, toolCallDeltas, finishReasons := parseRawForwardSSEPayload(payload)
			var chunk StreamChunk
			if json.Unmarshal([]byte(payload), &chunk) == nil {
				if streamResponseID == "" {
					streamResponseID = strings.TrimSpace(chunk.ID)
				}
				if streamResponseModel == "" {
					streamResponseModel = strings.TrimSpace(chunk.Model)
				}
				if chunk.Usage != nil {
					usageCopy := *chunk.Usage
					streamUsage = &usageCopy
				}
			}
			before := accumulated.Len()
			accumulated.AddAll(pieces)
			frameHasText = frameHasText || accumulated.Len() > before
			if len(toolCallDeltas) > 0 {
				for _, delta := range toolCallDeltas {
					tcAcc.MergeChoice(delta.choiceIndex, delta.toolCalls)
				}
				frameHasToolCalls = true
			}
			for _, finishReason := range finishReasons {
				if finishReason == "tool_calls" || finishReason == "function_call" {
					frameToolCallFinish = true
				}
				streamFinishReasons = append(streamFinishReasons, finishReason)
			}
		}

		if mode == "action" && frameHasText {
			content := accumulated.CheckText()
			verdict := p.inspector.InspectMidStream(midCtx, "completion", content,
				[]ChatMessage{{Role: "assistant", Content: content}}, req.Model, mode)
			p.resolveConfirm(r.Context(), r, verdict, "completion", req.Model, mode)
			if verdict != nil && verdict.Action == "block" {
				overlay := p.recordTelemetry(llmCtx, "completion", req.Model, verdict, 0, mode, true)
				modelTrace.AddGuardrailOverlay(overlay)
				p.enqueueBlockNotification(r.Context(), verdict, "completion", req.Model)
				blockStream(verdict.Reason)
				return false
			}
		}

		if frameDone {
			if !inspectFinalText() || !endedInKey() || !inspectBufferedToolCalls() {
				return false
			}
			flushHeldFrames()
			flushBufferedToolCalls()
			// [DONE] is the protocol terminal. Canonicalize the marker instead
			// of forwarding any attacker-controlled lines that followed it in
			// the same SSE frame.
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
			streamDone = true
			return true
		}

		if mode == "action" && (frameHasToolCalls || frameToolCallFinish || len(bufferedTCFrames) > 0) {
			bufferedTCSize += len(frame)
			if bufferedTCSize > maxBufferedTCBytes {
				blockStream(fmt.Sprintf("tool call blocked — buffered tool-call data exceeds %d bytes", maxBufferedTCBytes))
				return false
			}
			bufferedTCFrames = append(bufferedTCFrames, append([]byte(nil), frame...))
			// A finish_reason applies to one choice, not necessarily the whole
			// response. Keep every subsequent frame buffered until [DONE]/EOF so
			// a later choice cannot append uninspected arguments after an earlier
			// choice reports tool_calls.
			return true
		}

		if stripUsageChunk {
			if payloads := rawForwardSSEDataPayloads(frame); len(payloads) == 1 && isUsageOnlyChunk(payloads[0]) {
				// The gateway asked for this chunk; the client did not.
				return true
			}
		}
		if wait, ok := secretWait(&frame); !ok {
			return false
		} else if wait {
			if len(heldFrames) == 0 {
				heldAt = time.Now()
			}
			heldFrames = append(heldFrames, append([]byte(nil), frame...))
			heldMarks = append(heldMarks, accumulated.Len())
			heldSize += len(frame)
			return true
		}
		flushHeldFrames()
		_, _ = w.Write(frame)
		flusher.Flush()
		return true
	}

	// The upstream is read on its own goroutine, so that a client whose
	// frames are held gets its keep-alive while the upstream is quiet
	// (GAP-1307). The caller closes the body, which ends a Read that waits.
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 10<<20)
	lines := make(chan string)
	linesDone := make(chan struct{})
	defer close(linesDone)
	var scanErr error
	go func() {
		defer close(lines)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-linesDone:
				return
			}
		}
		scanErr = scanner.Err()
	}()
	var keepTimer streamHoldTimer
	defer keepTimer.stop()
	var frame bytes.Buffer
	stopped, linesEnded := false, false
	keepAfter := p.streamKeepAliveInterval()
scan:
	for {
		var deadline time.Time
		if len(heldFrames) > 0 {
			deadline = laterTime(heldAt, keepAt).Add(keepAfter)
		}
		select {
		case <-keepTimer.wait(deadline, time.Now()):
			_, _ = w.Write(sseKeepAlive)
			flusher.Flush()
			keepAt = time.Now()
		case line, ok := <-lines:
			if !ok {
				linesEnded = true
				break scan
			}
			frame.WriteString(line)
			frame.WriteByte('\n')
			if line == "" {
				if !processFrame(frame.Bytes()) {
					stopped = true
					break scan
				}
				frame.Reset()
				if streamDone {
					break scan
				}
			}
		}
	}
	if !stopped && frame.Len() > 0 {
		processFrame(frame.Bytes())
	}
	var streamReadErr error
	if linesEnded {
		streamReadErr = scanErr
	}
	if streamReadErr == nil && !streamBlocked && (!inspectFinalText() || !endedInKey() || !inspectBufferedToolCalls()) {
		streamBlocked = true
	}
	if streamBlocked {
		blockedFinishReasons := append(append([]string(nil), streamFinishReasons...), "blocked")
		blockedResult := proxyV8TraceResult{
			Outcome: observability.OutcomeBlocked, OutputText: accumulated.String(),
			ToolCalls: tcAcc.JSON(), ResponseModel: streamResponseModel,
			ResponseID:    streamResponseID,
			FinishReasons: blockedFinishReasons,
			Usage:         streamUsage, ToolCallCount: countToolCalls(tcAcc.JSON()),
			UpstreamDuration: time.Since(llmStartTime), Streaming: true, Cancelled: true,
		}
		if traceResult != nil {
			*traceResult = blockedResult
		}
		responseMeta := proxyLLMEventMeta(p, r, req, providerName)
		responseMeta.ResponseModel = streamResponseModel
		responseMeta.PromptID = promptID
		responseMeta.ResponseID = firstNonEmpty(streamResponseID, stableLLMEventID(
			"response", responseMeta.Source, responseMeta.SessionID, responseMeta.RequestID, req.Model, "blocked",
		))
		responseMeta.ResponseIDReported = strings.TrimSpace(streamResponseID) != ""
		p.emitLLMResponseEventV8(llmCtx, responseMeta, "", "", blockedFinishReasons)
		return
	}
	if streamReadErr != nil {
		err := streamReadErr
		cause := err
		if resp.Request != nil && resp.Request.Context().Err() != nil {
			cause = resp.Request.Context().Err()
		}
		failureOutcome, technicalFailure, lifecycleOutcome := proxyV8FailureClassification(cause)
		setUsageEndErr(w, cause)
		failedResult := proxyV8TraceResult{
			Outcome: failureOutcome, ErrorType: "upstream_stream_read",
			TechnicalFailure: technicalFailure, OutputText: accumulated.String(), ToolCalls: tcAcc.JSON(),
			ResponseModel: streamResponseModel, ResponseID: streamResponseID,
			FinishReasons: append([]string(nil), streamFinishReasons...), Usage: streamUsage,
			ToolCallCount: countToolCalls(tcAcc.JSON()), UpstreamDuration: time.Since(llmStartTime),
			Streaming: true,
			Cancelled: errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded),
		}
		if traceResult != nil {
			*traceResult = failedResult
		}
		sseOutcome = lifecycleOutcome
		sseMetricOutcome = failureOutcome
		p.emitProxyModelFailureV8(
			llmCtx, r, req, providerName, promptID, streamResponseModel,
			streamResponseID, lifecycleOutcome, accumulated.String(), failedResult.FinishReasons,
		)
		terminalCtx, terminalCancel := proxyV8TerminalTelemetryContext(llmCtx)
		emitGatewayError(terminalCtx, gatewaylog.SubsystemStream, gatewaylog.ErrCodeUpstreamError,
			fmt.Sprintf("upstream stream error: %v", err), err)
		recordGatewayErrorV8(
			terminalCtx, streamMetricRuntime, string(gatewaylog.SubsystemStream), string(gatewaylog.ErrCodeUpstreamError),
		)
		terminalCancel()
		fmt.Fprintf(os.Stderr, "[guardrail] raw stream read error: %v\n", err)
		return
	}
	flushHeldFrames()
	flushBufferedToolCalls()
	finishReasons := append([]string(nil), streamFinishReasons...)
	result := proxyV8TraceResult{
		Outcome: observability.OutcomeCompleted, OutputText: accumulated.String(),
		ToolCalls: tcAcc.JSON(), ResponseModel: streamResponseModel, ResponseID: streamResponseID,
		FinishReasons: finishReasons, Usage: streamUsage,
		ToolCallCount: countToolCalls(tcAcc.JSON()), UpstreamDuration: time.Since(llmStartTime), Streaming: true,
	}
	responseMeta := proxyLLMEventMeta(p, r, req, providerName)
	responseMeta.ResponseModel = streamResponseModel
	responseMeta.PromptID = promptID
	responseMeta.ResponseID = firstNonEmpty(streamResponseID, stableLLMEventID(
		"response", responseMeta.Source, responseMeta.SessionID, responseMeta.RequestID, req.Model,
	))
	responseMeta.ResponseIDReported = strings.TrimSpace(streamResponseID) != ""
	p.emitLLMResponseEventV8(llmCtx, responseMeta, accumulated.String(), "", finishReasons)
	if traceResult != nil {
		*traceResult = result
	}
}

func rawForwardResponseIdentity(respBody []byte) (string, string, []string) {
	var parsed ChatResponse
	if json.Unmarshal(respBody, &parsed) != nil {
		return "", "", nil
	}
	finishReasons := make([]string, 0, len(parsed.Choices))
	for _, choice := range parsed.Choices {
		if choice.FinishReason != nil && strings.TrimSpace(*choice.FinishReason) != "" {
			finishReasons = append(finishReasons, strings.TrimSpace(*choice.FinishReason))
		}
	}
	return strings.TrimSpace(parsed.ID), strings.TrimSpace(parsed.Model), finishReasons
}

func writeRawForwardBlockedStreamChunk(w http.ResponseWriter, flusher http.Flusher, model, msg string) {
	blockChunk := StreamChunk{
		ID: "chatcmpl-blocked", Object: "chat.completion.chunk",
		Created: time.Now().Unix(), Model: model,
		Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Content: "\n\n" + msg}}},
	}
	data, _ := json.Marshal(blockChunk)
	fmt.Fprintf(w, "data: %s\n\n", data)
	fmt.Fprintf(w, "data: [DONE]\n\n")
	flusher.Flush()
}

func rawForwardUpstreamURL(targetURL, requestURI string) string {
	base := strings.TrimRight(targetURL, "/")
	if base == "" {
		return requestURI
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return base + requestURI
	}
	reqURL, err := url.ParseRequestURI(requestURI)
	if err != nil {
		return base + requestURI
	}

	basePath := strings.TrimRight(u.EscapedPath(), "/")
	requestPath := reqURL.EscapedPath()
	if basePath != "" && basePath != "/" {
		requestPath = stripDuplicateRawForwardPathPrefix(basePath, requestPath)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(requestPath, "/")
	u.RawQuery = reqURL.RawQuery
	return u.String()
}

func stripDuplicateRawForwardPathPrefix(basePath, requestPath string) string {
	baseParts := splitURLPathSegments(basePath)
	reqParts := splitURLPathSegments(requestPath)
	max := len(baseParts)
	if len(reqParts) < max {
		max = len(reqParts)
	}
	for n := max; n > 0; n-- {
		match := true
		for i := 0; i < n; i++ {
			if baseParts[len(baseParts)-n+i] != reqParts[i] {
				match = false
				break
			}
		}
		if match {
			reqParts = reqParts[n:]
			break
		}
	}
	if len(reqParts) == 0 {
		return "/"
	}
	return "/" + strings.Join(reqParts, "/")
}

func splitURLPathSegments(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func applyRawForwardRequestHeaders(upReq *http.Request, r *http.Request, providerName, targetAPIKey string) {
	fwd, forwardedHeaderContextBound := r.Context().Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	if forwardedHeaderContextBound {
		for name, values := range fwd {
			upReq.Header.Del(name)
			for _, value := range values {
				upReq.Header.Add(name, value)
			}
		}
	}
	upReq.Header.Set("Content-Type", "application/json")
	if upReq.Header.Get("Accept") == "" && !forwardedHeaderContextBound {
		if v := r.Header.Get("Accept"); v != "" {
			upReq.Header.Set("Accept", v)
		}
	}
	if targetAPIKey != "" {
		key := strings.TrimPrefix(targetAPIKey, "Bearer ")
		if strings.EqualFold(providerName, "azure") {
			upReq.Header.Set("api-key", key)
		} else {
			upReq.Header.Set("Authorization", "Bearer "+key)
		}
	}
}

func copyRawForwardResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// extractRawForwardCompletion extracts assistant-visible text only.
//
// For non-streaming responses, it reads choices[].message.content.
// For streaming responses, it reads choices[].delta.content.
// It deliberately does not scan the original request body, tool schemas,
// system prompts, or raw SSE JSON.
func extractRawForwardCompletion(respBody []byte, stream bool) (string, *ChatUsage) {
	// Every choice, and every model text field of it: content (string or
	// parts), refusal, reasoning (GAP-0370). Tool calls are inspected on
	// their own.
	if !stream {
		var parsed struct {
			Choices []chatShapeChoice `json:"choices"`
			Usage   *ChatUsage        `json:"usage"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return "", nil
		}
		return responsePiecesText(chatChoicesPieces(parsed.Choices, false)), parsed.Usage
	}

	var out responseText
	for _, line := range strings.Split(string(respBody), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		pieces, _, _ := parseRawForwardSSEPayload(payload)
		out.AddAll(pieces)
	}
	return out.String(), nil
}

func extractRawForwardCheckCompletion(respBody []byte) string {
	var parsed struct {
		Choices []chatShapeChoice `json:"choices"`
	}
	if json.Unmarshal(respBody, &parsed) != nil {
		return ""
	}
	return responsePiecesCheckText(chatChoicesPieces(parsed.Choices, false))
}

func extractRawForwardToolCalls(respBody []byte, stream bool) json.RawMessage {
	if !stream {
		var parsed ChatResponse
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return nil
		}
		var out json.RawMessage
		for _, ch := range parsed.Choices {
			if ch.Message != nil && len(ch.Message.ToolCalls) > 0 {
				out = mergeToolCallChunks(out, ch.Message.ToolCalls)
			}
		}
		var legacy struct {
			Choices []chatShapeChoice `json:"choices"`
		}
		if json.Unmarshal(respBody, &legacy) == nil {
			for _, d := range chatLegacyToolCalls(legacy.Choices) {
				out = mergeToolCallChunks(out, d.toolCalls)
			}
		}
		return out
	}

	var acc toolCallAccumulator
	for _, line := range strings.Split(string(respBody), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		_, toolCallDeltas, _ := parseRawForwardSSEPayload(payload)
		for _, delta := range toolCallDeltas {
			acc.MergeChoice(delta.choiceIndex, delta.toolCalls)
		}
	}
	return acc.JSON()
}

func rawForwardSSEDataPayloads(frame []byte) []string {
	var payloads []string
	for _, line := range strings.Split(string(frame), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload != "" {
			payloads = append(payloads, payload)
		}
	}
	return payloads
}

type rawForwardToolCallDelta struct {
	choiceIndex int
	toolCalls   json.RawMessage
}

func parseRawForwardSSEPayload(payload string) ([]responsePiece, []rawForwardToolCallDelta, []string) {
	var chunk struct {
		Choices []struct {
			Index        int          `json:"index"`
			Delta        *ChatMessage `json:"delta,omitempty"`
			Message      *ChatMessage `json:"message,omitempty"`
			FinishReason *string      `json:"finish_reason,omitempty"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
		return nil, nil, nil
	}
	// The model text of every choice, each in its own lane: content,
	// refusal and reasoning (GAP-0370). Tool calls are buffered and
	// inspected on their own.
	var text struct {
		Choices []chatShapeChoice `json:"choices"`
	}
	_ = json.Unmarshal([]byte(payload), &text)
	pieces := chatChoicesPieces(text.Choices, false)

	toolCallDeltas := chatLegacyToolCalls(text.Choices)
	finishReasons := make([]string, 0, len(chunk.Choices))
	for _, ch := range chunk.Choices {
		if ch.Delta != nil && len(ch.Delta.ToolCalls) > 0 {
			toolCallDeltas = append(toolCallDeltas, rawForwardToolCallDelta{
				choiceIndex: ch.Index, toolCalls: ch.Delta.ToolCalls,
			})
		}
		if ch.Message != nil && len(ch.Message.ToolCalls) > 0 {
			toolCallDeltas = append(toolCallDeltas, rawForwardToolCallDelta{
				choiceIndex: ch.Index, toolCalls: ch.Message.ToolCalls,
			})
		}
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			finishReasons = append(finishReasons, *ch.FinishReason)
		}
	}
	return pieces, toolCallDeltas, finishReasons
}

// applyProviderRequestOverrides merges the request_overrides of the
// provider targetURL belongs to in registry (nil: the process-wide one)
// into body.
func applyProviderRequestOverrides(body []byte, targetURL string, registry *configs.ProvidersConfig) []byte {
	overrides := providerRequestOverridesForTarget(targetURL, registry)
	if len(overrides) == 0 {
		return body
	}

	var root map[string]interface{}
	if err := json.Unmarshal(body, &root); err != nil {
		return body
	}

	patched := mergeRequestJSON(root, overrides)
	out, err := json.Marshal(patched)
	if err != nil {
		return body
	}

	return out
}

func providerRequestOverridesForTarget(targetURL string, registry *configs.ProvidersConfig) map[string]interface{} {
	providerName := inferProviderFromRegistry(targetURL, registry)
	if providerName == "" {
		return nil
	}

	if registry == nil {
		registry, _, _ = providerRegistrySnapshot()
	}
	if registry == nil {
		return nil
	}

	for _, provider := range registry.Providers {
		if strings.EqualFold(provider.Name, providerName) {
			return provider.RequestOverrides
		}
	}

	return nil
}

func mergeRequestJSON(base, overlay map[string]interface{}) map[string]interface{} {
	if len(base) == 0 && len(overlay) == 0 {
		return nil
	}

	out := make(map[string]interface{}, len(base)+len(overlay))
	for k, v := range base {
		out[k] = v
	}

	for k, v := range overlay {
		if ov, ok := v.(map[string]interface{}); ok {
			if bv, ok := out[k].(map[string]interface{}); ok {
				out[k] = mergeRequestJSON(bv, ov)
				continue
			}
		}
		out[k] = v
	}

	return out
}

// openClawPluginCredentialIsOwner reports an X-DC-Auth that carries the
// OpenClaw plugin credential while OpenClaw runs as this account.
func (p *GuardrailProxy) openClawPluginCredentialIsOwner(r *http.Request) bool {
	prover, ok := p.connector.(interface{ PluginProofToken() string })
	if !ok {
		return false
	}
	token := prover.PluginProofToken()
	presented := strings.TrimPrefix(r.Header.Get("X-DC-Auth"), "Bearer ")
	if token == "" || presented == "" || !constantTimeStringMatch(presented, token) {
		return false
	}
	cfg := proxyDecisionConfig(r.Context())
	// No config yet: the layout is unknown, so the credential proves nothing.
	return cfg != nil && !cfg.OpenClawSeparateUser()
}
