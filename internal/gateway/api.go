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
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/enforce"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/fleet"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/gateway/notifier"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinationtest"
	"github.com/defenseclaw/defenseclaw/internal/policy"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
	"github.com/defenseclaw/defenseclaw/internal/scanoutput"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
	"github.com/defenseclaw/defenseclaw/internal/systemd"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	"github.com/defenseclaw/defenseclaw/internal/version"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	publicschemas "github.com/defenseclaw/defenseclaw/schemas"
)

// APIServer exposes a local REST API for CLI and plugin communication
// with the running sidecar.
type APIServer struct {
	// requireSandboxAlerts keeps the first unavailable-alert notice and row
	// for each caller, connector and session. It is empty while unused.
	requireSandboxAlerts requireSandboxAlertSessions
	// alignment is the per-session context of the alignment check
	// (alignment.go); empty while the lane is off.
	alignment alignmentStore

	// apiBindFoundHeld: the first API bind of Run found the port held
	// (another process, possibly another account, had it while this
	// gateway restarted); set by acquireAPIListener, read by Run.
	apiBindFoundHeld bool
	// apiPortHolderNoted: a bind conflict of this acquire named the holder
	// (noteHeldAPIPort); reset by acquireAPIListener.
	apiPortHolderNoted atomic.Bool

	// routeOnly serves /r/<connector>/ (route-only mode); nil = not mounted.
	routeOnly atomic.Pointer[routeOnlyServer]
	// onRouteKeyRotated renders the route-only agent configs again after
	// rotateRouteKeyAfterHeldPort replaced the OSS route key (set by Sidecar).
	onRouteKeyRotated func()
	// modelUsage is the local usage store behind GET /usage (nil until the
	// sidecar binds it; the store itself reports whether it is on).
	modelUsage atomic.Pointer[usageQuerierBox]
	health     *SidecarHealth
	client     *Client
	store      *audit.Store
	logger     *audit.Logger
	// protectedFiles is the sidecar's protected-file watch (nil when off or
	// in a test server); the hook handler records tool calls for it.
	protectedFiles *protectedFileWatch
	// Both API listeners start this server's one background recovery loop
	// of the hook delivery journal (startPendingHookRecovery); neither
	// waits for it.
	pendingHookRecoveryOnce sync.Once
	// hookDeliveryProcessID, when set, replaces this process's journal
	// identity (deliveryProcessID): tests start a server as the next process.
	hookDeliveryProcessID string
	// sandboxAuthority is owned by this server and initialized on first use.
	sandboxAuthority sandboxAuthorityHolder
	// emergencyStop holds the live lock-free Emergency Stop runtime shared
	// across hooks, inspect, evaluate, ACP, and loopback admin routes.
	emergencyStop *EmergencyStopRuntime
	// installWindowWarned is set once this per-user gateway has logged the
	// install-window warning of strictInstallWindowGate; it clears when a
	// call finds no install lock.
	installWindowWarned atomic.Bool
	// firstHookAnswerRecorded avoids a filesystem check after this process
	// has sent its first per-user hook verdict.
	firstHookAnswerRecorded atomic.Bool
	firstHookAnswerMu       sync.Mutex
	// hookShed remembers the refused hook calls that already have a shed row.
	hookShed hookShedLedger

	// projectSkills are the project skill folders the install watcher
	// watches; nil when no watcher shares them (GAP-1063).
	projectSkills *projectSkillRoots
	// rootCoverage reports roots whose install admission cannot scan assets.
	rootCoverage func() []watcher.RootCoverageIssue
	// hookMCP are the MCP servers the managed Linux and macOS hooks report,
	// which the install watcher admits (GAP-2591); nil elsewhere.
	hookMCP  *hookReportedMCPServers
	mcpTools *mcpToolInventory
	// mcpResolved are the MCP server definitions the hook calls resolved, so
	// a server removed from the agent config mid-session is still judged on
	// where it points (GAP-0861).
	mcpResolved mcpResolvedDefinitions

	// exemptAuditAt is when each exempt account and connector last got an
	// enterprise-exempt-user audit row (auditEnterpriseExemptUser).
	exemptAuditMu sync.Mutex
	exemptAuditAt map[string]time.Time
	// foreignHookSessionLocks serializes foreign-hook session exchanges per
	// caller identity: each identity has its own session store, so callers
	// never wait on each other's exchanges.
	foreignHookSessionLocks keyedMutex
	// foreignHookRemovals reads the hook guardian foreign-hook removal
	// ledger on every session exchange.
	foreignHookRemovals foreignHookRemovalSource
	// hookCallerLimits bounds each verified caller identity's requests on a
	// standalone gateway (hook socket and per-user credentials).
	hookCallerLimits hookCallerLimiter
	// managedRefusalLimits bounds the managed refusal rows per account.
	managedRefusalLimits managedRefusalLimiter
	// managedPolicyView is the published proof of the vendor machine
	// policy managed hooks enforce (managed_policy_view.go).
	managedPolicyView atomic.Pointer[managedPolicyView]
	// managedHookAuthz is the authorizer the standalone hook socket decides
	// calls with, so an account status reads the inputs the hook reads.
	managedHookAuthz atomic.Pointer[managedHookAuthorizer]
	// managedAlertLimits bounds the policy-view alerts per account: every
	// call under an unproven view raises one until the view is pinned.
	managedAlertLimits managedRefusalLimiter
	// managedAlerts records those alerts off the path of their calls.
	managedAlerts managedPolicyViewAlerts
	// copilotDedupe answers the second delivery of one Copilot tool call
	// with the first delivery's verdict.
	copilotDedupe copilotHookDedupe
	// copilotPermission binds an argumentless native permission callback to
	// the call of one recently audited pre-tool allow from the same
	// caller/session; the callback is then decided again, now.
	copilotPermission copilotPermissionJoin
	// sessionStartGate holds a session's calls until its start verdict
	// (GAP-0806).
	sessionStartGate sessionStartGate
	// hermesTasks gives a Hermes hook that names only its task the session
	// of that task.
	hermesTasks hermesTaskSessions
	// preToolDecisions pairs audited Claude Code/Codex PreToolUse decisions
	// with later post-tool observations, without a background worker.
	preToolDecisions preToolDecisionTracker
	// claudeDisplays holds the streamed MessageDisplay chunks of each Claude
	// Code message until the message ends, so its llm_response row is
	// redacted over the whole message (GAP-0511).
	claudeDisplays claudeDisplayBuffer

	// mcpAdmissionPending names an MCP server the install watcher admits
	// but has not admitted yet (GAP-0112). Set once before serving.
	mcpAdmissionPending func(connector, server, home, cwd string) (string, bool)
	// mcpAdmissionStatus also distinguishes a completed scan failure from a
	// pending scan and carries the scan's remaining timeout.
	mcpAdmissionStatus func(connector, server, home, cwd string) watcher.MCPAdmissionStatus
	// mcpPublished looks for the definition, named by its launch digest, in
	// the servers the install watcher admits for the caller (GAP-0686).
	mcpPublished func(connector, server, home, cwd, digest string) watcher.MCPPublication
	// mcpRefreshBeforeCall brings the gateway's view of the enrolled users'
	// MCP servers up to date before an MCP tool call is decided (GAP-0216).
	// Set once before serving.
	mcpRefreshBeforeCall func(ctx context.Context, connector string) error

	// shutdownRequester cancels the owning Sidecar run context after an
	// authenticated, loopback-only management request has proven the expected
	// process and data-home identity. shutdownOnce keeps retries idempotent.
	shutdownRequester func()
	shutdownOnce      sync.Once
	addr              string
	scannerCfg        *config.Config
	hilt              *HILTApprovalManager
	notifier          *notifier.Dispatcher
	webhookSource     func() *WebhookDispatcher
	aiDiscoveryMu     sync.RWMutex
	aiDiscovery       *inventory.ContinuousDiscoveryService
	aiRuntimeMu       sync.RWMutex
	aiRuntime         *sensor.Service
	// scanOutputRedactor is initialized only if the code-scan response path is
	// used. Failed loads are deliberately not cached: repairing key-store
	// permissions must restore useful protected output without a restart.
	scanOutputRedactionMu sync.Mutex
	scanOutputRedactor    *scanoutput.Redactor
	// codeScanner is a hermetic test seam. Production leaves it nil and always
	// executes scanner.ScanCode.
	codeScanner func(context.Context, string, string) (*scanner.ScanResult, error)

	// inspectToolScanTimeout optionally overrides the synchronous rule-scan
	// budget of the /api/v1/inspect/* routes (tool, request, response,
	// tool-response) for this server; see inspectScanBudget. Runtime
	// constructors leave it at zero and therefore retain inspectScanTimeout;
	// tests that exercise policy semantics can use a larger budget so
	// race-detector scheduler latency is not mistaken for a scanner verdict.
	inspectToolScanTimeout time.Duration
	// inspectScanDeadline is a test seam: when set it starts the scan
	// deadline of /api/v1/inspect/tool and of the ACP content scan in place of
	// context.WithTimeout, for the same budget (inspectScanContext). Runtime
	// constructors leave it nil, so the product deadline is the wall clock.
	inspectScanDeadline func(parent context.Context, budget time.Duration) (context.Context, context.CancelFunc)
	// inspectToolWorkerDone is a test-only completion barrier for the detached
	// scan worker. Production constructors leave it nil. It lets timeout tests
	// prove that post-cancellation worker completion cannot record a fail-open
	// decision after the handler has already returned 504.
	inspectToolWorkerDone func()
	// ACP readiness is surfaced on unauthenticated /health. Cache the bounded
	// custody probe briefly so health polling cannot force repeated protected-
	// directory traversal. Authentication never uses this cache.
	acpReadinessMu        sync.Mutex
	acpReadinessCheckedAt time.Time
	acpReadinessKey       string
	acpReadinessValue     bool
	acpReadinessWindow    time.Duration

	// observabilityV8Mu protects the complete process-owned runtime capability
	// set. Sidecar publishes or detaches all four seams atomically.
	observabilityV8Mu sync.RWMutex
	// observabilityV8 is process-owned by Sidecar. When present, inbound OTLP
	// admission is emitted through the canonical collection/redaction/routing
	// graph instead of the legacy audit/sink path.
	observabilityV8 sidecarRuntimeEmitter
	// observabilityV8Canary pins the generated two-span diagnostic to one
	// runtime-graph generation through export acknowledgement. It is separate
	// from log admission so partial test/runtime integrations stay explicit.
	observabilityV8Canary sidecarRuntimeCanaryEmitter
	// observabilityV8LocalOnly persists control-plane evidence through the
	// canonical collection/redaction/SQLite graph without constructing any
	// optional destination projection. It remains deliberately distinct from
	// the ordinary OTLP-ingest emitter so mandatory local evidence cannot be
	// coupled to remote delivery.
	observabilityV8LocalOnly sidecarRuntimeLocalOnlyEmitter
	// observabilityV8Lifecycle is the process-owned request-bounded generated
	// trace seam used by hook and API producers. Binding it with the other seams
	// prevents one request from selecting a different runtime generation later.
	observabilityV8Lifecycle lifecycleV8Runtime

	// cfgMu protects scannerCfg, which a config reload replaces while
	// request goroutines read it.
	cfgMu sync.RWMutex

	// configReloader and configSnapshot bind API writes (the sandbox
	// decision persister) to the same central reload transaction and
	// immutable snapshot used by live enforcement; writes go through
	// internal/config/configwrite. The sandbox decision write refuses to
	// run when this coordination is unavailable.
	configReloader func(context.Context, string) error
	configSnapshot func() *config.Config
	configWriteMu  sync.Mutex
	// aidEndpointState reports the committed AI Defense generation source
	// and the last endpoint config poll for /health.
	aidEndpointState func() (string, *aidEndpointPollResult)

	// guardrailProfiles holds the identity-based guardrail profiles derived
	// at load and on every reload (guardrail_profile.go).
	guardrailProfiles guardrailProfileHolder

	// otlpPathTokenMu guards otlpPathTokens — the in-memory map of
	// per-source OTLP credentials loaded from
	// ${data_dir}/hooks/.otlp-<source>.token. Reads happen on every
	// loopback OTLP request authenticated by either a scoped Authorization
	// header (Codex and Claude Code) or the path-token transport for
	// exporters that cannot set headers, so the map is held under an RWMutex to keep the hot
	// path lock-free for readers.
	//
	// The map is populated at boot by SetOTLPPathTokens AND refreshed
	// lazily by lookupOTLPPathToken in two cases:
	//
	//  1. Cache miss for a KNOWN scope (F4 fix). Closes the
	//     boot-vs-setup race where the sidecar boots with an empty
	//     or stale map, the operator subsequently runs
	//     `defenseclaw setup <connector>` (which mints a fresh on-disk
	//     token), and the next OTLP request would otherwise 401
	//     because the in-memory snapshot hasn't been refreshed.
	//  2. Bounded secure revalidation for a HIT scope. Closes the rotation
	//     gap where an operator replaces the on-disk token (e.g.
	//     post-rotation policy or a security-incident response)
	//     while the gateway keeps running. Without this check the
	//     in-memory token wins forever and every loopback OTLP
	//     request after the rotation 401s until the gateway is
	//     restarted.
	//
	// Both refreshes are rate-limited per scope by otlpPathTokenLastStatAt
	// so a hostile or noisy caller cannot turn the auth path into a
	// per-request disk stampede. Revalidation opens and reads only the bounded
	// owner-only token file; cached requests inside the interval do no I/O.
	otlpPathTokenMu         sync.RWMutex
	otlpPathTokens          map[connector.OTLPPathTokenScope]otlpPathTokenEntry
	otlpPathTokenLastStatAt map[connector.OTLPPathTokenScope]time.Time

	hookAPITokenMu sync.RWMutex
	hookAPITokens  map[string]string

	// userScopedCredentials authenticates the standalone profile's per-user
	// connector credentials on the TCP API (user_scoped_credentials.go).
	userScopedCredentialsOnce sync.Once
	userScopedCredentials     *userScopedCredentialStore

	// hookRegistrationRepair is the narrow authenticated bridge from a fresh
	// connector SessionStart to the Sidecar-owned hook guard. The Sidecar owns
	// connector selection and SetupOpts; the API never resolves an ambient
	// profile or constructs a second registration writer.
	hookRegistrationRepairMu sync.RWMutex
	hookRegistrationRepair   func(context.Context, string) error

	// policyReloader, when set, is called by the /policy/reload handler to
	// rebuild the configuration generation now.
	policyReloader func() error
	// recordedGenerationReloader is /policy/reload on a standalone managed
	// computer: it loads only the generation the lifecycle recorded for the
	// installed config.yaml and the gateway has not applied yet.
	recordedGenerationReloader func() error
	// configApply is the config.yaml writer /enforce/* uses; nil is
	// configwrite.Apply (tests substitute a recorder).
	configApply func(context.Context, string, []configwrite.Change, configwrite.Options) (configwrite.Result, error)

	// generationSource returns the sidecar's live configuration generation;
	// decisions and policy evaluation read it. Nil for an API server the
	// sidecar does not own (tests, embedders), which decides with its
	// start-time configuration and prepares its policy once.
	generationSource func() *Generation
	ownPolicyOnce    sync.Once
	ownPolicy        *policy.Prepared
	ownPolicyErr     error

	claudeCodeMu                sync.Mutex
	claudeCodeLastComponentScan time.Time
	// activeAgentContext is authenticated connector context, kept in memory
	// and recorded per session under the data directory so a restart keeps it
	// (saveInstructionLoads). It is deliberately separate from hook payloads
	// so tool arguments and generic request fields cannot assert which agent
	// instruction files are active.
	activeAgentContext     activeAgentContextCache
	codexMu                sync.Mutex
	codexLastComponentScan time.Time
	// codexAdditionalContextMu protects the bounded, process-local cache used
	// only to suppress repeated in-chat Observe warnings. Canonical detection,
	// audit, and notification emission happen before this cache is consulted.
	codexAdditionalContextMu    sync.Mutex
	codexAdditionalContextSeen  map[[sha256.Size]byte]time.Time
	codexAdditionalContextOrder []codexAdditionalContextEntry
	// claudeCodePreActionEvals lets a Claude Code PermissionRequest reuse
	// the evaluation of its PreToolUse instead of alerting twice.
	claudeCodePreActionEvals     claudeCodePreActionEvalCache
	rawTelemetryMu               sync.RWMutex
	rawTelemetryDedupe           *rawTelemetryDeduper
	llmPromptMu                  sync.Mutex
	hookLLMSpanPrompts           map[hookPromptScope]pendingHookPrompts
	hookLLMSpanPromptOrder       []hookPromptScope
	hookLLMSpanUsage             map[string]hookLLMSpanUsage
	hookLLMSpanUsageOrder        []string
	hookLifecycleTransitions     map[string]struct{}
	hookLifecycleTransitionOrder []string
	hookReportedCostTotals       map[string]float64
	hookReportedCostTotalOrder   []string
	hookToolInvocations          map[string][]hookToolInvocation
	hookToolInvocationOrder      []string
	hookSpawnLineageMu           sync.Mutex
	hookSpawnIntents             map[string]hookSpawnIntent
	hookSpawnIntentOrder         []string
	hookSpawnTakenCalls          map[string]time.Time
	hookChildThreads             map[string]hookChildThread
	hookChildThreadOrder         []string
	copilotSubagents             []copilotPendingSubagent
	hookSessionStates            map[string]hookSessionState
	hookSessionStateOrder        []string
	// hookLifecycleHistoryRead holds the session keys whose signed lifecycle
	// history this process has read once (restoreHookSessionLifecycle).
	hookLifecycleHistoryRead      map[string]struct{}
	hookLifecycleHistoryReadOrder []string
	hookPhaseStates               map[string]hookPhaseState
	hookPhaseStateOrder           []string
	otlpMetricMu                  sync.Mutex
	otlpMetricCumulative          map[string]otlpCumulativePoint
	otlpMetricCumulativeOrder     []string

	// stepIdxMu guards stepIdxBySession, the per-session 1-indexed
	// turn counter used to populate audit.Event.StepIdx. A "turn" is
	// one prompt-response cycle within a session_id; all hook events
	// emitted during the same turn share one StepIdx. See
	// stepIndexForTurn for the boundary computation. Bounded on both
	// axes so a long-lived process cannot grow memory without limit:
	// maxStepIdxSessions caps the number of sessions, and
	// maxStepIdxTurnsPerSession caps the per-session turn map.
	stepIdxMu        sync.Mutex
	stepIdxBySession map[string]*sessionStepState

	connectorRegistry *connector.Registry

	// fleetAPI serves the Edge Connector fleet management surface.
	// nil when fleet is not wired; the route registration simply skips
	// mounting the handler in that case.
	fleetAPI *fleet.API

	// ciscoInspector calls the Cisco AI Defense /api/v1/inspect/chat
	// route from the hook lane (inspectToolPolicy +
	// inspectMessageContent). nil when no API key is configured —
	// the lane silently skips AID and falls back to the existing
	// regex + CodeGuard verdict in that case. Wired by the sidecar
	// at boot via SetCiscoInspector. Only the proxy lane held an
	// AID client historically; this field extends coverage to the
	// hook surface (Codex / Claude Code / Cursor / Devin /
	// Hermes / Copilot) so MCP tool calls and tool results
	// reach AID without per-script changes.
	// Widened from *CiscoInspectClient to the Inspector interface so
	// managed_enterprise installs can inject the token-authenticated
	// *CiscoDefenseClawInspectClient instead. Callers still hold the
	// same nil-guard semantics: only assign non-nil concrete values to
	// this field (see inspector.go for the nil-interface trap).
	ciscoInspector Inspector
	// ciscoInspectorMu guards ciscoInspector: the managed inspector retry
	// can bind it after Run has started serving hook requests.
	ciscoInspectorMu sync.RWMutex

	// hookJudge forwards hook-lane message content (prompts + tool
	// results delivered by hook connectors) to the LLM judge — the
	// same judge instance the proxy lane uses, so a custom provider
	// configured via guardrail.judge.llm sees live hook content too.
	// nil unless guardrail.judge.enabled; wired by the sidecar at
	// boot via SetHookJudge. Per-connector gating happens in
	// hookJudgeInspect via guardrail.judge.hook_connectors.
	hookJudge atomic.Pointer[LLMJudge]
	// hookDecisionJudge is the decision-model-only judge of cascade 2 for an
	// API server outside a gateway (a gateway reads its generation's).
	hookDecisionJudge atomic.Pointer[LLMJudge]

	// userDownloads remembers the hosts recent user prompts ask to download
	// from and run (#1390), per session, judge or not.
	userDownloads userDownloadRequests
	// hookJudgeSem bounds concurrent hook-lane judge executions,
	// mirroring EventRouter.judgeSem on the proxy lane. At capacity
	// the judge is skipped (fail-open to the regex/AID verdict)
	// rather than queued — a queued hook would stall the agent past
	// the hook scripts' curl --max-time budget.
	hookJudgeSem     chan struct{}
	hookJudgeSemOnce sync.Once

	// sandboxIngress is the OpenShell sandbox hook listener configured by
	// SetSandboxIngress (api_sandbox_ingress.go); nil when sandboxes are off.
	sandboxIngressMu sync.RWMutex
	sandboxIngress   *sandboxIngressState
	// substrate is the Agent Substrate actor and admin listeners
	// (substrate_listener.go); nil outside serve --substrate.
	substrateMu sync.RWMutex
	substrate   *substrateState
	// hookCorrelationTurns holds the hooks of one session to one correlation
	// attempt at a time (hookCorrelationSerial).
	hookCorrelationTurns hookCorrelationSerial

	// sandboxCtl is the OpenShell sandbox manager behind /api/v1/sandbox/
	// (api_sandbox.go); nil when sandboxes are off.
	sandboxCtlMu sync.RWMutex
	sandboxCtl   SandboxController
	// boxSecrets is installed only while an OSS Box runtime is serving.
	boxSecretsMu sync.RWMutex
	boxSecrets   SandboxSecretResolver
}

// SetCiscoInspector wires the Cisco AI Defense client onto the API
// server. Accepts any Inspector implementation — opensource installs
// pass *CiscoInspectClient, managed_enterprise installs pass
// *CiscoDefenseClawInspectClient. Pass a nil INTERFACE (not a typed-nil
// concrete pointer) to disable the hook-lane AID call. Callers should
// only invoke this when their concrete constructor returned a non-nil
// value.
func (a *APIServer) SetCiscoInspector(c Inspector) {
	if c != nil {
		a.observabilityV8Mu.RLock()
		metricRuntime, _ := a.observabilityV8Lifecycle.(hookLifecycleMetricV8Runtime)
		a.observabilityV8Mu.RUnlock()
		c.bindObservabilityV8(metricRuntime)
	}
	a.ciscoInspectorMu.Lock()
	a.ciscoInspector = c
	a.ciscoInspectorMu.Unlock()
}

// currentCiscoInspector returns the hook-lane inspector, or nil when none is
// bound yet. Every production reader goes through it because
// SetCiscoInspector may run concurrently with request handlers.
func (a *APIServer) currentCiscoInspector() Inspector {
	if a == nil {
		return nil
	}
	a.ciscoInspectorMu.RLock()
	defer a.ciscoInspectorMu.RUnlock()
	return a.ciscoInspector
}

// judgeFor is the hook-lane judge of the generation ctx pinned, else the
// server's own (an API server outside a gateway).
func (a *APIServer) judgeFor(ctx context.Context) *LLMJudge {
	if a == nil {
		return nil
	}
	return judgeOf(pinnedGeneration(ctx), a.hookJudge.Load())
}

// decisionJudgeFor is the cascade-2 judge (decision model, no LLM) of the
// generation ctx pinned, else the server's own.
func (a *APIServer) decisionJudgeFor(ctx context.Context) *LLMJudge {
	if a == nil {
		return nil
	}
	if g := pinnedGeneration(ctx); g.published() {
		return g.decisionJudge
	}
	return a.hookDecisionJudge.Load()
}

// SetHookDecisionJudge wires the cascade-2 judge (newDecisionOnlyJudge);
// nil turns cascade 2 off.
func (a *APIServer) SetHookDecisionJudge(j *LLMJudge) {
	a.hookDecisionJudge.Store(j)
}

// hookSessionJudges are the hook-lane judges that keep a session's user
// intent and recent tool calls: the LLM judge and the cascade-2 judge.
func (a *APIServer) hookSessionJudges(ctx context.Context) []*LLMJudge {
	var out []*LLMJudge
	for _, j := range []*LLMJudge{a.judgeFor(ctx), a.decisionJudgeFor(ctx)} {
		if j != nil {
			out = append(out, j)
		}
	}
	return out
}

// promptVerdictBlocks reports whether the guardrail blocked the user prompt
// verdict judged: such a prompt is never a turn's task.
func promptVerdictBlocks(verdict *ToolInspectVerdict) bool {
	return verdict != nil && normalizedGuardrailAction(verdict.Action) == guardrailActionBlock
}

// observeUserTurn starts a new turn for the session after its prompt was
// inspected: on every hook-lane judge, and in the user-download allowance. The
// prompt becomes the turn's task, and names run-from hosts, only when the
// guardrail did not block it: a blocked prompt is not a task DefenseClaw lets
// later tool calls be excused by. scopeText is the part of the prompt that may
// name scope targets; "" when it is not known to be what the owner typed.
func (a *APIServer) observeUserTurn(ctx context.Context, prompt, scopeText, cwd string, verdict *ToolInspectVerdict) {
	if promptVerdictBlocks(verdict) {
		prompt, scopeText = "", ""
	} else {
		// Only text the owner typed names a run-from host, as for the scope.
		a.observeUserDownloadRequest(ctx, scopeText)
	}
	for _, judge := range a.hookSessionJudges(ctx) {
		judge.ObserveSessionPromptScope(ctx, prompt, scopeText)
		judge.SnapshotSessionGitRemotes(ctx, cwd)
	}
}

// SetHookJudge wires the LLM judge onto the API server so the hook
// content lane (inspectMessageContent) can adjudicate prompts and
// tool results for connectors listed in
// guardrail.judge.hook_connectors. Pass nil to disable (the default
// when guardrail.judge is off).
func (a *APIServer) SetHookJudge(j *LLMJudge) {
	a.hookJudge.Store(j)
}

// otlpPathTokenEntry holds only the last securely loaded value. Once the
// bounded stat interval expires, lookupOTLPPathToken reopens and validates the
// owner-only regular file and reloads its content. File mtime is deliberately
// not trusted as identity: atomic replacement can preserve timestamps.
type otlpPathTokenEntry struct {
	token string
}

// SetOTLPPathTokens replaces the in-memory snapshot of per-source
// OTLP path-tokens. Called by the sidecar at boot once
// ${data_dir}/hooks/.otlp-<source>.token files have been minted.
//
// Passing nil clears the table — useful for tests and for operators
// that explicitly disable the scoped-token path. Passing a partial
// map (a subset of OTLPPathTokenScopes()) is supported: scopes
// missing from the map fall back to the master-token comparison in
// tokenAuth so we do not break legacy deployments.
func (a *APIServer) SetOTLPPathTokens(tokens map[connector.OTLPPathTokenScope]string) {
	a.otlpPathTokenMu.Lock()
	defer a.otlpPathTokenMu.Unlock()
	if tokens == nil {
		a.otlpPathTokens = nil
		return
	}
	cp := make(map[connector.OTLPPathTokenScope]otlpPathTokenEntry, len(tokens))
	for k, v := range tokens {
		cp[k] = otlpPathTokenEntry{token: v}
	}
	a.otlpPathTokens = cp
}

// SetHookAPITokens replaces the in-memory snapshot of connector-scoped hook
// API tokens. These tokens are narrower than gateway.token: tokenAuth accepts
// them only for the matching connector hook/notify routes.
func (a *APIServer) SetHookAPITokens(tokens map[string]string) {
	a.hookAPITokenMu.Lock()
	defer a.hookAPITokenMu.Unlock()
	if tokens == nil {
		a.hookAPITokens = nil
		return
	}
	cp := make(map[string]string, len(tokens))
	for k, v := range tokens {
		name := strings.ToLower(strings.TrimSpace(k))
		tok := strings.TrimSpace(v)
		if name != "" && tok != "" {
			cp[name] = tok
		}
	}
	a.hookAPITokens = cp
}

// SetHookRegistrationRepair wires the active Sidecar hook-guard registry into
// authenticated hook handling. Passing nil detaches the retiring API server
// before its guards stop, so a stale request cannot write through an old
// connector generation.
func (a *APIServer) SetHookRegistrationRepair(repair func(context.Context, string) error) {
	if a == nil {
		return
	}
	a.hookRegistrationRepairMu.Lock()
	a.hookRegistrationRepair = repair
	a.hookRegistrationRepairMu.Unlock()
}

func (a *APIServer) ensureHookRegistration(ctx context.Context, connectorName string) error {
	if a == nil {
		return nil
	}
	a.hookRegistrationRepairMu.RLock()
	repair := a.hookRegistrationRepair
	a.hookRegistrationRepairMu.RUnlock()
	if repair == nil {
		return nil
	}
	return repair(ctx, connectorName)
}

// otlpPathTokenStatMinInterval bounds secure file revalidation on the hot
// auth-check path. We reopen the token at most once per scope per this
// interval; in between, every request reuses the cached entry
// without any system call. 1s is short enough that a rotated token
// is picked up within the human-perceptible window (operators don't
// expect "rotate then immediately retry" to succeed without a brief
// delay) and long enough to keep the per-request cost on the hot
// path effectively free.
const otlpPathTokenStatMinInterval = 1 * time.Second

// lookupOTLPPathToken returns the per-source scoped OTLP path-token
// for *source*, or "" when no token has been provisioned for that
// source. *source* is the URL segment from
// /otlp/<source>/<token>/v1/<signal>; it is matched against the
// closed allow-list of known OTLPPathTokenScope values so an
// attacker cannot trigger a map lookup against arbitrary scopes.
//
// Three refresh triggers:
//
//   - F4 boot-race: empty in-memory map, on-disk file exists →
//     lazy load on miss.
//   - Rotation/replacement: bounded secure reload observes current content,
//     including same-mtime atomic replacement and delete+recreate.
//   - Reload error / disappearance: file removed → drop the
//     in-memory entry so the next request 401s instead of
//     authenticating a stale token forever.
//
// All three refreshes share the same per-scope validation deadline
// (otlpPathTokenLastStatAt) so a hostile or noisy caller cannot turn the auth
// path into a disk-stampede primitive. A second, independent reload deadline
// must not override a due validation and return a credential that has been
// removed from disk.
// Unknown scopes never trigger disk I/O.
func (a *APIServer) lookupOTLPPathToken(source string) string {
	scope := connector.OTLPPathTokenScope(source)

	// Fast path: read under RLock and decide whether validation is due.
	// The validation throttle (otlpPathTokenLastStatAt) is checked for
	// BOTH cache-hit and cache-miss cases — a missing token file
	// for a known scope must not turn into one file open per request,
	// or a hostile caller probing /otlp/<scope>/<random>/v1/*
	// before any operator-side setup mints the on-disk token can
	// weaponise the auth check into a per-request disk syscall.
	a.otlpPathTokenMu.RLock()
	var (
		cached       otlpPathTokenEntry
		haveCached   bool
		statDueScope bool
	)
	if a.otlpPathTokens != nil {
		cached, haveCached = a.otlpPathTokens[scope]
	}
	lastStat := a.otlpPathTokenLastStatAt[scope]
	statDueScope = lastStat.IsZero() || time.Since(lastStat) >= otlpPathTokenStatMinInterval
	a.otlpPathTokenMu.RUnlock()

	// Steady-state hot path: cached, fresh-enough, no stat due.
	if haveCached && cached.token != "" && !statDueScope {
		return cached.token
	}

	// Throttled miss path: we statted this exact scope recently
	// and the cache is still empty (or never seen). Another stat
	// inside the refractory window would return the same "no
	// file" answer, so skip the syscall entirely and serve the
	// equivalent empty result. !statDueScope implies !lastStat.IsZero(),
	// and lastStat is only populated below AFTER IsValidOTLPScope
	// passes, so this branch cannot be reached for an unknown
	// scope — keeping the closed-allow-list discipline intact.
	if !statDueScope && (!haveCached || cached.token == "") {
		return ""
	}

	if !connector.IsValidOTLPScope(scope) {
		return ""
	}
	dataDir := a.configDataDir()
	if dataDir == "" {
		// No data dir wired (early-boot / test). Return whatever
		// was set via SetOTLPPathTokens; we cannot stat the disk.
		if haveCached {
			return cached.token
		}
		return ""
	}

	a.otlpPathTokenMu.Lock()
	defer a.otlpPathTokenMu.Unlock()

	// Re-read cache after upgrading the lock — another goroutine
	// may have already done the work we were about to do.
	cached = otlpPathTokenEntry{}
	haveCached = false
	if a.otlpPathTokens != nil {
		if e, ok := a.otlpPathTokens[scope]; ok {
			cached = e
			haveCached = e.token != ""
		}
	}
	// Re-check the authoritative validation deadline after upgrading the lock.
	// Another goroutine may have securely refreshed (or revoked) this scope while
	// we waited. In that case its cache result is current and no second disk read
	// is needed. If validation is still due, no independent throttle may return a
	// cached credential before the secure load below.
	if last := a.otlpPathTokenLastStatAt[scope]; !last.IsZero() &&
		time.Since(last) < otlpPathTokenStatMinInterval {
		if haveCached {
			return cached.token
		}
		return ""
	}

	// Securely reopen and reload the file whenever the bounded stat interval
	// expires. LoadOTLPPathToken uses Lstat, rejects symlinks/non-regular files,
	// validates ownership/permissions, verifies the opened file is the same
	// inode, and validates the complete token content. This intentionally does
	// not use mtime as identity: same-mtime atomic replacement and
	// delete+recreate must rotate the cached credential.
	if a.otlpPathTokenLastStatAt == nil {
		a.otlpPathTokenLastStatAt = make(map[connector.OTLPPathTokenScope]time.Time)
	}
	a.otlpPathTokenLastStatAt[scope] = time.Now()

	tok, err := connector.LoadOTLPPathToken(dataDir, scope)
	// A credential every local account could read is not drift: the value
	// may be copied, so the cached token is dropped below (GAP-0566).
	if err != nil && connector.IsManagedPermissionDrift(err) && !errors.Is(err, connector.ErrCredentialDisclosed) && haveCached {
		// Owner or writer drift on the token file is not a reason to fail
		// every OTLP request: keep the cached token and let the guardian
		// republish the file.
		reportTokenDriftAccepted("otlp:"+string(scope), err)
		return cached.token
	}
	if err != nil || tok == "" {
		// Read failed after a successful stat: race with rotation
		// rename, or unreadable file. Drop the cache so we don't
		// keep authenticating a token that can no longer be
		// verified against disk.
		if a.otlpPathTokens != nil {
			delete(a.otlpPathTokens, scope)
		}
		return ""
	}
	if a.otlpPathTokens == nil {
		a.otlpPathTokens = make(map[connector.OTLPPathTokenScope]otlpPathTokenEntry)
	}
	a.otlpPathTokens[scope] = otlpPathTokenEntry{token: tok}
	return tok
}

func (a *APIServer) hookAPITokenMatches(connectorName, presented string) bool {
	name := strings.ToLower(strings.TrimSpace(connectorName))
	presented = strings.TrimSpace(presented)
	// until 1.1: the hook token an upgraded host keeps for a connector 1.0.4
	// removed (OpenHands) authenticates nothing; old hooks reach the route
	// that blocks them whatever the token.
	if name == "" || presented == "" || connector.IsRemovedConnector(name) {
		return false
	}

	dataDir := a.configDataDir()
	// A removed connector whose token file its teardown could not delete:
	// the hook registration is gone, so the credential is refused while the
	// removal is retried (GAP-0858).
	if connector.HookAPITokenRevoked(dataDir, name) {
		return false
	}
	if dataDir == "" {
		a.hookAPITokenMu.RLock()
		cached := ""
		if a.hookAPITokens != nil {
			cached = a.hookAPITokens[name]
		}
		a.hookAPITokenMu.RUnlock()
		return cached != "" && constantTimeStringMatch(presented, cached)
	}
	tok, err := connector.LoadHookAPIToken(dataDir, name)
	// A credential every local account could read is not drift: the value
	// may be copied, so the cached token is dropped below (GAP-0566).
	if err != nil && connector.IsManagedPermissionDrift(err) && !errors.Is(err, connector.ErrCredentialDisclosed) {
		// Owner or writer drift on the token file must not reject every hook
		// request: keep authenticating against the cached token and let the
		// guardian republish the file.
		a.hookAPITokenMu.RLock()
		cached := ""
		if a.hookAPITokens != nil {
			cached = a.hookAPITokens[name]
		}
		a.hookAPITokenMu.RUnlock()
		if cached != "" {
			reportTokenDriftAccepted("hook:"+name, err)
			return constantTimeStringMatch(presented, cached)
		}
	}
	if err != nil || tok == "" {
		a.hookAPITokenMu.Lock()
		if a.hookAPITokens != nil {
			delete(a.hookAPITokens, name)
		}
		a.hookAPITokenMu.Unlock()
		return false
	}
	a.hookAPITokenMu.Lock()
	if a.hookAPITokens == nil {
		a.hookAPITokens = map[string]string{}
	}
	a.hookAPITokens[name] = tok
	a.hookAPITokenMu.Unlock()
	return constantTimeStringMatch(presented, tok)
}

var tokenDriftAcceptedOnce sync.Map

// reportTokenDriftAccepted logs, once per token and reason, that a token
// file's permission drift was accepted and the cached token kept.
func reportTokenDriftAccepted(token string, err error) {
	reason := err.Error()
	if _, seen := tokenDriftAcceptedOnce.LoadOrStore(token+"\x00"+reason, struct{}{}); seen {
		return
	}
	managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
		"object": "token " + token,
		"reason": reason,
		"action": "cached token kept; guardian republishes",
	})
}

func (a *APIServer) hookTokenScopeForPath(path string) (string, bool) {
	if name, ok := strings.CutPrefix(path, enterprisepolicy.ForeignHookSessionPathPrefix); ok && name != "" && !strings.Contains(name, "/") {
		if a.connectorRegistry != nil {
			_, found := a.connectorRegistry.Get(name)
			return name, found
		}
		_, found := sharedDefaultRegistry().Get(name)
		return name, found
	}
	if path == "/api/v1/codex/notify" {
		return "codex", true
	}
	if a.connectorRegistry != nil {
		for _, name := range a.connectorRegistry.Names() {
			conn, ok := a.connectorRegistry.Get(name)
			if !ok {
				continue
			}
			he, ok := conn.(connector.HookEndpoint)
			if ok && he.HookAPIPath() == path {
				return strings.ToLower(name), true
			}
		}
		return "", false
	}
	// Legacy/test boot still registers every built-in HookEndpoint. Resolve
	// authentication from that same reviewed built-in roster so a newly added
	// connector route cannot silently accept only the master token.
	registry := sharedDefaultRegistry()
	for _, name := range registry.Names() {
		conn, ok := registry.Get(name)
		if !ok {
			continue
		}
		if endpoint, ok := conn.(connector.HookEndpoint); ok && endpoint.HookAPIPath() == path {
			return strings.ToLower(name), true
		}
	}
	return "", false
}

func (a *APIServer) SetHILTApprovalManager(m *HILTApprovalManager) {
	a.hilt = m
}

// SetAIDiscoveryService wires the continuous AI discovery service so
// the API can answer /v1/ai/* endpoints from a live store. Safe to
// call with nil — endpoint handlers short-circuit on a nil service.
func (a *APIServer) SetAIDiscoveryService(svc *inventory.ContinuousDiscoveryService) {
	if a == nil {
		return
	}
	a.aiDiscoveryMu.Lock()
	a.aiDiscovery = svc
	a.aiDiscoveryMu.Unlock()
}

// leaseAIDiscovery pins the current discovery service for one complete API
// handler. Config reload publishes the replacement with the write lock, so it
// waits for handlers using the old service/store before canceling that service
// and allowing its Run defer to close inventory.db.
// SetAIRuntimeService wires the runtime planes into the API. Safe to call
// with nil: the planes are opt-in, and a nil service is the disabled state the
// handler reports rather than an error.
func (a *APIServer) SetAIRuntimeService(svc *sensor.Service) {
	if a == nil {
		return
	}
	a.aiRuntimeMu.Lock()
	a.aiRuntime = svc
	a.aiRuntimeMu.Unlock()
}

func (a *APIServer) leaseAIRuntime() (*sensor.Service, func()) {
	if a == nil {
		return nil, func() {}
	}
	a.aiRuntimeMu.RLock()
	return a.aiRuntime, a.aiRuntimeMu.RUnlock
}

func (a *APIServer) leaseAIDiscovery() (*inventory.ContinuousDiscoveryService, func()) {
	if a == nil {
		return nil, func() {}
	}
	a.aiDiscoveryMu.RLock()
	return a.aiDiscovery, a.aiDiscoveryMu.RUnlock
}

// SetNotifier wires the user-session OS notifier dispatcher used by
// the hook handlers to surface block / would-block / approval-pending
// events. Safe to call with nil — the dispatcher's methods short-
// circuit on nil so callers do not need to guard each emission site.
func (a *APIServer) SetNotifier(n *notifier.Dispatcher) {
	a.notifier = n
}

// SetWebhookSource wires the gateway's current webhook dispatcher into the
// connector-hook handlers. A func is stored because a config reload swaps
// the dispatcher.
func (a *APIServer) SetWebhookSource(source func() *WebhookDispatcher) {
	a.webhookSource = source
}

// dispatchHookBlockWebhook sends an enforced connector-hook block to the
// configured webhooks. Only the LLM proxy, watcher and health paths used to
// dispatch, so blocks on the per-user hook connectors reached no webhook
// (GAP-1145). Dispatch redacts the reason and applies severity, event and
// cooldown filters. The redacted reason alone did not say which rule fired
// (GAP-1351), so the details also carry rule=<ids> and the generic payload
// names the rules the way the agent message does ("rule ID: Title", titles
// only from the compiled-in catalog or a loaded rule pack). The payload also
// names the account, agent identity and profile of the request (GAP-0144). A
// managed deployment keeps the historical payload.
func (a *APIServer) dispatchHookBlockWebhook(ctx context.Context, connectorName, toolName, hookEvent, severity, reason string, ruleIDs []string) {
	if a == nil || a.webhookSource == nil {
		return
	}
	webhooks := a.webhookSource()
	if webhooks == nil {
		return
	}
	target := strings.TrimSpace(toolName)
	if target == "" {
		target = hookEvent
	}
	event := audit.Event{
		Timestamp: time.Now().UTC(),
		Action:    string(audit.ActionBlock),
		Target:    target,
		Actor:     "defenseclaw-hook",
		Details:   fmt.Sprintf("connector=%s event=%s reason=%s", connectorName, hookEvent, reason),
		Severity:  severity,
		Connector: connectorName,
	}
	if !managedEnterpriseActive.Load() {
		if ids := webhookRuleIDs(ruleIDs); ids != "" {
			event.Details = fmt.Sprintf("connector=%s event=%s rule=%s reason=%s", connectorName, hookEvent, ids, reason)
		}
		event.Structured = map[string]any{webhookAttributionKey: webhookAttributionFor(ctx)}
		if rules := agentMatchedRules(reason); rules != "" {
			event.Structured[webhookRuleKey] = rules
		}
	}
	webhooks.Dispatch(event)
}

// webhookRuleIDs joins the rule IDs of a hook verdict for the webhook
// details; anything that is not a plain rule identifier is dropped.
func webhookRuleIDs(ruleIDs []string) string {
	var ids []string
	for _, id := range ruleIDs {
		id = strings.TrimSpace(id)
		if agentRuleIDPattern.MatchString(id) && len(ids) < 5 {
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ",")
}

// connectorName reads the two connector fields of the live configuration.
// It copies nothing: on a server with no sidecar snapshot,
// runtimeConfigSnapshot copies the whole configuration through JSON, and an
// inspect call asks for the name three times (rel-1-0-10:GAP-1472).
func (a *APIServer) connectorName() string {
	if a == nil {
		return connectorNameForConfig(nil)
	}
	if a.configSnapshot != nil {
		return connectorNameForConfig(a.configSnapshot())
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return connectorNameForConfig(a.scannerCfg)
}

func connectorNameForConfig(cfg *config.Config) string {
	if cfg != nil {
		if c := strings.TrimSpace(cfg.Guardrail.Connector); c != "" {
			return strings.ToLower(c)
		}
		if c := strings.TrimSpace(string(cfg.Claw.Mode)); c != "" {
			return strings.ToLower(c)
		}
	}
	return "unknown"
}

// SetGenerationSource connects the API server to the sidecar's live
// configuration generation.
func (a *APIServer) SetGenerationSource(source func() *Generation) {
	if a == nil {
		return
	}
	a.generationSource = source
}

func (a *APIServer) generation() *Generation {
	if a == nil || a.generationSource == nil {
		return nil
	}
	return a.generationSource()
}

// preparedPolicy returns the OPA queries decisions evaluate: the live
// generation's, or for an API server without one, queries prepared once
// from its start-time policy_dir.
func (a *APIServer) preparedPolicy(ctx context.Context) (*policy.Prepared, error) {
	return a.preparedPolicyForGeneration(ctx, a.decisionGeneration(ctx))
}

// pinRequestGeneration pins the API server's published generation on r for
// a request no profile resolution pinned (GAP-0455).
func (a *APIServer) pinRequestGeneration(r *http.Request) *http.Request {
	if g := a.generation(); g.published() {
		return r.WithContext(withPinnedGeneration(r.Context(), g))
	}
	return r
}

func (a *APIServer) preparedPolicyForGeneration(ctx context.Context, g *Generation) (*policy.Prepared, error) {
	if a.generationSource != nil {
		if g == nil {
			return nil, errors.New("policy is not loaded")
		}
		if g.OPA == nil {
			if g.opaError != "" {
				return nil, errors.New(g.opaError)
			}
			if a.scannerCfg != nil && !a.scannerCfg.SecureClientIntegration() {
				return nil, policy.ErrNoModules
			}
			return nil, errors.New("policy is not loaded")
		}
		return g.OPA, nil
	}
	a.ownPolicyOnce.Do(func() {
		a.ownPolicy, a.ownPolicyErr = policy.Prepare(ctx, a.scannerCfg.PolicyDir)
	})
	return a.ownPolicy, a.ownPolicyErr
}

// SetPolicyReloader registers a callback that atomically reloads the
// shared OPA policy engine.  It is called by the /policy/reload handler.
func (a *APIServer) SetPolicyReloader(fn func() error) {
	a.policyReloader = fn
}

// SetRecordedGenerationReloader sets the managed /policy/reload. It returns
// an error wrapping errNoRecordedGeneration when nothing the lifecycle
// recorded is waiting to load.
func (a *APIServer) SetRecordedGenerationReloader(fn func() error) {
	a.recordedGenerationReloader = fn
}

// SetConnectorRegistry attaches the connector registry so the
// /v1/connectors endpoint can list available connectors.
func (a *APIServer) SetConnectorRegistry(reg *connector.Registry) {
	a.connectorRegistry = reg
}

// SetRouteOnly installs the route-only server for hook connectors.
func (a *APIServer) SetRouteOnly(s *routeOnlyServer) {
	if s != nil {
		s.api = a
	}
	a.routeOnly.Store(s)
}

// SetFleetAPI registers the Edge Connector fleet management API so its
// routes are mounted when the HTTP server starts.
func (a *APIServer) SetFleetAPI(api *fleet.API) {
	if a == nil {
		return
	}
	a.fleetAPI = api
}

// hookHandlers maps connector names to their gateway-side HTTP handlers.
// connectorHookHandlerByName is the registry that lets api.go map a
// connector name to the http.HandlerFunc that owns its hook endpoint.
// Plan C1 / S2.4: registration is data-driven so adding a new
// connector no longer requires editing the switch in
// registerConnectorHookRoutes; the gateway package populates this
// map in api.go's init() (see the bottom of this file).
//
// The handler bodies still live in the gateway package because they
// reach into APIServer state (logger, otel, config, redactor). The
// HookEndpoint interface in the connector package supplies the path;
// the map below supplies the handler. Together they encode the
// "what" (route) on the connector side and the "how" (gateway-level
// state plumbing) on this side, with no name-cased switch in either.
var connectorHookHandlerByName = map[string]func(*APIServer) http.HandlerFunc{}

// registerHookHandler is the registration entry point used by
// gateway-package init() blocks. Idempotent — duplicate registration
// for the same name overwrites; the last-writer-wins semantics keeps
// test fixtures hermetic when they swap a stub handler in.
func registerHookHandler(name string, factory func(*APIServer) http.HandlerFunc) {
	connectorHookHandlerByName[name] = factory
}

// registerConnectorHookRoutes dynamically registers hook endpoints for
// connectors that implement the HookEndpoint interface and have a
// matching gateway-side handler factory in connectorHookHandlerByName.
//
// Plan C1: when a connector is in the registry but has no factory,
// we log and skip rather than fall back to a hardcoded path — that
// way an out-of-tree connector can ship without forcing a gateway
// rebuild, and a misnamed factory fails loud (logged) rather than
// silent (a 404 at request time).
//
// The optional wrap argument lets callers wrap each registered handler
// in middleware (e.g. perIPRateLimiter) so a compromised remote caller
// can't blast the connector hook surface. Loopback is exempt inside
// perIPRateLimiter, so legitimate local agent traffic is unaffected.
func (a *APIServer) registerConnectorHookRoutes(mux *http.ServeMux, wrap ...func(http.Handler) http.Handler) {
	register := func(path string, h http.Handler) {
		for _, mw := range wrap {
			if mw != nil {
				h = mw(h)
			}
		}
		mux.Handle(path, h)
	}

	if a.connectorRegistry == nil {
		// The sidecar always plumbs the registry (SetConnectorRegistry);
		// without one there is no connector to serve a hook route for.
		return
	}

	for _, name := range a.connectorRegistry.Names() {
		if connector.ConnectorSupportOnHostOS(name).Status == connector.PlatformUnsupported {
			continue
		}
		conn, ok := a.connectorRegistry.Get(name)
		if !ok {
			continue
		}
		he, ok := conn.(connector.HookEndpoint)
		if !ok {
			continue
		}
		factory, ok := connectorHookHandlerByName[name]
		if !ok {
			fmt.Fprintf(os.Stderr,
				"[api] connector %q implements HookEndpoint but no gateway handler is registered; skipping route %s\n",
				name, he.HookAPIPath())
			continue
		}
		path := he.HookAPIPath()
		register(path, http.HandlerFunc(factory(a)))
		fmt.Fprintf(os.Stderr, "[api] registered hook endpoint: %s → %s\n", name, path)
	}
}

// NewAPIServer creates the REST API server bound to the given address.
func NewAPIServer(addr string, health *SidecarHealth, client *Client, store *audit.Store, logger *audit.Logger, cfg ...*config.Config) *APIServer {
	s := newAPIServer(addr, health, client, store, logger, cfg...)
	if s.scannerCfg != nil {
		s.initGuardrailProfiles(s.scannerCfg)
	}
	return s
}

// newAPIServer is NewAPIServer without the guardrail profile set: the sidecar
// hands the API the set of its current generation instead of deriving every
// profile a second time (GAP-0276).
func newAPIServer(addr string, health *SidecarHealth, client *Client, store *audit.Store, logger *audit.Logger, cfg ...*config.Config) *APIServer {
	s := &APIServer{
		addr:   addr,
		health: health,
		client: client,
		store:  store,
		logger: logger,
	}
	if len(cfg) > 0 {
		s.scannerCfg = cfg[0]
	}
	if logger != nil {
		// Secret flow tracking: write each shadow hit to the audit log (the
		// in-memory explain ring does not survive a restart).
		SetSecretFlowAuditSink(func(ctx context.Context, r FlowAuditRecord) {
			defer func() { _ = recover() }()
			_ = logger.LogActionCtxSeverity(ctx, string(audit.ActionGuardrailInspection), "secret-flow:shadow", r.Details(), "INFO")
		})
	}
	return s
}

// SetConfigRuntime connects configuration mutations to ConfigManager and the
// authoritative live sidecar snapshot.
func (a *APIServer) SetConfigRuntime(reload func(context.Context, string) error, snapshot func() *config.Config) {
	if a == nil {
		return
	}
	a.configReloader = reload
	a.configSnapshot = snapshot
}

// SetAIDEndpointState wires /health to the ConfigManager's AI Defense
// generation source and endpoint config poll state.
func (a *APIServer) SetAIDEndpointState(state func() (string, *aidEndpointPollResult)) {
	if a == nil {
		return
	}
	a.aidEndpointState = state
}

// SetShutdownRequester wires the local management shutdown endpoint to the
// owning Sidecar. The callback must be non-blocking; Sidecar supplies its
// context cancel function so every subsystem gets its normal drain path.
func (a *APIServer) SetShutdownRequester(request func()) {
	if a == nil {
		return
	}
	a.shutdownRequester = request
}

// SetMCPAdmissionPending wires the install watcher's pending-admission
// check (GAP-0112). Call it before the server starts.
func (a *APIServer) SetMCPAdmissionPending(pending func(connector, server, home, cwd string) (string, bool)) {
	if a == nil {
		return
	}
	a.mcpAdmissionPending = pending
}

// SetMCPAdmissionStatus wires the watcher's current admission state.
func (a *APIServer) SetMCPAdmissionStatus(status func(connector, server, home, cwd string) watcher.MCPAdmissionStatus) {
	if a == nil {
		return
	}
	a.mcpAdmissionStatus = status
}

// SetMCPPublished wires the install watcher's check that a definition the
// caller's agent runs is one it admits (GAP-0686). Call it before the server
// starts.
func (a *APIServer) SetMCPPublished(published func(connector, server, home, cwd, digest string) watcher.MCPPublication) {
	if a == nil {
		return
	}
	a.mcpPublished = published
}

// SetMCPRefreshBeforeCall wires the refresh of the enrolled users' MCP
// servers before an MCP tool call (GAP-0216). Call it before the server
// starts.
func (a *APIServer) SetMCPRefreshBeforeCall(refresh func(ctx context.Context, connector string) error) {
	if a == nil {
		return
	}
	a.mcpRefreshBeforeCall = refresh
}

func (a *APIServer) runtimeConfigSnapshot() *config.Config {
	if a == nil {
		return nil
	}
	if a.configSnapshot != nil {
		return a.configSnapshot()
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return cloneConfig(a.scannerCfg)
}

// servesOpenClawRoutes reports whether Run registers the routes that proxy
// the OpenClaw gateway RPCs (/skill/*, /plugin/*, /skills, /mcps,
// /tools/catalog): only when openclaw is an active connector, and never on a
// standalone enterprise deployment, which does not run OpenClaw. The Secure
// Client path keeps its route set unchanged. An OpenClaw connector change restarts the
// API listener so its route set follows the active config.
func (a *APIServer) servesOpenClawRoutes() bool {
	cfg := a.runtimeConfigSnapshot()
	switch {
	case cfg == nil || cfg.StandaloneEnterprise():
		return false
	case cfg.SecureClientIntegration():
		return true
	}
	return slices.Contains(cfg.ActiveConnectors(), "openclaw")
}

// Run starts the HTTP server and blocks until ctx is cancelled.
// listenWithRetry binds a TCP listener on addr, retrying briefly while the
// address is still in use. It exists for the `setup --restart` window: the old
// gateway is terminated and a fresh one is spawned immediately, and the OS can
// hold the previous listening socket for a short interval after the process
// exits (most visibly on Windows, where the bind fails with "Only one usage of
// each socket address ... permitted"). Retrying within a bounded budget lets the
// kernel reclaim the port so the restarted gateway can bind it. Non-address-in-use
// errors and context cancellation return immediately.
func listenWithRetry(ctx context.Context, addr string, budget time.Duration) (net.Listener, error) {
	return listenWithRetryNotingHeld(ctx, addr, budget, nil, nil)
}

// listenWithRetryNotingHeld is listenWithRetry that sets *held when any
// attempt found the address held (a bind conflict), even if a later one won,
// and calls onHeld (when set) with the error of every such attempt.
func listenWithRetryNotingHeld(ctx context.Context, addr string, budget time.Duration, held *bool, onHeld func(error)) (net.Listener, error) {
	deadline := time.Now().Add(budget)
	for attempt := 1; ; attempt++ {
		ln, err := apiListenTCP(ctx, addr)
		if err == nil {
			return ln, nil
		}
		if isBindConflict(err) {
			if held != nil {
				*held = true
			}
			if onHeld != nil {
				onHeld(err)
			}
		}
		if !isBindConflict(err) || time.Now().After(deadline) || ctx.Err() != nil {
			if isBindConflict(err) {
				return nil, describeBindConflict(addr, err)
			}
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "[sidecar-api] %s unavailable (%v), retrying bind (attempt %d)\n", addr, err, attempt)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// isAddrInUse reports whether err is an "address already in use" bind failure on
// any platform. Modern Go maps Windows WSAEADDRINUSE (10048) to syscall.EADDRINUSE,
// but the human-readable text is matched too as a cross-version guard.
func isAddrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

// retriesHeldAPIPortWithoutHookSocket reports whether this gateway keeps
// retrying a held API port although it serves no hook socket: only the
// standalone profile on a platform without the socket (Windows). Secure
// Client and per-user gateways keep ending Run after the bind budget.
func (a *APIServer) retriesHeldAPIPortWithoutHookSocket() bool {
	return heldAPIPortRetriedWithoutHookSocket && a.scannerCfg != nil && a.scannerCfg.StandaloneEnterprise()
}

// apiPortHeld reports whether the first bind failed because another process
// holds the API port, so Run keeps retrying the bind instead of returning.
// Beside "address in use", a Windows standalone gateway also retries the
// "forbidden by its access permissions" failure (WSAEACCES) that Windows
// returns when another account holds the port on the wildcard address
// (0.0.0.0 or [::]): the gateway service account cannot bind 127.0.0.1
// under another account's wildcard listener, so that is a held port too.
func (a *APIServer) apiPortHeld(hasHookSocket bool, err error) bool {
	if hasHookSocket {
		return isAddrInUse(err)
	}
	if !a.retriesHeldAPIPortWithoutHookSocket() {
		return false
	}
	return isAddrInUse(err) || isAPIPortHeldByAnotherAccount(err)
}

// isBindConflict reports a bind failure worth retrying: the address is in use,
// or Windows refused it with WSAEACCES, which is what a port inside an
// excluded range (Hyper-V, WinNAT, Docker reservations) or a port another
// service holds exclusively returns.
func isBindConflict(err error) bool {
	return isAddrInUse(err) || isBindAccessDenied(err)
}

func isBindAccessDenied(err error) bool {
	const wsaeacces = 10013
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == wsaeacces {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "forbidden by its access permissions")
}

// describeBindConflict turns a final bind conflict into an error that names
// the cause and the remedy, and reports it once as a missing prerequisite.
func describeBindConflict(addr string, err error) error {
	reason := "address in use by another process"
	remedy := "stop the other listener or change gateway.api_port"
	if isBindAccessDenied(err) {
		reason = "port is reserved (excluded port range) or held by another account"
		remedy = "check `netsh int ipv4 show excludedportrange protocol=tcp` and move gateway.api_port out of the range"
	}
	managed.EmitResilienceEvent(managed.MarkerPrereq, map[string]string{
		"subsystem": "api",
		"addr":      addr,
		"reason":    reason,
		"remedy":    remedy,
	})
	return fmt.Errorf("%s (%s; %s): %w", reason, addr, remedy, err)
}

func (a *APIServer) Run(ctx context.Context) error {
	a.startPendingHookRecovery(ctx)
	mux := http.NewServeMux()
	mux.HandleFunc(enterprisepolicy.ForeignHookSessionPathPrefix+"{connector}", a.handleForeignHookSession)
	mux.HandleFunc("/health", a.handleHealth)
	mux.HandleFunc("/status", a.handleStatus)
	mux.HandleFunc("/api/v1/admin/shutdown", a.handleShutdown)
	if a.servesOpenClawRoutes() {
		// These routes proxy the OpenClaw gateway RPCs.
		mux.HandleFunc("/skill/disable", a.handleSkillDisable)
		mux.HandleFunc("/skill/enable", a.handleSkillEnable)
		mux.HandleFunc("/plugin/disable", a.handlePluginDisable)
		mux.HandleFunc("/plugin/enable", a.handlePluginEnable)
		// Secure Client keeps the config.patch bridge (issue #1092).
		if a.managedAIDOnly() {
			mux.HandleFunc("/config/patch", a.handleConfigPatch)
		}
		mux.HandleFunc("/skills", a.handleSkills)
		mux.HandleFunc("/mcps", a.handleMCPs)
		mux.HandleFunc("/tools/catalog", a.handleToolsCatalog)
	}
	mux.HandleFunc("/scan/result", a.handleScanResult)
	mux.HandleFunc("/enforce/block", a.handleEnforceBlock)
	mux.HandleFunc("/enforce/allow", a.handleEnforceAllow)
	mux.HandleFunc("/enforce/blocked", a.handleEnforceBlocked)
	mux.HandleFunc("/enforce/allowed", a.handleEnforceAllowed)
	mux.HandleFunc("/alerts", a.handleAlerts)
	mux.HandleFunc("/audit/event", a.handleAuditEvent)
	mux.HandleFunc("/usage", a.handleUsage)
	mux.HandleFunc("/policy/evaluate", a.handlePolicyEvaluate)
	mux.HandleFunc("/policy/reload", a.handlePolicyReload)
	mux.HandleFunc("/v1/skill/scan", a.handleSkillScan)
	mux.HandleFunc("/v1/plugin/scan", a.handlePluginScan)
	mux.HandleFunc("/v1/mcp/scan", a.handleMCPScan)
	mux.HandleFunc("/v1/skill/fetch", a.handleSkillFetch)
	mux.HandleFunc("/v1/guardrail/event", a.handleGuardrailEvent)
	mux.HandleFunc("/v1/guardrail/evaluate", a.handleGuardrailEvaluate)
	mux.HandleFunc("/v1/guardrail/config", a.handleGuardrailConfig)
	mux.HandleFunc("/v1/guardrail/secret-flow", a.handleSecretFlow)
	// Secure Client serves none of the identity routes (issue #1092).
	if !a.managedAIDOnly() {
		mux.HandleFunc("/api/v1/guardrail/profiles/resolve", awaitConfigReload(a.handleGuardrailProfileResolve))
		// enterprise identity refresh (root or SYSTEM, managed only).
		mux.HandleFunc(identityRefreshPath, awaitConfigReload(a.handleIdentityRefresh))
		// Local Emergency Stop status/write/reload/enforcement routes (excluded on Secure Client in M1-M4).
		mux.HandleFunc(emergencyStopAPIPath, a.handleEmergencyStop)
		mux.HandleFunc(emergencyStopAdminReloadPath, a.handleEmergencyStopReload)
		mux.HandleFunc(managedEmergencyStopEnforcementPath, a.handleManagedEmergencyStopEnforcement)
	}
	mux.HandleFunc("/api/v1/acp/challenge", a.handleACPChallenge)
	mux.HandleFunc("/api/v1/acp/evaluate", a.handleACPEvaluate)
	mux.HandleFunc("/v1/acp/catalog", a.handleACPCatalog)
	mux.HandleFunc("/v1/acp/profiles", a.handleACPProfiles)
	// Provider configuration belongs to the management API so hook-only
	// deployments can inspect and reload it without enabling the proxy listener.
	a.registerProviderRoutes(mux)
	// /api/v1/inspect/* and /api/v1/{connector}/hook are both in the
	// agent's critical path: every connector hook (claude-code-hook,
	// codex-hook, cursor-hook, ...) hits one of them. Wrap them in a
	// shared per-IP token bucket so a misbehaving or compromised
	// REMOTE caller can never blast the path. Loopback callers
	// (the gateway's own hooks) are exempt inside perIPRateLimiter,
	// so a legitimate local agent doesn't self-throttle.
	hookLimiter := perIPRateLimiter(20, 40)
	inspectMux := http.NewServeMux()
	inspectMux.HandleFunc("/api/v1/inspect/tool", a.handleInspectTool)
	inspectMux.HandleFunc("/api/v1/inspect/request", a.handleInspectRequest)
	inspectMux.HandleFunc("/api/v1/inspect/response", a.handleInspectResponse)
	inspectMux.HandleFunc("/api/v1/inspect/tool-response", a.handleInspectToolResponse)
	mux.Handle("/api/v1/inspect/", hookLimiter(a.guardrailProfileInspectMiddleware(inspectMux)))
	mux.HandleFunc("/api/v1/scan/code", a.handleCodeScan)
	mux.HandleFunc(openClawRuntimePath, a.handleOpenClawRuntime)
	mux.HandleFunc("/api/v1/network-egress", a.handleNetworkEgress)
	mux.HandleFunc("/api/v1/telemetry/canary", a.handleTelemetryCanary)
	mux.HandleFunc("/api/v1/watchdog/recovery", a.handleWatchdogRecovery)
	mux.HandleFunc(destinationtest.EndpointPath, a.handleObservabilityDestinationTestActivity)
	mux.HandleFunc(cliObservabilityV8Path, a.handleCLIObservabilityV8)
	mux.HandleFunc(alertAcknowledgementV8Path, a.handleAlertAcknowledgementV8)
	a.registerConnectorHookRoutes(mux, hookLimiter)
	a.registerAgentGatewayRoute(mux, false, hookLimiter)
	// OTLP-HTTP receiver for the three signal types codex
	// (via [otel.exporter.otlp-http]) and Claude Code (via
	// OTEL_EXPORTER_OTLP_ENDPOINT) post telemetry to. Body shape is
	// OTLP-JSON; tokenAuth + apiCSRFProtect protect the endpoints
	// the same way they protect /api/v1/codex/hook. See
	// internal/gateway/otel_ingest.go.
	mux.HandleFunc("/v1/logs", a.handleOTLPLogs)
	mux.HandleFunc("/v1/metrics", a.handleOTLPMetrics)
	mux.HandleFunc("/v1/traces", a.handleOTLPTraces)
	mux.HandleFunc("/otlp/", a.handleOTLPPathToken)
	mux.HandleFunc("/api/v1/agents/discovery", a.handleAgentDiscovery)
	if !a.managedAIDOnly() {
		mux.HandleFunc("/api/v1/agents/identities", a.handleAgentIdentities)
	}
	mux.HandleFunc("/api/v1/ai-usage", a.handleAIUsage)
	mux.HandleFunc("/api/v1/ai-usage/scan", a.handleAIUsageScan)
	mux.HandleFunc("/api/v1/ai-usage/discovery", a.handleAIUsageDiscovery)
	mux.HandleFunc("/api/v1/ai-usage/components", a.handleAIUsageComponents)
	if !a.managedAIDOnly() {
		mux.HandleFunc("/api/v1/ai-usage/ide-plugins", a.handleAIUsageIDEPlugins)
	}
	// Runtime planes. Registered under the ai-usage prefix so the whole of AI
	// discovery -- presence and behaviour -- reads as one surface.
	mux.HandleFunc("/api/v1/ai-usage/runtime", a.handleAIRuntime)
	mux.HandleFunc("/api/v1/ai-usage/runtime/scan", a.handleAIRuntimeScan)
	// Correlation graph endpoints expose the durable, evidence-backed identity
	// ledger. They remain behind the same bearer-token and CSRF middleware as
	// every other API route; handlers are read-only and accept exactly one
	// canonical anchor per request.
	mux.HandleFunc("/api/v1/correlation/graph", a.handleCorrelationGraphV8)
	mux.HandleFunc("/api/v1/correlation/explain", a.handleCorrelationExplainV8)
	mux.HandleFunc("/api/v1/correlation/timeline", a.handleCorrelationTimelineV8)
	mux.HandleFunc("/api/v1/correlation/conflicts", a.handleCorrelationConflictsV8)
	// Locations + history endpoints share the /api/v1/ai-usage/components/
	// prefix; the handlers parse {ecosystem}/{name}/{leaf} themselves.
	// Net/http's mux uses longest-prefix routing, so registering
	// /api/v1/ai-usage/components/ catches the deeper paths without
	// shadowing the bare /components endpoint above.
	mux.HandleFunc("/api/v1/ai-usage/components/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/locations"):
			a.handleAIUsageComponentLocations(w, r)
		case strings.HasSuffix(r.URL.Path, "/history"):
			a.handleAIUsageComponentHistory(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	// Confidence policy inspection + dry-run validate. Lets the
	// CLI ship `agent confidence policy {show, default, validate}`
	// without shelling into the sidecar host.
	mux.HandleFunc("/api/v1/ai-usage/confidence/policy", a.handleAIUsageConfidencePolicy)
	mux.HandleFunc("/api/v1/ai-usage/confidence/policy/validate", a.handleAIUsageConfidencePolicyValidate)
	// Codex agent-turn-complete notifier. The notify-bridge.sh shim
	// installed by the codex connector POSTs codex's JSON arg here
	// after every turn (see https://developers.openai.com/codex/
	// config-advanced). Audited as a structured event so the SIEM
	// can roll up turn counts + completion reasons per session.
	mux.HandleFunc("/api/v1/codex/notify", a.handleCodexNotify)
	mux.HandleFunc("/v1/connectors", a.handleConnectors)
	// Edge Connector fleet management API. Mounted when the fleet subsystem
	// is wired by the sidecar; skipped otherwise so un-configured gateways
	// don't expose the surface.
	if a.fleetAPI != nil {
		mux.Handle("/api/v1/fleet/", http.StripPrefix("/api/v1/fleet", a.fleetAPI.Handler()))
	}
	a.registerSandboxRoutes(mux)
	a.registerRoutingRoutes(mux)

	handler := apiBodyLimitMiddleware(mux, apiRequestBodyMaxBytes, otlpRequestBodyMaxBytes)
	handler = a.apiCSRFProtect(handler)
	handler = a.tokenAuth(handler)
	handler = a.metricsMiddleware(handler)
	var reg *AgentRegistry
	if a.scannerCfg != nil {
		reg = InstallSharedAgentRegistry(a.scannerCfg.Agent.ID, a.scannerCfg.Agent.Name)
	} else {
		reg = InstallSharedAgentRegistry("", "")
	}
	handler = CorrelationMiddleware(reg)(handler)
	// Route-only requests leave before Correlation, token auth, CSRF and
	// the body limit (DESIGN 16.1); everything else is untouched.
	handler = routeOnlyDispatch(a.routeOnly.Load, handler)
	// request-ID then scoped W3C extraction so generated hook spans retain the
	// agent parent without creating an unregistered SDK server span.
	masterToken := ""
	if a.scannerCfg != nil {
		masterToken = a.scannerCfg.Gateway.Token
	}
	handler = apiRequestIDMiddleware(handler, masterToken)
	handler = inboundTraceContextMiddleware(handler)

	baseCtx := ctx
	if managedHookSocketEnabled(a.scannerCfg) {
		// Off the verified hook socket a standalone gateway has no trusted
		// caller identity, so "~" must not resolve to its service account.
		baseCtx = withServiceAccountGateway(ctx)
	}
	srv := &http.Server{
		Addr:        a.addr,
		Handler:     handler,
		BaseContext: apiRequestBaseContext(baseCtx),
		ConnContext: acpPeerConnContext,
		// Slow-header and idle-connection bounds (no WriteTimeout: model
		// streams on /r/ and long hook answers stay open) (DESIGN 16.12).
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// A standalone hook sends the asset facts of its request in a header
		// (assetfacts.Header) that can pass the net/http default of 1 MiB.
		MaxHeaderBytes: assetfacts.MaxRequestHeaderBytes,
	}

	// Bind with a short retry instead of a bare ListenAndServe. During
	// `defenseclaw setup --restart` the previous gateway is terminated and a
	// fresh, guardrail-enabled gateway is spawned immediately. On Windows the
	// kernel can keep the old listening socket reserved for a brief interval
	// after the process exits ("Only one usage of each socket address ...
	// permitted"), so a naive bind in the new process loses the race, the hook
	// API never comes up, and every connector hook posting to this port fails.
	// Retrying for a few seconds lets the OS reclaim the port so the restarted
	// gateway binds the same address the agent's hooks call.
	//
	// Under systemd socket activation the listener is inherited instead: PID 1
	// holds 127.0.0.1:<port> across gateway restarts, so there is no window in
	// which a local user could bind it (acquireAPIListener).
	//
	// The standalone managed profile additionally serves the agent-facing
	// routes on a unix socket where each caller is identified by its
	// kernel-verified uid (see managed_hook_peer.go). A failure here leaves
	// the TCP API up; hooks that require the socket fail closed on their own.
	// The socket is bound and served before the TCP listener and does not
	// depend on it: without socket activation (macOS) a local user can hold
	// the TCP port while the gateway restarts, and that must not take the
	// socket — whose directory no standard user can write — down with it
	// for every user on the host. newManagedHookSocketServer returns no
	// server outside the standalone profile, so there the TCP bind below
	// behaves exactly as before.
	hookSrv, hookLn, hookErr := a.newManagedHookSocketServer(ctx, func(h http.Handler) http.Handler {
		h = a.metricsMiddleware(h)
		h = CorrelationMiddleware(reg)(h)
		h = requestIDMiddleware(h)
		return inboundTraceContextMiddleware(h)
	})
	apiDetails := map[string]interface{}{"addr": a.addr}
	if hookErr != nil {
		fmt.Fprintf(os.Stderr, "[sidecar-api] standalone hook socket unavailable: %v\n", hookErr)
		apiDetails["hook_socket_error"] = hookErr.Error()
	}

	// The Windows standalone hook reports the calls it refuses for an
	// unenrolled account here (GAP-1242); a no-op on every other profile.
	// It stops with this run of the API server, which waits, bounded, for
	// its last rows (GAP-1253).
	refusalCtx, stopRefusals := context.WithCancel(ctx)
	refusalsDone := make(chan struct{})
	defer func() {
		stopRefusals()
		select {
		case <-refusalsDone:
		case <-time.After(unenrolledRefusalStopTimeout):
		}
	}()
	go func() {
		defer close(refusalsDone)
		// A standard account's own `defenseclaw status` on the same
		// profile (GAP-0060); a no-op on every other one.
		ownStatusDone := make(chan struct{})
		go func() {
			defer close(ownStatusDone)
			a.serveOwnStatusPipe(refusalCtx)
		}()
		a.serveUnenrolledRefusals(refusalCtx)
		<-ownStatusDone
	}()

	errCh := make(chan error, 2)
	if hookSrv != nil {
		apiDetails["hook_socket"] = hookLn.Addr().String()
		go func() {
			fmt.Fprintf(os.Stderr, "[sidecar-api] standalone hook socket listening on %s\n", hookLn.Addr())
			if err := hookSrv.Serve(hookLn); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("hook socket: %w", err)
			}
		}()
	}

	serveTCP := func(ln net.Listener, portWasHeld bool) {
		if err := a.recordRuntimeAPIAddress(ln); err != nil {
			_ = ln.Close()
			errCh <- fmt.Errorf("record the running gateway listener: %w; check data directory permissions and run defenseclaw-gateway start", err)
			return
		}
		// The port is ours: a managed Windows gateway keeps its route epoch,
		// or rotates it before the first request when the port was held
		// during the restart (S1 DESIGN 17.1, 18.4, 19, 20.1).
		a.startRouteEpoch(portWasHeld)
		// OSS: a route key another account could have received is replaced
		// before the first request (S1 DESIGN 17.1).
		a.rotateRouteKeyAfterHeldPort()
		// OSS: route-only agents get the real route only now that the port
		// is ours; until then their render is parked (GAP-1133).
		a.routeOnlyPortOwned(true)
		go func() {
			fmt.Fprintf(os.Stderr, "[sidecar-api] listening on %s\n", a.addr)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}
	// tcpBound delivers a listener the standalone bind retry below won; it
	// stays nil (never ready) when the first bind succeeded.
	var tcpBound chan net.Listener
	retryCtx, stopRetry := context.WithCancel(ctx)
	defer stopRetry()
	// OSS: a render a crash, a forced stop or a logoff left in place points
	// the agents at a port this gateway does not hold yet; park it before
	// the bind, the real route follows once the port is ours (GAP-1133).
	a.parkRouteOnly("this gateway is starting and does not hold its API port yet")
	ln, lnErr := a.acquireAPIListener(ctx)
	switch {
	case lnErr == nil:
		serveTCP(ln, a.apiBindFoundHeld)
		a.health.SetAPI(StateRunning, "", apiDetails)
	case a.apiPortHeld(hookSrv != nil, lnErr) && ctx.Err() == nil:
		// Another process holds the TCP port. Keep serving the hook socket
		// (where there is one), report the API as failed, and take the port
		// when it is released instead of exiting into a restart loop that
		// also drops the socket, or (Windows standalone) leaving the service
		// running without its API.
		switch {
		case hookSrv != nil:
			fmt.Fprintf(os.Stderr, "[sidecar-api] %s is held by another process; the hook socket stays up while the API bind is retried: %v\n", a.addr, lnErr)
		case isAPIPortHeldByAnotherAccount(lnErr):
			fmt.Fprintf(os.Stderr, "[sidecar-api] the bind of %s is refused (another account listens on the wildcard address, or the port is in an excluded range); hooks fail closed while the API bind is retried: %v\n", a.addr, lnErr)
		default:
			fmt.Fprintf(os.Stderr, "[sidecar-api] %s is held by another process; hooks fail closed while the API bind is retried until the port is released: %v\n", a.addr, lnErr)
		}
		retryDetails := make(map[string]interface{}, len(apiDetails)+1)
		for key, value := range apiDetails {
			retryDetails[key] = value
		}
		retryDetails["tcp_bind_retrying"] = true
		a.health.SetAPI(StateError, lnErr.Error(), retryDetails)
		tcpBound = make(chan net.Listener)
		go a.retryAPIListenerBind(retryCtx, tcpBound)
	default:
		a.health.SetAPI(StateError, lnErr.Error(), nil)
		if hookSrv != nil {
			_ = hookSrv.Close()
			_ = hookLn.Close()
		}
		return fmt.Errorf("api: listen %s: %w", a.addr, lnErr)
	}

	// Readiness and watchdog for Type=notify units; both are no-ops outside
	// systemd (NOTIFY_SOCKET / WATCHDOG_USEC unset).
	if _, err := systemd.Notify(systemd.StateReady); err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar-api] systemd readiness notification failed: %v\n", err)
	}
	watchdogCtx, stopWatchdog := context.WithCancel(ctx)
	defer stopWatchdog()
	go systemd.RunWatchdog(watchdogCtx, nil)

	shutdown := func() error {
		return shutdownAPIServers(apiShutdownGrace, srv, hookSrv)
	}

	for {
		select {
		case ln := <-tcpBound:
			tcpBound = nil
			fmt.Fprintf(os.Stderr, "[sidecar-api] %s was released; the API is bound again\n", a.addr)
			serveTCP(ln, true)
			a.health.SetAPI(StateRunning, "", apiDetails)
		case err := <-errCh:
			a.health.SetAPI(StateError, err.Error(), nil)
			// Park route-only agents before the port is released (GAP-1133).
			a.routeOnlyPortOwned(false)
			_ = shutdown()
			return fmt.Errorf("api: listen %s: %w", a.addr, err)
		case <-ctx.Done():
			a.health.SetAPI(StateStopped, "", nil)
			_, _ = systemd.Notify(systemd.StateStopping)
			// Park route-only agents before the port is released (GAP-1133).
			a.routeOnlyPortOwned(false)
			return shutdown()
		}
	}
}

// apiShutdownGrace bounds how long a stop waits for the requests the
// gateway listeners already accepted.
const apiShutdownGrace = 5 * time.Second

// apiRequestBaseContext is the base context of every request on a gateway
// listener: ctx's values without its cancellation. A stop cancels the run
// context first; requests built on it were cancelled with it, so a hook call
// the gateway had accepted was read as the client going away, audited as a
// block and never answered (GAP-1459). The listeners close on Shutdown
// instead, and accepted calls answer inside the grace, as the sandbox
// ingress already does.
func apiRequestBaseContext(ctx context.Context) func(net.Listener) context.Context {
	base := context.WithoutCancel(ctx)
	return func(net.Listener) context.Context { return base }
}

// shutdownAPIServers stops the servers together and waits, up to grace, for
// the requests they accepted. A request still running after the grace (a
// follow stream) ends with its connection, which is closed; that is still a
// clean stop.
func shutdownAPIServers(grace time.Duration, servers ...*http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		if srv == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := srv.Shutdown(ctx)
			if err == nil {
				return
			}
			_ = srv.Close()
			if errors.Is(err, context.DeadlineExceeded) {
				fmt.Fprintf(os.Stderr, "[sidecar-api] requests still running %s after the stop were closed\n", grace)
				return
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// handleTelemetryCanary exercises the real runtime trace pipeline. The global
// token/CSRF middleware protects this diagnostic endpoint like every other
// mutating API route.
func (a *APIServer) handleTelemetryCanary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	canary := a.observabilityV8CanaryRuntime()
	if canary == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability v8 traces are not available"})
		return
	}
	var request struct {
		Destination string `json:"destination"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil && !errors.Is(err, io.EOF) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(request.Destination) == "" {
		request.Destination = "galileo"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	result, err := canary.EmitTraceCanary(ctx, request.Destination)
	destination := result.Destination
	if destination == "" {
		destination = request.Destination
	}
	payload := map[string]interface{}{
		"trace_id": result.TraceID, "destination": destination,
		"generation": result.Generation, "acknowledged": result.Acknowledged,
	}
	if err != nil {
		payload["error"] = err.Error()
	}
	status := http.StatusOK
	var providerErr *telemetry.V8ProviderError
	if errors.As(err, &providerErr) && providerErr.Code() == telemetry.V8ProviderErrorCanaryUnsupported {
		status = http.StatusBadRequest
	} else if err != nil || !result.Acknowledged {
		status = http.StatusBadGateway
	}
	a.writeJSON(w, status, payload)
}

// handleWatchdogRecovery is the narrow, authenticated bridge used by the
// standalone watchdog after the sidecar becomes reachable again. The sidecar
// owns the observability graph, so the watchdog never constructs a second OTel
// provider or exports outside canonical v8 routing. The global auth and CSRF
// middleware protect this POST; the additional loopback check prevents a
// remote authenticated client from manufacturing recovery counts.
func (a *APIServer) handleWatchdogRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "watchdog recovery is loopback-only"})
		return
	}
	runtime, _ := a.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
	if runtime == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability v8 metrics are not available"})
		return
	}
	if err := recordWatcherRestartV8(r.Context(), runtime); err != nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "watchdog recovery metric was not recorded"})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]bool{"recorded": true})
}

func (a *APIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set(hookexec.HookDeliveryCapabilityHeader, "1")
	snap := a.health.Snapshot()
	cfg := a.runtimeConfigSnapshot()
	// A standalone host's ordinary account reads liveness and the binary
	// version only: the config content hash, the generation counters and
	// the reload details (changed sections, last success) would let it
	// detect and fingerprint the administrator's policy (GAP-0666).
	administrator := a.healthAdministratorCaller(r, cfg)
	if !administrator {
		snap.Config = healthConfigLiveness(snap.Config)
		snap.Routing = healthRoutingForOrdinaryAccount(snap.Routing)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var body map[string]interface{}
	if err := json.Unmarshal(raw, &body); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if administrator {
		body["provenance"] = version.Current()
	} else {
		body["provenance"] = version.Current().Public()
	}
	if (cfg == nil || !cfg.SecureClientIntegration()) && a.store.DatabaseFileReplaced() {
		// Present only when it happened, so the usual body is unchanged;
		// Secure Client keeps its health body (issue #1092).
		body["audit_store"] = map[string]interface{}{
			"state":  "replaced",
			"detail": "audit.db was deleted or replaced after the gateway opened it, so new audit records are lost; restart the gateway: defenseclaw-gateway restart",
		}
	}
	if policy, ok := CurrentPolicyHealth(); ok && administrator {
		body["policy"] = a.policyHealthBody(policy)
	}
	if administrator && cfg != nil && cfg.StandaloneEnterprise() && !cfg.SecureClientIntegration() {
		// The machine-wide hook load, for the managed lifecycle probes: an
		// ordinary account of a managed host does not read how many calls
		// the other accounts made. A per-user /health needs no credential,
		// so another local account could read this account load there: a
		// per-user gateway serves it only in the authenticated /status.
		// Secure Client keeps its health body (issue #1092).
		body["hook_capacity"] = hookCapacity.snapshot()
		// The hook decisions the managed hook took on its own in the last
		// 24 h, counted from the host log (rel-1-0-10:GAP-2042).
		body["host_records"] = hostRecords.snapshot()
		// The hook events answered and refused since the gateway started:
		// verify names an agent build whose events miss the hook contract.
		body["hook_events"] = hookEvents.snapshot()
	}
	if ledger := agentIdentityLedgerHealth(); ledger != nil {
		body["agent_identities"] = ledger
	}
	if routing := aiDefenseRoutingHealth(cfg, a.aidEndpointState, time.Now()); routing != nil {
		body["ai_defense_routing"] = routing
	}
	// The profile warnings name configured groups and DOMAIN\user selectors,
	// and /health needs no credential: only root on the hook socket (the
	// Linux and macOS lifecycle) gets them here. Everyone else gets their
	// number and reads them from the authenticated /status (GAP-1268).
	peer, viaHookSocket := managedHookPeerFromContext(r.Context())
	rootPeer := viaHookSocket && peer.UID == 0
	if cfg != nil {
		if !cfg.SecureClientIntegration() {
			if set := a.guardrailProfileSet(); set != nil {
				setHealthProfileWarnings(body, "profile_assignment_warnings", "profile_assignment_warning_count",
					set.assignmentWarnings(true), rootPeer)
				if set.groupCheckPending() {
					// Lifecycle commands read /health again until the first
					// check has finished (GAP-0306, GAP-0409).
					body["profile_assignment_check_pending"] = true
				}
			}
		}
		body["acp"] = map[string]interface{}{
			"enabled": cfg.ACP.Enabled, "mode": effectiveACPMode(cfg.ACP, ""),
			"schema_version": acp.SchemaVersion, "schema_sha256": acp.SchemaSHA256,
			"configured_clients": len(cfg.ACP.Clients), "configured_agents": len(cfg.ACP.Agents),
			"scoped_token_ready": a.acpScopedTokenReady(),
		}
		if cfg.StandaloneEnterprise() {
			body["inspection"] = standaloneInspectionPosture(cfg, snap.Guardrail)
			if directory := directoryHealthSummary(directoryCacheHealth(), rootPeer); directory != nil {
				body["directory"] = directory
			}
			// Tokens, counts and ages only, so every caller gets it.
			body["identity"] = identityHealthSummary(directoryCacheHealth(), directorySourceAnswers(), time.Now())
			// An assignment group the host does not know (renamed, deleted,
			// or spelled another way after an SSSD naming switch) selects
			// nobody, and the whole team falls to the default profile:
			// status and verify report it (GAP-0704). The last check is
			// served; a stale one is refreshed in the background.
			if warnings := standaloneProfileWarnings(liveGuardrailProfiles.Load(), cfg); len(warnings) > 0 {
				setHealthProfileWarnings(body, "profile_warnings", "profile_warning_count", warnings, rootPeer)
			}
			// Non-secret fingerprints of the per-user credential keys that
			// authenticate right now (a rotation's staged key included).
			body["user_scoped_credentials"] = map[string]interface{}{
				"key_ids": a.userScopedCredentialStore().keyFingerprints(),
			}
		}
	}
	a.writeJSON(w, http.StatusOK, body)
}

// healthAdministratorCaller reports whether a /health caller may read what
// describes the administrator's configuration: the policy block (the
// host-wide effective digest, the generation and config generation, reload
// errors), the provenance content hash and generation, and the config
// reload details. /health needs no credential, and on a standalone
// deployment an ordinary account sees only its own effective policy
// (GAP-0481, GAP-0666), so only an administrator reads them there: the hook
// socket's root or service-account peer, where the Linux and macOS
// lifecycle probes it, or a caller that presents the gateway token, which
// only administrators can read (the Windows lifecycle). Every other
// deployment keeps them for every caller.
func (a *APIServer) healthAdministratorCaller(r *http.Request, cfg *config.Config) bool {
	if cfg == nil || !cfg.StandaloneEnterprise() {
		return true
	}
	if peer, viaHookSocket := managedHookPeerFromContext(r.Context()); viaHookSocket {
		return peer.UID == 0 || peer.UID == os.Geteuid()
	}
	expected := ""
	if a.scannerCfg != nil {
		expected = a.scannerCfg.Gateway.Token
	}
	token := requestGatewayToken(r)
	return expected != "" && token != "" && constantTimeStringMatch(token, expected)
}

// healthConfigLiveness keeps the config subsystem's state and drops what
// describes the administrator's file: its path, the generation, the changed
// sections, the last success and the reload error text, which can quote it.
func healthConfigLiveness(s SubsystemHealth) SubsystemHealth {
	s.Details = nil
	if s.LastError != "" {
		s.LastError = "the configuration did not load; an administrator can read the cause in defenseclaw status"
	}
	return s
}

// setHealthProfileWarnings puts warnings in the /health body under key for
// root on the hook socket, and only their number under countKey for any
// other caller (GAP-1268).
func setHealthProfileWarnings(body map[string]interface{}, key, countKey string, warnings []string, rootPeer bool) {
	switch {
	case rootPeer:
		body[key] = warnings
	case len(warnings) > 0:
		body[countKey] = len(warnings)
	}
}

func (a *APIServer) handleConnectors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reg := a.connectorRegistry
	if reg == nil {
		// Reuse the lazy singleton instead of paying a fresh
		// NewDefaultRegistry() build (ten builtin
		// registrations) on every /connectors GET.
		reg = getFallbackConnectorRegistry()
	}
	type connectorEntry struct {
		Name               string `json:"name"`
		Description        string `json:"description"`
		Source             string `json:"source"`
		ToolInspectionMode string `json:"tool_inspection_mode"`
		SubprocessPolicy   string `json:"subprocess_policy"`
		PlatformStatus     string `json:"platform_status"`
		PlatformReason     string `json:"platform_reason,omitempty"`
		// LLMTrafficMode ("proxy" | "hooks-only") tells the CLI whether a
		// custom provider bound to this connector is enforced on the
		// agent's own model traffic or only configures DefenseClaw's
		// judge/aux model. Set for every connector (proxy connectors do
		// not emit the ConnectorCapabilities struct, so it cannot live
		// solely there).
		LLMTrafficMode   string                           `json:"llm_traffic_mode"`
		HookCapabilities *connector.HookCapability        `json:"hook_capabilities,omitempty"`
		Capabilities     *connector.ConnectorCapabilities `json:"capabilities,omitempty"`
		ACP              *connector.ACPCapability         `json:"acp,omitempty"`
		Locations        *connector.ConnectorLocations    `json:"locations,omitempty"`
	}
	avail := reg.Available()
	entries := make([]connectorEntry, len(avail))
	for i, info := range avail {
		entry := connectorEntry{
			Name:               info.Name,
			Description:        info.Description,
			Source:             info.Source,
			ToolInspectionMode: string(info.ToolInspectionMode),
			SubprocessPolicy:   string(info.SubprocessPolicy),
			PlatformStatus:     string(info.PlatformStatus),
			PlatformReason:     info.PlatformReason,
			LLMTrafficMode:     connector.LLMTrafficModeForConnector(info.Name),
		}
		if conn, ok := reg.Get(info.Name); ok {
			if capability := connector.ACPAgentCapabilityForConnector(info.Name); capability.Agent || capability.Client {
				entry.ACP = &capability
			}
			opts := connector.SetupOpts{
				DataDir:      a.configDataDir(),
				APIAddr:      a.apiAddrForCapabilities(),
				WorkspaceDir: a.connectorWorkspaceDir(),
			}
			loc := connector.ResolvedConnectorLocations(opts, conn)
			entry.Locations = &loc
			if cp, ok := conn.(connector.ConnectorCapabilityProvider); ok {
				caps := cp.Capabilities(opts)
				entry.Capabilities = &caps
				if caps.ACP.Agent || caps.ACP.Client {
					entry.ACP = &caps.ACP
				}
				entry.HookCapabilities = &caps.Hooks
			}
			if hp, ok := conn.(connector.HookCapabilityProvider); ok {
				if entry.HookCapabilities == nil {
					caps := hp.HookCapabilities(opts)
					entry.HookCapabilities = &caps
				}
			}
		}
		entries[i] = entry
	}
	resp := map[string]interface{}{
		"active":     a.connectorName(),
		"connectors": entries,
	}
	a.writeJSON(w, http.StatusOK, resp)
}

func (a *APIServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	snap := a.health.Snapshot()
	runtimeEnvironment := ""
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		runtimeEnvironment = cfg.Environment
	}

	status := map[string]interface{}{
		"health":     snap,
		"provenance": version.Current(),
		// Runtime identity is intentionally available only through this
		// authenticated endpoint. Doctor uses it to bind the live listener to
		// the managed process and configured data home without reading another
		// process's memory or environment. Never add authentication material to
		// this object.
		"runtime": map[string]interface{}{
			"pid":         os.Getpid(),
			"data_dir":    a.configDataDir(),
			"environment": runtimeEnvironment,
		},
		// connector_mode reports which guardrail surface the active
		// connector is running. The TUI uses this to render the
		// "Observability mode" banner with the right copy and to
		// hide proxy-related panels (proxy_addr, openai_base_url
		// override) when enforcement is off. This is the single
		// source of truth: the proxy's "running / observability-only"
		// summary in health.proxy mirrors this but the structured
		// field below is what programmatic consumers (CLI status,
		// dashboards) should read.
		//
		// connector_mode is the active-connector view (back-compat).
		// connector_modes fans the same shape out across every active
		// connector so multi-connector status can show each one's
		// enforcement/observability posture, not just the primary's.
		"connector_mode":  a.connectorModeSummary(r.Context()),
		"connector_modes": a.connectorModesSummary(r.Context()),
		// hook_capacity is the overload signal of the hook path: calls that
		// ended at their answer budget per minute (deadline denies, late
		// allows, shed) beside the calls answered in time (DESIGN 18).
		"hook_capacity": hookCapacity.snapshot(),
	}
	if cfg := a.runtimeConfigSnapshot(); cfg != nil && !cfg.SecureClientIntegration() {
		set := a.guardrailProfileSet()
		if set != nil {
			status["profile_assignment_warnings"] = set.assignmentWarnings(true)
		}
		// What /health lists only to root on the hook socket: Windows
		// status and verify read it here with the gateway credential
		// (GAP-1268).
		if cfg.StandaloneEnterprise() {
			if warnings := standaloneProfileWarnings(set, cfg); len(warnings) > 0 {
				status["profile_warnings"] = warnings
			}
			status["host_records"] = hostRecords.snapshot() // GAP-2042
			if broker := routePeerBrokerProbe(r, cfg); broker != nil {
				status["route_peer_broker"] = broker
			}
		}
	}

	if policy, ok := CurrentPolicyHealth(); ok {
		status["policy"] = policy
	}

	if a.client != nil && a.client.Hello() != nil {
		hello := a.client.Hello()
		status["gateway_hello"] = hello
	}

	a.writeJSON(w, http.StatusOK, status)
}

type gatewayShutdownRequest struct {
	PID     int    `json:"pid"`
	DataDir string `json:"data_dir"`
}

// handleShutdown is the authenticated control plane used by the detached
// Windows gateway (and, for parity, other daemon platforms). A signal cannot
// reach a DETACHED_PROCESS reliably, so the CLI proves both the target PID and
// configured data home over the already-authenticated loopback API, then this
// handler cancels the Sidecar run context. That preserves normal subsystem,
// audit, SQLite, webhook, and telemetry drains before process exit.
func (a *APIServer) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "shutdown is restricted to loopback clients"})
		return
	}
	// A managed standalone gateway is a system service: its service manager
	// starts and stops it, and the gateway token does not.
	if cfg := a.runtimeConfigSnapshot(); cfg != nil && cfg.StandaloneEnterprise() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": managedShutdownRefusal})
		return
	}
	if a.shutdownRequester == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "graceful shutdown is unavailable"})
		return
	}

	var request gatewayShutdownRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body must contain one JSON object"})
		return
	}
	if request.PID != os.Getpid() || !sameRuntimeDataDir(request.DataDir, a.configDataDir()) {
		a.writeJSON(w, http.StatusConflict, map[string]string{"error": "gateway runtime identity mismatch"})
		return
	}

	requested := false
	a.shutdownOnce.Do(func() {
		requested = true
	})
	status := "already_requested"
	if requested {
		status = "accepted"
	}
	a.writeJSON(w, http.StatusAccepted, map[string]string{"status": status})
	if requested {
		// Start cancellation only after the response has been written. The
		// HTTP server's graceful Shutdown waits for this handler to return,
		// ensuring the caller receives the acknowledgement before teardown.
		go a.shutdownRequester()
	}
}

// managedShutdownRefusal answers a shutdown request on a managed standalone
// computer.
const managedShutdownRefusal = "this gateway is managed by the computer's administrator and runs as a system service; it is not stopped over the API"

// managedBundlePolicyReloadRefusal answers /policy/reload on a managed
// standalone computer when no generation the lifecycle recorded is waiting
// to load (a hand edit, an unrecorded asset change, an unsigned record);
// managedPolicyReloadRefusal appends the cause.
const managedBundlePolicyReloadRefusal = "this computer takes its policy from signed policy bundles, and no generation recorded by the lifecycle is waiting to load; deliver a new signed bundle instead of reloading the policy over the API"

// managedPolicyReloadRefusal is managedBundlePolicyReloadRefusal naming its
// cause.
func managedPolicyReloadRefusal(cause string) string {
	cause = strings.TrimSpace(cause)
	if cause == "" || cause == errNoRecordedGeneration.Error() {
		return managedBundlePolicyReloadRefusal
	}
	return managedBundlePolicyReloadRefusal + " (cause: " + cause + ")"
}

func sameRuntimeDataDir(left, right string) bool {
	if strings.TrimSpace(left) == "" || strings.TrimSpace(right) == "" {
		return false
	}
	leftAbs, leftErr := filepath.Abs(filepath.Clean(left))
	rightAbs, rightErr := filepath.Abs(filepath.Clean(right))
	if leftErr != nil || rightErr != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(leftAbs, rightAbs)
	}
	return leftAbs == rightAbs
}

// connectorModeSummary returns the per-connector runtime summary for the
// active connector. The shape is:
//
//	{
//	  "connector":  "codex" | "claudecode" | "openclaw" | "zeptoclaw",
//	  "mode":       "guardrail" | "observability", // legacy data-path field
//	  "policy_mode": "observe" | "action",
//	  "enforcement_surface": "llm_proxy" | "agent_lifecycle_hooks",
//	  "telemetry":  ["hooks"],   // channels the install registers
//	  "proxy_intercept": true | false,
//	}
//
// "guardrail" means the proxy listener is bound; "observability" is the
// legacy name for a direct-to-upstream data path. Enforcement on that direct
// path is described separately by policy_mode and enforcement_surface.
//
// This is the singular (active-connector) view kept for back-compat;
// connectorModesSummary fans the same shape out across every active
// connector for the multi-connector status surface.
func (a *APIServer) connectorModeSummary(ctx context.Context) map[string]interface{} {
	cfg := a.runtimeConfigSnapshot()
	if cfg != nil && !cfg.HasConnectorConfigured() {
		return map[string]interface{}{
			"connector":           "",
			"mode":                "unconfigured",
			"policy_mode":         "",
			"enforcement_surface": "",
			"telemetry":           []string{},
			"proxy_intercept":     false,
		}
	}
	return connectorModeForDecision(cfg, a.decisionConfigFrom(ctx, cfg), connectorNameForConfig(cfg))
}

// connectorModesSummary returns one connectorModeFor entry per active
// connector so multi-connector status output can show every connector's
// enforcement/observability posture rather than only the primary's. The
// roster is sourced from the config's ActiveConnectors() (sorted), which
// returns a single name on a single-connector install — so the shape is
// identical regardless of count. Falls back to the singular active
// connector when the config is unavailable.
func (a *APIServer) connectorModesSummary(ctx context.Context) []map[string]interface{} {
	cfg := a.runtimeConfigSnapshot()
	decisionCfg := a.decisionConfigFrom(ctx, cfg)
	var names []string
	if cfg != nil {
		names = cfg.ActiveConnectors()
		if !cfg.HasConnectorConfigured() {
			return []map[string]interface{}{}
		}
	}
	if len(names) == 0 {
		names = []string{connectorNameForConfig(cfg)}
	}
	out := make([]map[string]interface{}, 0, len(names))
	for _, name := range names {
		out = append(out, connectorModeForDecision(cfg, decisionCfg, strings.ToLower(strings.TrimSpace(name))))
	}
	return out
}

// connectorModeFor derives the enforcement/observability mode summary for a
// single connector name. Pure function of the name so it can be mapped over
// the whole active set (connectorModesSummary) or applied to just the
// primary (connectorModeSummary).
func connectorModeFor(name, policyMode string) map[string]interface{} {
	mode := "guardrail"
	intercept := true
	surface := "llm_proxy"
	policyMode = strings.ToLower(strings.TrimSpace(policyMode))
	if policyMode != "action" {
		policyMode = "observe"
	}

	// Derive the data-path trio from the connector's declared traffic mode,
	// through the same predicate the sidecar uses to decide whether to bind
	// the proxy listener. It used to come from the name list below, and a
	// connector missing from that list was reported as proxy-intercepted with
	// enforcement_surface llm_proxy -- which is how Kiro, a hooks-only
	// connector, showed up in `defenseclaw-gateway status` as "Data path:
	// DefenseClaw proxy" in the same output whose Guardrail subsystem said
	// "proxy_port: closed" and "the local guardrail proxy is not in the LLM
	// data path". The list below now contributes only the telemetry
	// channels, which are genuinely per-connector.
	if !connectorProxyBindsByName(name) {
		mode = "observability"
		intercept = false
		surface = "agent_lifecycle_hooks"
	}
	// OpenClaw blocks tool calls (and prompts with the prompt gate) through
	// its plugin hooks next to the proxy (rel-1-0-10 GAP-0063).
	if name == "openclaw" && intercept {
		surface = "llm_proxy_and_plugin_hooks"
	}

	// A host install registers only the connector's hooks: setup turns the
	// native OTel exporters off (they run only in the OpenShell sandbox
	// renderer) and writes Codex's notify bridge only for Secure Client
	// (codexRegistersNotify). connectorModeForDecision reports the Secure
	// Client channels.
	telemetry := []string{"hooks"}

	return map[string]interface{}{
		"connector":           name,
		"mode":                mode,
		"policy_mode":         policyMode,
		"enforcement_surface": surface,
		"telemetry":           telemetry,
		"proxy_intercept":     intercept,
	}
}

// secureClientConnectorTelemetry is the telemetry list the Secure Client
// profile reports, unchanged from main.
func secureClientConnectorTelemetry(name string) []string {
	switch name {
	case "codex":
		return []string{"hooks", "otel", "notify"}
	case "claudecode":
		return []string{"hooks", "otel"}
	default:
		return []string{"hooks"}
	}
}

func connectorModeForConfig(cfg *config.Config, name string) map[string]interface{} {
	return connectorModeForDecision(cfg, cfg, name)
}

// connectorModeForDecision reports the guardrail mode decisionCfg (the
// caller's guardrail profile, or cfg) applies, while the hook fail mode and
// enablement, which are baked into the installed hooks, stay cfg's.
func connectorModeForDecision(cfg, decisionCfg *config.Config, name string) map[string]interface{} {
	guardrailMode := "observe"
	hookFailMode := "closed"
	enabled := false
	if cfg != nil {
		guardrailMode = cfg.EffectiveGuardrailModeForConnector(name)
		if decisionCfg != nil {
			guardrailMode = decisionCfg.EffectiveGuardrailModeForConnector(name)
		}
		// What the installed hooks do while the gateway is down
		// (config.HookOutageFailMode); every other per-user failure closes.
		hookFailMode = cfg.EffectiveHookOutageFailModeForConnector(name)
		enabled = cfg.Guardrail.EffectiveEnabled(name)
	}
	out := connectorModeFor(name, guardrailMode)
	if cfg != nil && cfg.SecureClientIntegration() {
		// Secure Client answers stay as on main (out of 1.0.x scope).
		out["telemetry"] = secureClientConnectorTelemetry(name)
	}
	if guardrailMode != "" {
		out["guardrail_mode"] = guardrailMode
	}
	out["hook_fail_mode"] = hookFailMode
	out["enabled"] = enabled
	proxyIntercept, _ := out["proxy_intercept"].(bool)
	out["hook_enforcement"] = !proxyIntercept && strings.EqualFold(guardrailMode, "action")
	return out
}

type skillActionRequest struct {
	SkillKey string `json:"skillKey"`
}

func (a *APIServer) handleSkillDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req skillActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.SkillKey == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "skillKey is required"})
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := a.client.DisableSkill(ctx, req.SkillKey); err != nil {
		a.writeOpenClawRPCError(w, err)
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPISkillDisable), req.SkillKey, "disabled via REST API")
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "disabled", "skillKey": req.SkillKey})
}

func (a *APIServer) handleSkillEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req skillActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.SkillKey == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "skillKey is required"})
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := a.client.EnableSkill(ctx, req.SkillKey); err != nil {
		a.writeOpenClawRPCError(w, err)
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPISkillEnable), req.SkillKey, "enabled via REST API")
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "enabled", "skillKey": req.SkillKey})
}

type pluginActionRequest struct {
	PluginName string `json:"pluginName"`
}

func (a *APIServer) handlePluginDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req pluginActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.PluginName == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pluginName is required"})
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), pluginGatewayMutationTimeout)
	defer cancel()

	if err := a.retryGatewayMutation(ctx, func(callCtx context.Context) error {
		return a.client.DisablePlugin(callCtx, req.PluginName)
	}); err != nil {
		a.writeOpenClawRPCError(w, err)
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIPluginDisable), req.PluginName, "disabled via REST API")
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "disabled", "pluginName": req.PluginName})
}

func (a *APIServer) handlePluginEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req pluginActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.PluginName == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pluginName is required"})
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), pluginGatewayMutationTimeout)
	defer cancel()

	if err := a.retryGatewayMutation(ctx, func(callCtx context.Context) error {
		return a.client.EnablePlugin(callCtx, req.PluginName)
	}); err != nil {
		a.writeOpenClawRPCError(w, err)
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIPluginEnable), req.PluginName, "enabled via REST API")
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "enabled", "pluginName": req.PluginName})
}

const gatewayMutationRetryDelay = 2 * time.Second
const gatewayMutationMaxAttempts = 45
const pluginGatewayMutationTimeout = 90 * time.Second
const gatewayMutationPerAttemptTimeout = 10 * time.Second

func isRetryableGatewayMutationError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "gateway: not connected") ||
		strings.Contains(msg, "websocket: close sent") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "context deadline exceeded")
}

func (a *APIServer) retryGatewayMutation(ctx context.Context, fn func(context.Context) error) error {
	var lastErr error
	for attempt := 1; attempt <= gatewayMutationMaxAttempts; attempt++ {
		attemptCtx, attemptCancel := context.WithTimeout(ctx, gatewayMutationPerAttemptTimeout)
		lastErr = fn(attemptCtx)
		attemptCancel()
		if lastErr == nil {
			return nil
		}
		if !isRetryableGatewayMutationError(lastErr) || attempt == gatewayMutationMaxAttempts {
			return lastErr
		}
		fmt.Fprintf(os.Stderr, "[api] gateway mutation attempt %d/%d failed: %v (retrying in %s)\n",
			attempt, gatewayMutationMaxAttempts, lastErr, gatewayMutationRetryDelay)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(gatewayMutationRetryDelay):
		}
	}
	return lastErr
}

type enforcementRequest struct {
	TargetType string `json:"target_type"`
	TargetName string `json:"target_name"`
	Reason     string `json:"reason"`
	// Connector scopes a config change to one connector; empty is global.
	Connector string `json:"connector,omitempty"`
	// SourcePath pins an allow to one install path (source_path_contains).
	SourcePath string `json:"source_path,omitempty"`
}

type enforcementEntry struct {
	ID         string    `json:"id"`
	TargetType string    `json:"target_type"`
	TargetName string    `json:"target_name"`
	Reason     string    `json:"reason"`
	UpdatedAt  time.Time `json:"updated_at"`
	Connector  string    `json:"connector,omitempty"`
}

type policyEvaluateRequest struct {
	Domain string              `json:"domain"`
	Input  policyEvaluateInput `json:"input"`
}

type policyEvaluateInput struct {
	TargetType string `json:"target_type"`
	TargetName string `json:"target_name"`
	Path       string `json:"path"`
	// Connector is the connector asking (the OpenClaw plugin sends
	// "openclaw"); asset_policy rules scoped to a connector match only it.
	Connector  string                    `json:"connector,omitempty"`
	ScanResult *policyEvaluateScanResult `json:"scan_result,omitempty"`
}

type policyEvaluateScanResult struct {
	MaxSeverity   string `json:"max_severity"`
	TotalFindings int    `json:"total_findings"`
	// ScannerName keys admission.<type>.scanner_overrides.
	ScannerName string `json:"scanner_name,omitempty"`
	// DeepSec hardening (S2.scanners): expose the scanner failure
	// signal so callers driving this debug endpoint can reproduce
	// the post-scan admission decision a non-zero scanner exit
	// would yield. Mirrors policy.ScanResultInput.
	ExitCode  int    `json:"exit_code,omitempty"`
	ScanError string `json:"scan_error,omitempty"`
}

type configPatchRequest struct {
	Path  string      `json:"path"`
	Value interface{} `json:"value"`
}

// handleConfigPatch is POST /config/patch, served on Secure Client only.
func (a *APIServer) handleConfigPatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req configPatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Path == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path is required"})
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := a.client.PatchConfig(ctx, req.Path, req.Value); err != nil {
		a.writeOpenClawRPCError(w, err)
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIConfigPatch), req.Path, fmt.Sprintf("patched via REST API value_type=%T", req.Value))
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "patched", "path": req.Path})
}

func (a *APIServer) handleScanResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	logger := a.logger
	if logger == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "v8 observability runtime not configured"})
		return
	}

	var result scanner.ScanResult
	if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			a.writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return
		}
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if result.Scanner == "" || result.Target == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scanner and target are required"})
		return
	}
	if result.Timestamp.IsZero() {
		result.Timestamp = time.Now().UTC()
	}

	if err := logger.LogScan(&result); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *APIServer) handleEnforceBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	blockAction := audit.ActionAPIEnforceBlock
	if r.Method == http.MethodDelete {
		blockAction = audit.ActionAPIEnforceUnblock
	}
	if a.refuseManagedPolicyWrite(w, r, blockAction) {
		return
	}
	req, ok := a.decodeEnforcementRequest(w, r)
	if !ok {
		return
	}
	if a.legacyEnforcementRows() {
		a.handleLegacyEnforceBlock(w, r, req)
		return
	}

	edit := assetListEdit{Op: assetListOpBlock, TargetType: req.TargetType, Name: req.TargetName, Connector: req.Connector, Reason: req.Reason}
	if edit.Reason == "" {
		edit.Reason = "blocked via REST API"
	}
	status, action, details := "blocked", audit.ActionAPIEnforceBlock, fmt.Sprintf("type=%s reason=%s", req.TargetType, truncate(edit.Reason, 120))
	if r.Method == http.MethodDelete {
		edit.Op, edit.Reason = assetListOpUnblock, ""
		status, action, details = "unblocked", audit.ActionAPIEnforceUnblock, fmt.Sprintf("type=%s", req.TargetType)
	}
	result, err := a.applyAssetListEdit(r.Context(), edit, apiConfigActor(r.Context()))
	if err != nil {
		a.writeAssetListError(w, r, action, err)
		return
	}
	if r.Method == http.MethodDelete && a.store != nil {
		// Older watcher blocks and OpenClaw use the global journal row.
		// Other watchers also use a connector row, which must be cleared
		// for an unblock to release a restored asset on the next scan.
		scopes := []string{""}
		if scope := config.NormalizeConnectorName(req.Connector); scope != "" && scope != "openclaw" {
			scopes = append(scopes, scope)
		}
		for _, scope := range scopes {
			if err := a.store.ClearActionFieldForConnector(req.TargetType, req.TargetName, scope, "install"); err != nil {
				a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
	}
	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(action), req.TargetName, details)
	}
	a.writeJSON(w, http.StatusOK, a.enforceWriteResponse(status, result))
}

func (a *APIServer) handleEnforceAllow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.refuseManagedPolicyWrite(w, r, audit.ActionAPIEnforceAllow) {
		return
	}
	req, ok := a.decodeEnforcementRequest(w, r)
	if !ok {
		return
	}

	reason := req.Reason
	if reason == "" {
		reason = "allowed via REST API"
	}

	legacy := a.legacyEnforcementRows()
	actionConnector := ""
	if !legacy {
		req.Connector = config.NormalizeConnectorName(req.Connector)
		actionConnector = req.Connector
	}
	policyName := req.TargetName
	runtimeName := req.TargetName
	if req.TargetType == "plugin" {
		policyName = normalizePluginPolicyName(req.TargetName)
		runtimeName = resolvePluginRuntimeActionName(a.store, req.TargetName, policyName, actionConnector)
	}
	var result assetListResult
	if legacy {
		// Secure Client keeps its pre-1.0 mutation order and response bytes.
		if status, err := a.enableAllowedRuntime(r.Context(), req, runtimeName, policyName, ""); err != nil {
			a.writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		if err := a.legacyAllow(req.TargetType, policyName, reason); err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	} else {
		var err error
		result, err = a.applyAssetListEdit(r.Context(), assetListEdit{
			Op: assetListOpAllow, TargetType: req.TargetType, Name: policyName,
			Connector: req.Connector, Reason: reason, SourcePath: req.SourcePath,
		}, apiConfigActor(r.Context()))
		if err != nil {
			a.writeAssetListError(w, r, audit.ActionAPIEnforceAllow, err)
			return
		}
		if result.reloadErr == nil {
			// Only activate an asset after the allow rule is committed and applied.
			if status, err := a.enableAllowedRuntime(r.Context(), req, runtimeName, policyName, req.Connector); err != nil {
				a.writeJSON(w, status, map[string]any{
					"error": err.Error(), "policy_written": true, "generation": result.Generation,
				})
				return
			}
			// An operator allow lifts the automatic quarantine/disable journal
			// state, as it always did.
			if a.store != nil {
				_ = a.store.ClearActionFieldForConnector(req.TargetType, policyName, req.Connector, "file")
				_ = a.store.ClearActionFieldForConnector(req.TargetType, policyName, req.Connector, "runtime")
				if req.TargetType == "mcp" {
					// The enrolled accounts' own rows of that name too
					// (GAP-0216).
					_ = watcher.ClearAccountMCPJournal(a.store, policyName, req.Connector, "runtime")
				}
			}
		}
	}
	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIEnforceAllow), policyName, fmt.Sprintf("type=%s reason=%s", req.TargetType, truncate(reason, 120)))
	}
	if legacy {
		a.writeJSON(w, http.StatusOK, map[string]string{"status": "allowed"})
		return
	}
	a.writeJSON(w, http.StatusOK, a.enforceWriteResponse("allowed", result))
}

// enableAllowedRuntime restores a disabled skill or plugin in OpenClaw. The
// caller chooses the mutation order: Secure Client retains the legacy flow;
// config-driven policy commits before this is called.
// openClawRemediationSkipped reports a re-enable OpenClaw was not asked for
// because DefenseClaw runs without operator.admin. The allow still counts and
// the disable record is cleared; the operator re-enables it in OpenClaw if
// OpenClaw had disabled it (rel-1-0-10 REVIEW-4 P2-2).
func openClawRemediationSkipped(targetType, name string, err error) bool {
	if !errors.Is(err, ErrOpenClawRemediationUnavailable) {
		return false
	}
	fmt.Fprintf(os.Stderr, "[api] allow %s %s: OpenClaw not asked to re-enable it (no operator.admin); re-enable it in OpenClaw if it is still disabled there\n",
		targetType, name)
	return true
}

// writeOpenClawRPCError answers an OpenClaw RPC failure: 409 with code
// openclaw_remediation_unavailable for the local operator_admin refusal, 502
// for an OpenClaw failure.
func (a *APIServer) writeOpenClawRPCError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrOpenClawRemediationUnavailable) {
		a.writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": openClawRemediationUnavailableAction})
		return
	}
	a.writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
}

func (a *APIServer) enableAllowedRuntime(ctx context.Context, req enforcementRequest, runtimeName, policyName, actionConnector string) (int, error) {
	if a.store == nil {
		return 0, nil
	}
	entry, err := a.store.GetActionForConnector(req.TargetType, runtimeName, actionConnector)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if entry == nil || entry.Actions.Runtime != "disable" {
		return 0, nil
	}
	if a.client == nil {
		return http.StatusServiceUnavailable, fmt.Errorf("gateway client not configured")
	}
	callCtx, cancel := context.WithTimeout(ctx, pluginGatewayMutationTimeout)
	defer cancel()
	switch req.TargetType {
	case "skill":
		if err := a.retryGatewayMutation(callCtx, func(ctx context.Context) error {
			return a.client.EnableSkill(ctx, req.TargetName)
		}); err != nil && !openClawRemediationSkipped(req.TargetType, req.TargetName, err) {
			return http.StatusBadGateway, err
		}
	case "plugin":
		if err := a.retryGatewayMutation(callCtx, func(ctx context.Context) error {
			return a.client.EnablePlugin(ctx, runtimeName)
		}); err != nil && !openClawRemediationSkipped(req.TargetType, runtimeName, err) {
			return http.StatusBadGateway, err
		}
		if runtimeName != policyName {
			if err := a.store.ClearActionFieldForConnector("plugin", runtimeName, actionConnector, "runtime"); err != nil {
				return http.StatusInternalServerError, err
			}
		}
	}
	return 0, nil
}

// decodeEnforcementRequest reads and validates an /enforce/* body.
func (a *APIServer) decodeEnforcementRequest(w http.ResponseWriter, r *http.Request) (enforcementRequest, bool) {
	var req enforcementRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return req, false
	}
	if req.TargetType == "" || req.TargetName == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_type and target_name are required"})
		return req, false
	}
	if !a.legacyEnforcementRows() && !assetListTargetTypes[req.TargetType] {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_type must be skill, mcp, plugin or tool"})
		return req, false
	}
	return req, true
}

// legacyEnforcementRows reports a Secure Client host, which keeps operator
// rows in the audit.db actions table unchanged.
func (a *APIServer) legacyEnforcementRows() bool {
	cfg := a.liveConfig()
	return cfg != nil && cfg.SecureClientIntegration()
}

// handleLegacyEnforceBlock is the Secure Client /enforce/block, unchanged.
func (a *APIServer) handleLegacyEnforceBlock(w http.ResponseWriter, r *http.Request, req enforcementRequest) {
	if a.store == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store not configured"})
		return
	}
	switch r.Method {
	case http.MethodPost:
		reason := req.Reason
		if reason == "" {
			reason = "blocked via REST API"
		}
		if err := a.store.SetActionField(req.TargetType, req.TargetName, "install", "block", reason); err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if a.logger != nil {
			_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIEnforceBlock), req.TargetName, fmt.Sprintf("type=%s reason=%s", req.TargetType, truncate(reason, 120)))
		}
		a.writeJSON(w, http.StatusOK, map[string]string{"status": "blocked"})
	case http.MethodDelete:
		if err := a.store.ClearActionField(req.TargetType, req.TargetName, "install"); err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if a.logger != nil {
			_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIEnforceUnblock), req.TargetName, fmt.Sprintf("type=%s", req.TargetType))
		}
		a.writeJSON(w, http.StatusOK, map[string]string{"status": "unblocked"})
	}
}

// legacyAllow is the Secure Client allow row write, unchanged.
func (a *APIServer) legacyAllow(targetType, name, reason string) error {
	if a.store == nil {
		return nil
	}
	if err := a.store.SetActionField(targetType, name, "install", "allow", reason); err != nil {
		return err
	}
	var errs []error
	if err := a.store.ClearActionField(targetType, name, "file"); err != nil {
		errs = append(errs, fmt.Errorf("clear file action: %w", err))
	}
	if err := a.store.ClearActionField(targetType, name, "runtime"); err != nil {
		errs = append(errs, fmt.Errorf("clear runtime action: %w", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("enforce: allow %s %q: partial cleanup: %v", targetType, name, errs)
	}
	return nil
}

func normalizePluginPolicyName(name string) string {
	if name == "" {
		return ""
	}
	base := filepath.Base(name)
	if base == "." || base == string(filepath.Separator) {
		return name
	}
	return base
}

func resolvePluginRuntimeActionName(store *audit.Store, rawName, policyName, actionConnector string) string {
	if store == nil {
		return policyName
	}
	candidates := []string{policyName}
	for _, suffix := range []string{"-plugin", "-provider"} {
		if strings.HasSuffix(policyName, suffix) {
			candidates = append(candidates, strings.TrimSuffix(policyName, suffix))
		}
	}
	if rawName != "" && rawName != policyName {
		candidates = append(candidates, rawName)
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		entry, err := store.GetActionForConnector("plugin", candidate, actionConnector)
		if err == nil && entry != nil && entry.Actions.Runtime == "disable" {
			return candidate
		}
	}
	return policyName
}

func (a *APIServer) handleEnforceBlocked(w http.ResponseWriter, r *http.Request) {
	a.writeEnforcementList(w, r, true)
}

func (a *APIServer) handleEnforceAllowed(w http.ResponseWriter, r *http.Request) {
	a.writeEnforcementList(w, r, false)
}

// writeEnforcementList answers GET /enforce/blocked|allowed from the live
// config's asset_policy lists (the actions table on Secure Client hosts).
func (a *APIServer) writeEnforcementList(w http.ResponseWriter, r *http.Request, blocked bool) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.legacyEnforcementRows() {
		a.writeJSON(w, http.StatusOK, configListEntries(a.liveConfig(), blocked))
		return
	}
	if a.store == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store not configured"})
		return
	}
	value := "allow"
	if blocked {
		value = "block"
	}
	entries, err := a.store.ListByAction("install", value)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, toEnforcementEntries(entries))
}

func (a *APIServer) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.store == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store not configured"})
		return
	}

	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive integer"})
			return
		}
		limit = parsed
	}
	if limit > 500 {
		limit = 500
	}

	alerts, err := a.store.ListAlerts(limit)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, alerts)
}

func (a *APIServer) handleAuditEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.store == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store not configured"})
		return
	}

	var event audit.Event
	if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if event.Action == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action is required"})
		return
	}
	if !audit.IsKnownAction(event.Action) && !audit.IsKnownActionPrefix(event.Action) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported action"})
		return
	}
	// Sandbox attribution comes only from an authenticated sandbox binding
	// (audit.CorrelationEnvelope), never from a request body.
	event.SandboxID, event.SandboxName = "", ""
	// The same holds for the agent identity and the verified caller facts.
	dropBodyAssignedIdentity(&event)
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.Severity == "" {
		event.Severity = "INFO"
	}
	if err := persistAuditEvent(a.logger, event); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *APIServer) handlePolicyEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r = a.pinRequestGeneration(r)

	var req policyEvaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Domain != "" && req.Domain != "admission" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported policy domain"})
		return
	}
	if req.Input.TargetType == "" || req.Input.TargetName == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input.target_type and input.target_name are required"})
		return
	}

	input := policy.AdmissionInput{
		TargetType: req.Input.TargetType,
		TargetName: req.Input.TargetName,
		Path:       req.Input.Path,
	}
	if req.Input.ScanResult != nil {
		input.ScanResult = &policy.ScanResultInput{
			MaxSeverity:   req.Input.ScanResult.MaxSeverity,
			TotalFindings: req.Input.ScanResult.TotalFindings,
			ScannerName:   req.Input.ScanResult.ScannerName,
			ExitCode:      req.Input.ScanResult.ExitCode,
			ScanError:     req.Input.ScanResult.ScanError,
		}
	}
	ctx, observation, err := a.startAPIPolicyEvaluationV8(
		r.Context(), "admission", req.Input.TargetType, req.Input.TargetName,
	)
	if err != nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}

	out, err := a.evaluateAdmissionPolicy(ctx, input, config.NormalizeConnectorName(req.Input.Connector))
	if err != nil {
		_ = observation.complete("error", "", "", err)
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	severity := ""
	if req.Input.ScanResult != nil {
		severity = req.Input.ScanResult.MaxSeverity
	}
	if err := observation.complete(out.Verdict, out.Reason, severity, nil); err != nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability runtime unavailable"})
		return
	}

	a.writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "data": out})
}

func (a *APIServer) handleSkills(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	data, err := a.client.GetSkillsStatus(ctx)
	if err != nil {
		a.writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (a *APIServer) handleMCPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if a.scannerCfg == nil {
		a.writeJSON(w, http.StatusOK, []config.MCPServerEntry{})
		return
	}

	servers, err := a.scannerCfg.ReadMCPServers()
	if err != nil {
		a.writeJSON(w, http.StatusOK, []config.MCPServerEntry{})
		return
	}

	a.writeJSON(w, http.StatusOK, servers)
}

func (a *APIServer) handleToolsCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if a.client == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway not connected"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	data, err := a.client.GetToolsCatalog(ctx)
	if err != nil {
		a.writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func scanAPIResponseEnvelope(result *scanner.ScanResult) map[string]interface{} {
	bySev := make(map[string]int)
	for _, f := range result.Findings {
		bySev[string(f.Severity)]++
	}
	return map[string]interface{}{
		"scan_id":                    observability.NewTimeOrderedID(),
		"verdict":                    string(result.MaxSeverity()),
		"provenance":                 version.Current(),
		"findings_count_by_severity": bySev,
		"result":                     result,
	}
}

// scanAdmissionPreview is what install admission would decide for the skill
// or plugin a REST scan just scanned at target: the policy, the asset_policy
// lists and the scanner gate the install watcher applies
// (evaluateAdmissionPolicy), with no side effect. An administrator scan
// outside the watcher blocks and quarantines nothing; it printed only the
// scanner verdict, with no policy result, and its audit scan row read warn
// for any finding, an INFO-only skill the policy admits included
// (GAP-2635). The asset is named by its folder, as the watcher names it,
// unless the request names it. Nil for a Secure Client host (its response
// and audit rows stay as on main) or when the policy cannot be evaluated.
func (a *APIServer) scanAdmissionPreview(
	ctx context.Context,
	cfg *config.Config,
	targetType, target, name string,
	result *scanner.ScanResult,
) *policy.AdmissionOutput {
	if cfg == nil || cfg.SecureClientIntegration() || result == nil {
		return nil
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = filepath.Base(filepath.Clean(target))
	}
	input := policy.AdmissionInput{
		TargetType: targetType,
		TargetName: name,
		Path:       target,
		ScanResult: &policy.ScanResultInput{
			MaxSeverity:   string(result.MaxSeverity()),
			TotalFindings: len(result.Findings),
			ScannerName:   result.Scanner,
			ExitCode:      result.ExitCode,
			ScanError:     result.ScanError,
		},
	}
	for _, finding := range result.Findings {
		input.ScanResult.Findings = append(input.ScanResult.Findings, policy.FindingInput{
			Severity: string(finding.Severity), Scanner: finding.Scanner, Title: finding.Title, RuleID: finding.RuleID,
		})
	}
	out, err := a.evaluateAdmissionPolicy(ctx, input, "")
	if err != nil || out == nil || strings.TrimSpace(out.Verdict) == "" {
		return nil
	}
	return out
}

// scanAdmissionVerdict is the audit scan verdict of a REST scan: the
// admission verdict the watcher would log for the same asset (clean,
// allowed, warning, rejected or blocked), or "" (findings read warn) when
// there is no preview.
func scanAdmissionVerdict(admission *policy.AdmissionOutput) string {
	if admission == nil {
		return ""
	}
	return admission.Verdict
}

// withScanAdmission adds the admission preview to a scan response as
// "admission": {verdict, reason, install_action}.
func withScanAdmission(envelope map[string]interface{}, admission *policy.AdmissionOutput) map[string]interface{} {
	if admission == nil {
		return envelope
	}
	envelope["admission"] = map[string]string{
		"verdict":        admission.Verdict,
		"reason":         admission.Reason,
		"install_action": admission.InstallAction,
	}
	return envelope
}

// withScannerSettings adds the scanner settings a scan ran with (policy,
// analyzers and judge model, never a key) so `defenseclaw scan skill|mcp`
// reports them as the per-user `skill scan` does. For MCP it names the
// analyzers that ran and adds a warning when the LLM judge did not run
// (GAP-2621). The Secure Client integration keeps its response unchanged.
func withScannerSettings(cfg *config.Config, kind string, result *scanner.ScanResult, envelope map[string]interface{}) map[string]interface{} {
	if cfg == nil || cfg.SecureClientIntegration() {
		return envelope
	}
	settings := map[string]interface{}{}
	switch kind {
	case "skill":
		settings["policy"] = cfg.Scanners.SkillScanner.EffectivePolicy()
		if cfg.Scanners.SkillScanner.UseLLM {
			settings["judge_model"] = cfg.ResolveLLM("scanners.skill").Model
		}
	case "mcp":
		model := cfg.ResolveLLM("scanners.mcp").Model
		var warnings []string
		if result != nil {
			warnings = append(warnings, result.Warnings...)
		}
		ran, llmRan, warning := mcpAnalyzersRan(cfg.Scanners.MCPScanner.EffectiveAnalyzers(), model, len(warnings) > 0)
		settings["analyzers"] = ran
		if llmRan {
			settings["judge_model"] = model
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
		if len(warnings) > 0 {
			envelope["warnings"] = warnings
		}
	}
	envelope["scanner_settings"] = settings
	return envelope
}

// mcpAnalyzersRan is the analyzer label an MCP scan reports: the explicit
// list, or auto (YARA, plus the LLM judge when a model is configured), less
// the LLM when the scanner said it skipped it. It also returns whether the
// judge ran and a warning when auto ran without a judge model.
func mcpAnalyzersRan(names []string, model string, llmSkipped bool) (string, bool, string) {
	auto := len(names) == 0
	if auto {
		names = []string{"yara"}
		if model != "" {
			names = append(names, "llm")
		}
	}
	ran := make([]string, 0, len(names))
	llmRan := false
	for _, name := range names {
		if name == "llm" {
			if llmSkipped {
				continue
			}
			llmRan = true
		}
		ran = append(ran, name)
	}
	label := strings.Join(ran, ", ")
	if label == "" {
		label = "none"
	}
	if auto {
		label = "auto (" + label + ")"
	}
	if auto && model == "" {
		return label, false, "LLM judge did not run: no LLM model is configured for the MCP scanner"
	}
	return label, llmRan, ""
}

// ---------------------------------------------------------------------------
// POST /v1/skill/scan — run skill scanner on a local path (Option 2: remote scan)
// ---------------------------------------------------------------------------

type skillScanRequest struct {
	Target string `json:"target"`
	Name   string `json:"name"`
}

func (a *APIServer) handleSkillScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req skillScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Target == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}
	if a.refuseOpenClawPluginPath(w, r, req.Target) {
		return
	}
	if a.rejectWindowsGatewayPath(w, "skill", req.Target, req.Target) {
		return
	}
	if isBundledSkillScanPath(req.Target) {
		a.writeJSON(w, http.StatusConflict, map[string]string{
			"error": "vendor-bundled skills are discovery-only and are not scanned or blocked",
		})
		return
	}

	if a.rejectUnreadableScanTarget(w, "skill", "target directory", req.Target, "SKILL.md") {
		return
	}

	if a.scannerCfg == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner not configured"})
		return
	}
	// Route through the unified resolver so top-level ``llm:`` defaults
	// flow into the skill scanner with ``scanners.skill.llm:`` overrides
	// applied on top. ``NewSkillScannerFromLLM`` is the post-v5
	// constructor; the legacy ``NewSkillScanner`` path is kept alive
	// only for tests that still pass ``InspectLLMConfig``.
	// The live config: scanner and llm edits reload hot.
	cfg := a.liveConfig()
	// The rule pack an install-time scan applies to a skill (none under the
	// Secure Client integration), so a scan reports what admission sees.
	skillScanner := scanner.NewSkillScannerFromLLM(
		cfg.Scanners.SkillScanner,
		cfg.ResolveLLM("scanners.skill"),
		cfg.CiscoAIDefense,
	)
	skillScanner.SecureClient = cfg.SecureClientIntegration()
	ss := guardrail.NewArtifactOverlay(skillScanner, installScanRulePack(""))

	ctx, cancel := context.WithTimeout(r.Context(), componentScanTimeout(cfg, "skill"))
	defer cancel()

	scanTarget, release, ok := a.openClawScanPath(w, r, req.Target)
	if !ok {
		return
	}
	defer release()
	result, err := ss.Scan(ctx, scanTarget)
	rebaseOpenClawScanResult(result, scanTarget, req.Target)
	if err == nil && !cfg.SecureClientIntegration() {
		err = scanner.JudgeFailure(result)
	}
	if err != nil {
		a.recordAPIScanErrorV8(r.Context(), "skill-scanner", "skill", classifyScanError(err))
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	admission := a.scanAdmissionPreview(r.Context(), cfg, config.AdmissionTypeSkill, req.Target, req.Name, result)
	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPISkillScan), req.Target, fmt.Sprintf("findings=%d max=%s", len(result.Findings), result.MaxSeverity()))
		_ = a.logger.LogScanWithCorrelation(r.Context(), result, scanAdmissionVerdict(admission), scanCorrelationForTarget(r.Context(), result, req.Target))
	}

	a.writeJSON(w, http.StatusOK, withScanAdmission(withScannerSettings(cfg, "skill", result, scanAPIResponseEnvelope(result)), admission))
}

// rejectUnreadableScanTarget answers with one plain line when the folder to
// scan is not there (404) or the account the gateway runs as is not allowed to
// read it, or a file the scanner must read in it (403): the scanner subprocess
// would otherwise die on the same error and the caller would get its process
// name, its exit code or its Python traceback (GAP-0229, GAP-0256). A path that
// exists but is not a directory is only logged: the scanner reports it.
func (a *APIServer) rejectUnreadableScanTarget(w http.ResponseWriter, kind, what, target string, mustRead ...string) bool {
	if a.rejectWindowsGatewayPath(w, kind, target, target) {
		return true
	}
	info, err := os.Stat(target)
	// Secure Client keeps the scan of main, which the scanner fails on
	// (issue #1092): nothing below applies to it.
	if a.managedAIDOnly() {
		if err != nil || !info.IsDir() {
			fmt.Fprintf(os.Stderr, "[api] warning: %s not found locally: %s\n", what, target)
		}
		return false
	}
	if errors.Is(err, fs.ErrPermission) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("the gateway's service account cannot read %s: copy the folder somewhere it can read, or grant that account read access", target),
		})
		return true
	}
	if errors.Is(err, fs.ErrNotExist) {
		a.writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("the folder does not exist: %s", target),
		})
		return true
	}
	if err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "[api] warning: %s not found locally: %s\n", what, target)
		return false
	}
	for _, name := range mustRead {
		file := filepath.Join(target, name)
		if a.rejectWindowsGatewayPath(w, kind, file, target) {
			return true
		}
		handle, openErr := os.Open(file)
		if errors.Is(openErr, fs.ErrPermission) {
			a.writeJSON(w, http.StatusForbidden, map[string]string{
				"error": fmt.Sprintf("the gateway's service account cannot read %s: grant that account read access to the file", file),
			})
			return true
		}
		if openErr == nil {
			_ = handle.Close()
		}
	}
	return false
}

// requireGatewayPathOutsideUserProfiles is the managed Windows profile
// check of a scan path (a seam for tests).
var requireGatewayPathOutsideUserProfiles = managed.RequireWindowsGatewayPathOutsideUserProfiles

// rejectWindowsGatewayPath answers 403 for a path the managed Windows gateway
// may not read. For a scan of kind ("" for none) it adds how an
// administrator scans target instead.
func (a *APIServer) rejectWindowsGatewayPath(w http.ResponseWriter, kind, path, target string) bool {
	if err := requireGatewayPathOutsideUserProfiles(path); err != nil {
		message := err.Error()
		if kind != "" {
			message += "; " + windowsProfileScanNextStep(kind, target)
		}
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": message})
		return true
	}
	return false
}

// windowsProfileScanNextStep is the next step of a managed Windows scan of a
// folder inside a user profile. The refusal said to scan it as the signed-in
// user, which managed scans refuse a standard account (GAP-0526); the
// documented route is an administrator's copy outside the profiles.
func windowsProfileScanNextStep(kind, target string) string {
	trimmed := strings.TrimRight(target, `\/`)
	name := trimmed[strings.LastIndexAny(trimmed, `\/`)+1:]
	if name == "" || strings.HasSuffix(name, ":") {
		name = kind
	}
	review := `C:\DefenseClawReview`
	copyTo := review + `\` + name
	quote := managed.PowerShellLiteral
	return "standard accounts cannot run managed scans, so an administrator copies the folder out of the profiles and scans the copy " +
		"from an elevated PowerShell prompt: `New-Item -ItemType Directory -Force " + quote(review) + " | Out-Null; " +
		"Copy-Item -Recurse -Force -LiteralPath " + quote(target) + " -Destination " + quote(copyTo) + "`, then `" +
		managed.WindowsAdminCommand("scan", kind, copyTo) + "`"
}

func (a *APIServer) isBundledMCPScanRequest(req mcpScanRequest) bool {
	if a == nil || a.scannerCfg == nil {
		return false
	}
	servers, err := a.scannerCfg.ReadMCPServersForConnector("codex")
	if err != nil {
		return false
	}
	for _, server := range servers {
		if !server.Bundled {
			continue
		}
		if req.Target == server.Name {
			return true
		}
		if req.Name == server.Name && (req.Target == server.Name || req.Target == server.URL) {
			return true
		}
	}
	return false
}

func isBundledSkillScanPath(path string) bool {
	if enforce.IsBundledSkillPath(path) {
		return true
	}
	resolved, err := winpath.EvalLinks(path)
	return err == nil && enforce.IsBundledSkillPath(resolved)
}

func (a *APIServer) isManagedPluginScanTarget(target string) bool {
	if a == nil || a.scannerCfg == nil || strings.TrimSpace(target) == "" {
		return false
	}
	reg := connector.NewDefaultRegistry()
	opts := connector.SetupOpts{WorkspaceDir: a.scannerCfg.ConnectorWorkspaceDir()}
	for _, name := range a.scannerCfg.ActiveConnectors() {
		conn, ok := reg.Get(name)
		if !ok {
			continue
		}
		for _, managedPath := range connector.ManagedPluginArtifacts(conn, opts) {
			if sameAPIScanPath(target, managedPath) {
				return true
			}
		}
	}
	return false
}

func sameAPIScanPath(left, right string) bool {
	leftAbs, leftErr := filepath.Abs(filepath.Clean(left))
	rightAbs, rightErr := filepath.Abs(filepath.Clean(right))
	if leftErr != nil || rightErr != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(leftAbs, rightAbs)
	}
	return leftAbs == rightAbs
}

func (a *APIServer) handlePluginScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req skillScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Target == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}
	if a.refuseOpenClawPluginPath(w, r, req.Target) {
		return
	}
	if a.rejectWindowsGatewayPath(w, "plugin", req.Target, req.Target) {
		return
	}
	if a.isManagedPluginScanTarget(req.Target) {
		a.writeJSON(w, http.StatusConflict, map[string]string{
			"error": "connector-managed plugins are lifecycle-owned and are not scanned",
		})
		return
	}

	if a.rejectUnreadableScanTarget(w, "plugin", "plugin target directory", req.Target) {
		return
	}

	cfg := a.liveConfig()
	if cfg == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner not configured"})
		return
	}

	ps := scanner.NewPluginScanner(cfg.Scanners.PluginScanner)
	ps.LLM = cfg.ResolveLLM("scanners.plugin")

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	scanTarget, release, ok := a.openClawScanPath(w, r, req.Target)
	if !ok {
		return
	}
	defer release()
	result, err := ps.Scan(ctx, scanTarget)
	rebaseOpenClawScanResult(result, scanTarget, req.Target)
	if err != nil {
		a.recordAPIScanErrorV8(r.Context(), "plugin-scanner", "plugin", classifyScanError(err))
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	admission := a.scanAdmissionPreview(r.Context(), cfg, config.AdmissionTypePlugin, req.Target, req.Name, result)
	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIPluginScan), req.Target, fmt.Sprintf("findings=%d max=%s", len(result.Findings), result.MaxSeverity()))
		_ = a.logger.LogScanWithCorrelation(r.Context(), result, scanAdmissionVerdict(admission), scanCorrelationForTarget(r.Context(), result, req.Target))
	}

	a.writeJSON(w, http.StatusOK, withScanAdmission(scanAPIResponseEnvelope(result), admission))
}

// ---------------------------------------------------------------------------
// POST /v1/mcp/scan — run MCP scanner on a URL or configured server name.
// ---------------------------------------------------------------------------

type mcpScanRequest struct {
	Target string `json:"target"`
	Name   string `json:"name"`
}

func mcpScanLocalPath(target string) bool {
	lower := strings.ToLower(target)
	windowsDrive := len(target) >= 2 && target[1] == ':' &&
		(target[0] >= 'A' && target[0] <= 'Z' || target[0] >= 'a' && target[0] <= 'z')
	if strings.HasPrefix(lower, "file:") || windowsDrive || filepath.IsAbs(target) {
		return true
	}
	if strings.Contains(target, "://") {
		return false
	}
	return target == "." || target == ".." || strings.ContainsAny(target, `/\`) ||
		strings.HasPrefix(target, "~") || strings.HasSuffix(lower, ".json")
}

func (a *APIServer) handleMCPScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req mcpScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Target == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}
	if mcpScanLocalPath(req.Target) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "local path targets are not supported by the MCP scan API; use a configured MCP server name or an MCP URL",
		})
		return
	}
	lowerTarget := strings.ToLower(req.Target)
	if strings.Contains(req.Target, "://") && !strings.HasPrefix(lowerTarget, "http://") &&
		!strings.HasPrefix(lowerTarget, "https://") && !strings.HasPrefix(lowerTarget, "ws://") &&
		!strings.HasPrefix(lowerTarget, "wss://") && !strings.HasPrefix(lowerTarget, "sse://") {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "unsupported MCP scan URL scheme; use http, https, ws, wss or sse",
		})
		return
	}

	if a.scannerCfg == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner not configured"})
		return
	}
	if a.isBundledMCPScanRequest(req) {
		a.writeJSON(w, http.StatusConflict, map[string]string{
			"error": "vendor-bundled MCP servers are discovery-only and are not scanned",
		})
		return
	}

	// The live config: scanner and llm edits reload hot.
	cfg := a.liveConfig()
	ms := scanner.NewMCPScannerFromLLM(
		cfg.Scanners.MCPScanner,
		cfg.ResolveLLM("scanners.mcp"),
		cfg.CiscoAIDefense,
	)
	ms.RulePack = scanner.MCPRulePackFor(cfg, "")

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	result, err := ms.Scan(ctx, req.Target)
	if err != nil {
		a.recordAPIScanErrorV8(r.Context(), "mcp-scanner", "mcp", classifyScanError(err))
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPIMCPScan), req.Target, fmt.Sprintf("findings=%d max=%s", len(result.Findings), result.MaxSeverity()))
		_ = a.logger.LogScanWithCorrelation(r.Context(), result, "", ScanCorrelationFromContext(r.Context()))
	}

	a.writeJSON(w, http.StatusOK, withScannerSettings(cfg, "mcp", result, scanAPIResponseEnvelope(result)))
}

// ---------------------------------------------------------------------------
// POST /v1/skill/fetch — tar.gz a skill directory and stream it back
// ---------------------------------------------------------------------------

type skillFetchRequest struct {
	Target string `json:"target"`
}

func (a *APIServer) handleSkillFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req skillFetchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Target == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}
	if a.rejectWindowsGatewayPath(w, "", req.Target, req.Target) {
		return
	}

	// Avarice F-3287: the legacy handler accepted any directory the
	// gateway process could read and streamed every regular file
	// inside it. A caller with the sidecar bearer token could ask
	// for ~/.defenseclaw, ~/.ssh, /etc, /private/etc/ssh, etc., and
	// receive a tarball of readable host files. Constrain req.Target
	// to a directory under one of the configured skill or plugin
	// roots, after fully resolving symlinks on both sides.
	resolvedTarget, err := winpath.EvalLinks(req.Target)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("target directory not found: %s", req.Target),
		})
		return
	}
	resolvedAbs, err := filepath.Abs(resolvedTarget)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("target directory not resolvable: %s", req.Target),
		})
		return
	}
	a.cfgMu.RLock()
	cfgSnap := a.scannerCfg
	a.cfgMu.RUnlock()
	var allowedRoots []string
	if cfgSnap != nil {
		allowedRoots = append(allowedRoots, cfgSnap.SkillDirs()...)
		allowedRoots = append(allowedRoots, cfgSnap.PluginDirs()...)
	}
	rootOK := false
	for _, root := range allowedRoots {
		if root == "" {
			continue
		}
		rr, rerr := winpath.EvalLinks(root)
		if rerr != nil {
			continue
		}
		rrAbs, aerr := filepath.Abs(rr)
		if aerr != nil {
			continue
		}
		if resolvedAbs == rrAbs {
			rootOK = true
			break
		}
		if strings.HasPrefix(resolvedAbs, rrAbs+string(os.PathSeparator)) {
			rootOK = true
			break
		}
	}
	if !rootOK {
		if a.logger != nil {
			_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPISkillFetch), req.Target,
				"result=rejected reason=outside-skill-roots (F-3287)")
		}
		a.writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "target is not under a configured skill or plugin root (F-3287)",
		})
		return
	}

	info, err := os.Stat(req.Target)
	if err != nil || !info.IsDir() {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("target directory not found: %s", req.Target),
		})
		return
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionAPISkillFetch), req.Target, "streaming skill tar.gz")
	}

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(req.Target)+".tar.gz"))
	w.WriteHeader(http.StatusOK)

	gw := gzip.NewWriter(w)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	base := req.Target
	_ = filepath.Walk(base, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil // skip unreadable files
		}

		// Skip node_modules and .git
		name := fi.Name()
		if fi.IsDir() && (name == "node_modules" || name == ".git") {
			return filepath.SkipDir
		}

		rel, _ := filepath.Rel(base, path)
		if rel == "." {
			return nil
		}

		// Sanitise: prevent path traversal in archive
		if strings.Contains(rel, "..") {
			return nil
		}

		header, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return nil
		}
		header.Name = rel

		if err := tw.WriteHeader(header); err != nil {
			return err
		}

		if fi.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			_, _ = io.Copy(tw, f)
		}

		return nil
	})
}

// ---------------------------------------------------------------------------
// POST /v1/guardrail/event — receive verdict telemetry from the guardrail proxy
// ---------------------------------------------------------------------------

type guardrailEventRequest struct {
	EvaluationID   string   `json:"evaluation_id"`
	Direction      string   `json:"direction"`
	Model          string   `json:"model"`
	Action         string   `json:"action"`
	RawAction      string   `json:"raw_action,omitempty"`
	WouldBlock     bool     `json:"would_block,omitempty"`
	Severity       string   `json:"severity"`
	Reason         string   `json:"reason"`
	Findings       []string `json:"findings"`
	ElapsedMs      float64  `json:"elapsed_ms"`
	CiscoElapsedMs float64  `json:"cisco_elapsed_ms"`
	TokensIn       *int64   `json:"tokens_in,omitempty"`
	TokensOut      *int64   `json:"tokens_out,omitempty"`
}

func (a *APIServer) handleGuardrailEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req guardrailEventRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.EvaluationID == "" || req.Direction == "" || req.Action == "" || req.Severity == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "evaluation_id, direction, action, and severity are required"})
		return
	}
	facts, err := newAPIGuardrailEventV8Facts(r.Context(), a.connectorName(), req)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// The local stderr diagnostic remains redacted. Canonical telemetry keeps
	// the source reason until the central per-destination redaction stage.
	redactedReason := logDisplayReason(req.Reason)
	redactedFindings := make([]string, len(req.Findings))
	for i, f := range req.Findings {
		redactedFindings[i] = logDisplayReason(f)
	}
	switch req.Action {
	case "block":
		fmt.Fprintf(os.Stderr, "[guardrail] BLOCKED %s: model=%s severity=%s reason=%q findings=%v\n",
			req.Direction, req.Model, req.Severity, redactedReason, redactedFindings)
	case "alert":
		fmt.Fprintf(os.Stderr, "[guardrail] ALERT %s: model=%s severity=%s reason=%q findings=%v\n",
			req.Direction, req.Model, req.Severity, redactedReason, redactedFindings)
	default:
		fmt.Fprintf(os.Stderr, "[guardrail] OK %s: model=%s severity=%s elapsed=%.0fms\n",
			req.Direction, req.Model, req.Severity, req.ElapsedMs)
	}
	if err := a.emitGuardrailEventV8(r.Context(), facts); err != nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability runtime unavailable"})
		return
	}

	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type guardrailEvaluateRequest struct {
	EvaluationID  string                      `json:"evaluation_id"`
	Direction     string                      `json:"direction"`
	Model         string                      `json:"model"`
	Mode          string                      `json:"mode"`
	ScannerMode   string                      `json:"scanner_mode"`
	LocalResult   *policy.GuardrailScanResult `json:"local_result"`
	CiscoResult   *policy.GuardrailScanResult `json:"cisco_result"`
	ContentLength int                         `json:"content_length"`
	ElapsedMs     float64                     `json:"elapsed_ms"`
}

func (a *APIServer) handleGuardrailEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r = a.pinRequestGeneration(r)

	var req guardrailEvaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.EvaluationID == "" || req.Direction == "" || req.Mode == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "evaluation_id, direction, and mode are required"})
		return
	}
	facts, err := newAPIGuardrailEvaluateV8RequestFacts(r.Context(), a, req)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req = facts.request

	fmt.Fprintf(os.Stderr, "[guardrail] evaluate >>> direction=%s model=%s mode=%s scanner_mode=%s content_len=%d\n",
		req.Direction, req.Model, req.Mode, req.ScannerMode, req.ContentLength)

	input := policy.GuardrailInput{
		Direction:     req.Direction,
		Model:         req.Model,
		Mode:          req.Mode,
		ScannerMode:   req.ScannerMode,
		LocalResult:   req.LocalResult,
		CiscoResult:   req.CiscoResult,
		ContentLength: req.ContentLength,
	}

	// Inject the live HILT configuration so the Rego policy reads
	// `input.hilt.*` and config.yaml stays the single source of truth.
	// Without this, the policy would fall back to `data.guardrail.hilt`
	// in policies/rego/data.json, which historically drifted out of sync
	// with config.yaml and surfaced HIGH-severity findings as `alert`
	// instead of `confirm`. See cmd_setup.py:_sync_guardrail_hilt_to_opa
	// for the legacy mirror — preserved as a fallback for non-gateway
	// callers (e.g. direct `opa eval`) but no longer authoritative for
	// requests routed through this endpoint.
	if a.scannerCfg != nil {
		a.cfgMu.RLock()
		hilt := a.decisionConfig(r.Context()).Guardrail.HILT
		a.cfgMu.RUnlock()
		minSev := strings.ToUpper(strings.TrimSpace(hilt.MinSeverity))
		if minSev == "" {
			minSev = "HIGH"
		}
		input.HILT = &policy.GuardrailHILTInput{
			Enabled:     hilt.Enabled,
			MinSeverity: minSev,
		}
		decisionCfg := a.decisionConfig(r.Context())
		block, alert := guardrailThresholdRanks(resolveThresholds(decisionCfg, profileRequestConnector(r.Context())))
		input.Thresholds = &policy.ThresholdsInput{
			Block:           block,
			Alert:           alert,
			CiscoTrustLevel: decisionCfg.Guardrail.EffectiveCiscoTrustLevel(),
		}
		if decisionCfg.SecureClientIntegration() {
			// The 1.0 verdict of this route read the data.json levels.
			thresholds := policy.SecureClientGuardrailThresholds(decisionCfg.PolicyDir)
			input.Thresholds = &thresholds
		}
	}

	startedAt := time.Now().UTC()
	var out *policy.GuardrailOutput
	if esOut, blocked := a.emergencyStopGuardrailEvaluate(r.Context()); blocked {
		out = esOut
	} else {
		var evalErr error
		out, evalErr = a.evaluateGuardrailPolicy(r.Context(), input)
		if evalErr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] evaluate error: %v\n", evalErr)
			a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": evalErr.Error()})
			return
		}
	}
	completedAt := time.Now().UTC()
	facts, err = facts.complete(out, startedAt, completedAt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] evaluate invalid output: %v\n", err)
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "guardrail output is invalid"})
		return
	}

	fmt.Fprintf(os.Stderr, "[guardrail] evaluate <<< action=%s severity=%s sources=%v reason=%q\n",
		out.Action, out.Severity, out.ScannerSources,
		logDisplayReason(truncate(out.Reason, 120)))

	runtime, ok := a.observabilityV8RuntimeEmitter().(apiGuardrailEvaluateV8Runtime)
	if !ok || runtime == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability runtime unavailable"})
		return
	}
	if err := facts.emit(r.Context(), runtime); err != nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability runtime unavailable"})
		return
	}

	a.writeJSON(w, http.StatusOK, out)
}

func (a *APIServer) handleGuardrailConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := map[string]interface{}{
			"mode":         "observe",
			"scanner_mode": "local",
		}
		if live := a.runtimeConfigSnapshot(); live != nil {
			cfg["mode"] = live.Guardrail.Mode
			cfg["scanner_mode"] = live.Guardrail.ScannerMode
			cfg["block_message"] = live.Guardrail.BlockMessage
			cfg["connector"] = live.Guardrail.Connector
			cfg["hilt_enabled"] = live.Guardrail.HILT.Enabled
			cfg["hilt_min_severity"] = live.Guardrail.HILT.MinSeverity
		}
		a.writeJSON(w, http.StatusOK, cfg)

	default:
		if r.Method == http.MethodPatch && a.managedAIDOnly() {
			// Secure Client keeps the managed refusal of main (issue #1092).
			a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "managed_enterprise config changes require operating-system administrator privileges; edit the managed config file or use the enterprise guardian"})
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func configFilePathForSnapshot(cfg *config.Config) string {
	if cfg != nil {
		if p := strings.TrimSpace(cfg.ConfigFilePath); p != "" {
			return p
		}
		if d := strings.TrimSpace(cfg.DataDir); d != "" {
			return filepath.Join(d, config.DefaultConfigName)
		}
	}
	return config.ConfigPath()
}

// policyConfigSnapshot keeps Secure Client on its start-time policy, while
// standalone and per-user requests follow the published generation.
func (a *APIServer) policyConfigSnapshot(g *Generation) *config.Config {
	if a.scannerCfg != nil && a.scannerCfg.SecureClientIntegration() {
		return a.scannerCfg
	}
	if g != nil && g.Config != nil {
		return g.Config
	}
	return a.runtimeConfigSnapshot()
}

func (a *APIServer) evaluateGuardrailPolicy(ctx context.Context, input policy.GuardrailInput) (*policy.GuardrailOutput, error) {
	generation := a.decisionGeneration(ctx)
	policyCfg := a.policyConfigSnapshot(generation)
	// Avarice F-3288: when a policy bundle is configured but
	// either the engine constructor or evaluation fails, the
	// previous code silently fell back to a built-in
	// severity-derived decision that allows clean/missing scanner
	// results and downgrades MEDIUM/HIGH to alert. That converted
	// every policy outage into a quiet enforcement bypass for
	// action-mode prompts. Load and evaluation failures still
	// fail closed. An empty Rego directory is config-only mode,
	// matching generation loading, so it uses the fallback below.
	if policyCfg != nil && policyCfg.PolicyDir != "" {
		if policyCfg.SecureClientIntegration() {
			// Secure Client keeps the engine load error of main (issue #1092).
			if err := policy.SecureClientPolicyLoadError(policyCfg.PolicyDir); err != nil {
				return policyOutageVerdict(input,
					fmt.Sprintf("policy engine load failed: %v", err)), nil
			}
		}
		prepared, err := a.preparedPolicyForGeneration(ctx, generation)
		if err == nil {
			out, evalErr := prepared.EvaluateGuardrail(ctx, input)
			if evalErr != nil {
				return policyOutageVerdict(input,
					fmt.Sprintf("policy evaluation failed: %v", evalErr)), nil
			}
			return out, nil
		}
		if policyCfg.SecureClientIntegration() || !errors.Is(err, policy.ErrNoModules) {
			return policyOutageVerdict(input,
				fmt.Sprintf("policy engine load failed: %v", err)), nil
		}
		// No Rego is config-only mode, as it is during generation loading.
	}

	// No Rego modules (or no policy directory): use the config-driven
	// severity fallback. Other load and evaluation errors fail closed.
	sev := "NONE"
	var sources []string
	for _, res := range []*policy.GuardrailScanResult{input.LocalResult, input.CiscoResult} {
		if res == nil {
			continue
		}
		rank := map[string]int{"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
		if rank[res.Severity] > rank[sev] {
			sev = res.Severity
		}
		if res.Severity != "NONE" {
			sources = append(sources, "scanner")
		}
	}

	action := guardrailFallbackActionForSeverity(sev)
	if thresholds := input.Thresholds; thresholds != nil && policyCfg != nil && !policyCfg.SecureClientIntegration() {
		// The request carries the resolved thresholds (config levels, pack
		// posture, Cisco trust level, HILT): apply them as the inspector
		// fallback does, so both no-OPA paths decide alike. Secure Client
		// keeps the default-posture answer of main (issue #1092).
		var local, cisco *ScanVerdict
		if input.LocalResult != nil {
			local = &ScanVerdict{Severity: input.LocalResult.Severity}
		}
		if input.CiscoResult != nil {
			cisco = &ScanVerdict{Severity: input.CiscoResult.Severity}
		}
		action = fallbackGuardrailVerdictForThresholds(local, cisco, *thresholds, input.Mode, input.HILT).Action
	}
	if input.Mode == "observe" && action == "block" {
		action = "alert"
	}

	return &policy.GuardrailOutput{
		Action:         action,
		Severity:       sev,
		Reason:         "built-in fallback (no policy configured)",
		ScannerSources: sources,
	}, nil
}

// policyOutageVerdict builds a fail-closed verdict for guardrail
// evaluations when a configured policy bundle cannot be loaded or
// evaluated. Action mode blocks; observe mode keeps the request
// flowing but loud-flags it via alert + would_block-style telemetry.
func policyOutageVerdict(input policy.GuardrailInput, reason string) *policy.GuardrailOutput {
	action := "block"
	if input.Mode == "observe" {
		action = "alert"
	}
	return &policy.GuardrailOutput{
		Action:         action,
		Severity:       "HIGH",
		Reason:         "guardrail failing closed: " + reason,
		ScannerSources: []string{"policy-outage"},
	}
}

// metricsMiddleware records generated HTTP request count and duration.
//
// SECURITY (Plan B5): only the matched ServeMux pattern may become a route
// label. Raw paths can contain the scoped OTLP path token and are
// attacker-controlled, so unmatched requests collapse to one bounded token.
func (a *APIServer) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runtime := a.apiOperationalV8Runtime()
		if runtime == nil {
			next.ServeHTTP(w, r)
			return
		}
		t0 := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			// An empty ServeMux pattern is an unmatched path. Never use the raw
			// path here: it may contain a path token and is attacker-controlled,
			// which would leak secrets and create unbounded metric cardinality.
			route = "unmatched"
		}
		recordAPIRequestV8(r.Context(), runtime, r.Method, route, sw.status, time.Since(t0))
	})
}

// statusWriter captures the HTTP status code for metrics.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.status = code
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *statusWriter) Flush() {
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the connection through the
// metrics writer (read deadlines, full duplex, and the bounded write of
// handleForeignHookSession).
func (sw *statusWriter) Unwrap() http.ResponseWriter { return sw.ResponseWriter }

type authenticatedInspectConnectorKey struct{}

func withAuthenticatedInspectConnector(ctx context.Context, connectorName string) context.Context {
	connectorName = canonicalConnectorRulePackKey(connectorName)
	if connectorName == "" {
		return ctx
	}
	return context.WithValue(ctx, authenticatedInspectConnectorKey{}, connectorName)
}

func authenticatedInspectConnector(ctx context.Context) string {
	connectorName, _ := ctx.Value(authenticatedInspectConnectorKey{}).(string)
	return canonicalConnectorRulePackKey(connectorName)
}

// requestGatewayToken is the credential a management request presents:
// Authorization: Bearer, X-DefenseClaw-Token, or X-DC-Auth: Bearer.
func requestGatewayToken(r *http.Request) string {
	token := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	}
	if token == "" {
		token = r.Header.Get("X-DefenseClaw-Token")
	}
	if token == "" {
		if dcAuth := r.Header.Get("X-DC-Auth"); strings.HasPrefix(dcAuth, "Bearer ") {
			token = strings.TrimPrefix(dcAuth, "Bearer ")
		}
	}
	return token
}

// tokenAuth wraps a handler with Bearer token authentication. Management
// clients may use Authorization, X-DefenseClaw-Token, or the proxy-compatible
// X-DC-Auth header; all are compared against the same gateway token.
// GET /health is exempt to allow unauthenticated health checks. In the
// standalone profile the listener proof route answers before authentication
// and never reaches next.
func (a *APIServer) tokenAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A helper bearer has one purpose. Handle it before health and the
		// other listener-proof carve-outs, so pairing it with a master token
		// cannot authorize another route.
		if r.URL.Path == sandboxapi.PathSecret {
			if r.Method != http.MethodGet || !connector.IsLoopback(r) || !soleBoxHelperBearer(r) ||
				a.requestUsesMasterAsBoxHelper(r) {
				writeSandboxSecretNotFound(w)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		masterToken := ""
		if a.scannerCfg != nil {
			masterToken = a.scannerCfg.Gateway.Token
		}
		if authorizationCarriesForeignSandboxCredential(r, masterToken) ||
			requestCarriesBoxHelperCredential(r, masterToken) || sandboxCredentialOutsideAuthorizationExceptMaster(r, masterToken) {
			a.emitHTTPAuthFailure(r.Context(), r, sanitizeRouteForTelemetry(r.URL.Path), gatewaylog.ErrCodeAuthInvalidToken, "invalid_token")
			writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		// The receipt capability is a transport property. Advertise it
		// before credential and admission work can use the hook's short
		// compatibility wait. Authentication still decides the final answer.
		if r.Method == http.MethodPost && connector.IsLoopback(r) {
			if _, ok := a.hookTokenScopeForPath(r.URL.Path); ok {
				if delivery := a.beginHookDeliveryReceipt(w, r); delivery != nil {
					r = withHookDeliveryReceipt(r, delivery)
				}
			}
		}
		if r.URL.Path == "/health" && r.Method == http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == connector.UserScopedListenerProofPath && a.userScopedCredentialsRequired() {
			// A standalone in-agent plugin on loopback TCP makes the
			// listener prove it is the gateway before it sends its per-user
			// credential (user_scoped_listener_proof.go). Every other
			// profile keeps the ordinary authentication below.
			a.serveUserScopedListenerProof(w, r)
			return
		}
		if isGatewayTokenListenerProofRequest(r) && (a.scannerCfg == nil || !a.scannerCfg.SecureClientIntegration()) {
			// The per-user OpenClaw plugin proves this listener with its
			// credential before it sends it (GAP-0594): the connector-scoped
			// plugin token (DESIGN-REVIEW-1 P1-2), or the gateway token.
			expected := ""
			if a.scannerCfg != nil {
				expected = a.scannerCfg.Gateway.Token
			}
			if !writeGatewayTokenListenerProof(w, r, a.openClawPluginProofToken(), expected) &&
				!writeOpenClawPluginAccountProof(w, r, a.openClawPluginProofToken(), a.openClawPluginAccount()) {
				a.emitHTTPAuthFailure(r.Context(), r, connector.UserScopedListenerProofPath,
					gatewaylog.ErrCodeAuthInvalidToken, userScopedListenerProofRefusedReason)
				writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			}
			return
		}
		route := r.Pattern
		if route == "" {
			// Sanitize so the OTLP path-token is never recorded as a
			// route attribute on auth-failure telemetry.
			route = sanitizeRouteForTelemetry(r.URL.Path)
		}
		ctx := r.Context()
		// Sandbox binding credentials are valid only on the sandbox ingress
		// listener. Refuse them before any other comparison so that no
		// loopback carve-out below (hook, OTLP, inspect, ACP) can ever be
		// reached with one, whatever header or path carries it.
		if requestCarriesSandboxCredential(r) {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "invalid_token")
			writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		// Fleet API routes carry their own token auth (fleet.API's
		// authMiddleware). Skip the gateway token only when Fleet is wired
		// and its token is configured, decided per request: a token read
		// from the environment at package init missed the .env Fleet setup
		// writes, and exempted the prefix with Fleet off (DAMAGE-678 B3).
		if strings.HasPrefix(r.URL.Path, "/api/v1/fleet/") && a.fleetAPI.AuthConfigured() {
			next.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == "/api/v1/acp/challenge" || r.URL.Path == "/api/v1/acp/evaluate") &&
			connector.IsLoopback(r) && r.Header.Get(acp.AuthKeyIDHeader) != "" {
			authenticated, token, nonce, ok := a.authenticateACPSignedRequest(r)
			if !ok {
				a.emitHTTPAuthFailure(a.withRevokedACPCredential(a.withACPCallerAccount(ctx, r), r), r, route, gatewaylog.ErrCodeAuthInvalidToken, "invalid_acp_signed_request")
				writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			if reason := a.acpCallerAccountRefusal(authenticated); reason != "" {
				a.emitHTTPAuthFailure(a.withACPCallerAccount(ctx, r), r, route, gatewaylog.ErrCodeAuthInvalidToken, reason)
				if reason == acpCallerAccountMismatchReason {
					// The caller holds the credential, so the refusal can be
					// signed and the guard can tell the borrower whose it is
					// instead of "revoked" (GAP-0690).
					writeACPSignedOtherAccountRefusal(w, r, token, nonce)
					return
				}
				writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			// The ACP credential that signed the request names who sent it:
			// the principal it was enrolled for on a managed gateway, the
			// gateway's own account on a per-user one. Identity headers the
			// caller sent stay claims.
			authenticated = authenticated.WithContext(a.attachACPSubject(authenticated.Context()))
			serveACPSignedResponse(w, authenticated, next, token, nonce)
			return
		}
		if r.URL.Path == "/api/v1/acp/challenge" || r.URL.Path == "/api/v1/acp/evaluate" {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "missing_acp_authenticated_transport")
			writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		token := requestGatewayToken(r)

		expected := ""
		if a.scannerCfg != nil {
			expected = a.scannerCfg.Gateway.Token
		}
		if expected == "" {
			// Fail closed when no token is configured. EnsureGatewayToken
			// synthesizes one at boot, so this branch
			// is unreachable in production. Treat it as a misconfiguration
			// (503) rather than silently allowing loopback — the previous
			// "no token, trust loopback" path was a local-IDOR risk.
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthMissingToken, "no_token_configured")
			writeJSONRefusal(w, `{"error":"sidecar misconfigured: no gateway token"}`, http.StatusServiceUnavailable)
			return
		}
		// Codex and Claude Code support arbitrary OTLP headers. Bind their
		// connector-scoped bearer to the authenticated source while keeping the
		// credential out of the URL. Once a scoped credential exists, refuse the
		// master gateway bearer for that source exactly as the path-token route
		// does; a leaked connector configuration must never grant management API
		// authority. Exporters that cannot set an authorization header use the
		// path form below.
		// The standalone profile accepts connector credentials only when they
		// are bound to one user (user_scoped_credentials.go): a request that
		// presents one is attributed to that user, and a connector-wide
		// credential, which every user of the connector used to hold, no
		// longer authenticates.
		userScoped := a.userScopedCredentialsRequired()
		if isUnscopedOTLPEndpointPath(r.URL.Path) && connector.IsLoopback(r) {
			source := normalizeConnectorTelemetrySource(r.Header.Get(otelSourceHeader))
			if scope, validSource := connector.OTLPPathTokenScopeForConnector(source); validSource {
				if identity, ok := a.lookupUserScopedCredential(connector.UserScopedOTLPCredential, string(scope), token); ok {
					r.Header.Set(otelSourceHeader, string(scope))
					a.serveUserScoped(w, r, route, identity, next, nil)
					return
				}
				scoped := a.lookupOTLPPathToken(string(scope))
				if scoped != "" {
					if !userScoped && token != "" && constantTimeStringMatch(token, scoped) {
						// Preserve only the canonical source name used to select the
						// credential so attribution cannot drift through an alias.
						r.Header.Set(otelSourceHeader, string(scope))
						r = r.WithContext(PromoteSessionIfAuthenticated(r.Context()))
						next.ServeHTTP(w, r)
						return
					}
					a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "invalid_scoped_header_token")
					writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
					return
				}
			}
		}
		if pathToken, source, ok := parseOTLPPathToken(r.URL.Path); ok && connector.IsLoopback(r) {
			if token == "" {
				if identity, ok := a.lookupUserScopedCredential(connector.UserScopedOTLPCredential, source, pathToken); ok {
					a.serveUserScoped(w, r, route, identity, next, nil)
					return
				}
			}
			scoped := a.lookupOTLPPathToken(source)
			if scoped != "" {
				if token != "" {
					a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "scoped_otlp_rejects_header_token")
					writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
					return
				}
				if !userScoped && constantTimeStringMatch(pathToken, scoped) {
					next.ServeHTTP(w, r)
					return
				}
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "invalid_scoped_path_token")
				writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			// Legacy compatibility only for deployments that have not
			// minted a scoped token for this source yet. Once a scoped
			// token exists, the master gateway bearer must not
			// authenticate /otlp/<source>/<token> paths because that
			// would turn a single connector settings-file leak into
			// full gateway authority.
			if token == "" && constantTimeStringMatch(pathToken, expected) {
				next.ServeHTTP(w, r)
				return
			}
		}
		if hookScope, ok := a.hookTokenScopeForPath(r.URL.Path); ok && connector.IsLoopback(r) && token != "" {
			if identity, ok := a.lookupUserScopedCredential(connector.UserScopedHookCredential, hookScope, token); ok {
				if a.refuseUnverifiedSurface(w, r, route, hookScope) {
					return
				}
				a.serveUserScoped(w, r, route, identity, next, func(ctx context.Context) context.Context {
					return withAuthenticatedHookConnector(ctx, hookScope)
				})
				return
			}
			if !userScoped && a.hookAPITokenMatches(hookScope, token) {
				r = r.WithContext(withAuthenticatedHookConnector(
					attachSecureClientUser(a.attachProcessOwnerSubject(PromoteSessionIfAuthenticated(r.Context()))),
					hookScope,
				))
				next.ServeHTTP(w, r)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/inspect/") && connector.IsLoopback(r) && token != "" {
			hookScope := strings.ToLower(strings.TrimSpace(r.Header.Get("X-DefenseClaw-Connector")))
			registered := false
			if a.connectorRegistry != nil && !connector.IsRemovedConnector(hookScope) {
				_, registered = a.connectorRegistry.Get(hookScope)
			}
			if registered {
				if identity, ok := a.lookupUserScopedCredential(connector.UserScopedHookCredential, hookScope, token); ok {
					if a.refuseUnverifiedSurface(w, r, route, hookScope) {
						return
					}
					a.serveUserScoped(w, r, route, identity, next, func(ctx context.Context) context.Context {
						return withAuthenticatedInspectConnector(ctx, hookScope)
					})
					return
				}
			}
			if registered && !userScoped && a.hookAPITokenMatches(hookScope, token) {
				r = r.WithContext(withAuthenticatedInspectConnector(
					attachSecureClientUser(a.attachProcessOwnerSubject(PromoteSessionIfAuthenticated(r.Context()))),
					hookScope,
				))
				next.ServeHTTP(w, r)
				return
			}
		}
		// The OpenClaw plugin credential authenticates only the closed route
		// table in openclaw_plugin_scope.go, on loopback; everything else
		// falls through to the master gateway token check below.
		if token != "" && !userScoped && connector.IsLoopback(r) && openClawPluginRoute(r.Method, r.URL.Path) &&
			a.openClawConnectorRegistered() && a.hookAPITokenMatches(openClawPluginScope, token) {
			r = r.WithContext(withAuthenticatedInspectConnector(
				a.attachProcessOwnerSubject(PromoteSessionIfAuthenticated(r.Context())),
				openClawPluginScope,
			))
			next.ServeHTTP(w, r)
			return
		}
		if token == "" {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthMissingToken, "missing_token")
			writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if !constantTimeStringMatch(token, expected) {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthInvalidToken, "invalid_token")
			writeJSONRefusal(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		// DeepSec S2.MEDIUM ("CorrelationMiddleware mints
		// unauthenticated agent sessions"): now that auth has
		// succeeded, upgrade the previously peeked agent identity
		// to a fully minted entry so authenticated traffic still
		// gets a stable agent_instance_id on its emissions.
		ctx = a.attachProcessOwnerSubject(PromoteSessionIfAuthenticated(r.Context()))
		if _, hook := a.hookTokenScopeForPath(r.URL.Path); hook || strings.HasPrefix(r.URL.Path, "/api/v1/inspect/") {
			// A hook that presents the gateway token: label its end user
			// as the scoped-token branches above do. CLI and status calls
			// are not attributed.
			ctx = attachSecureClientUser(ctx)
		}
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

// constantTimeStringMatch returns true iff a == b without leaking
// the timing of WHERE the strings diverge, AND without leaking the
// length of `expected` to a probing caller.
//
// Background (L6 hardening): subtle.ConstantTimeCompare(a, b) is
// constant-time WITHIN equal-length inputs, but it short-circuits
// with zero on a length mismatch. All gateway tokens today are
// 64-char hex (EnsureGatewayToken + EnsureOTLPPathToken both write
// 32 bytes hex-encoded), so the practical leak is bounded by that
// invariant. However:
//
//  1. A future caller (operator-provided token, plugin-supplied
//     scope) could feed a different-length value, regressing the
//     invariant silently.
//  2. The codeguard rule for constant-time crypto explicitly calls
//     out length-leak risk; defence in depth is cheap here.
//
// The fix is to hash both inputs with SHA-256 first, then compare
// the fixed-width 32-byte digests in constant time. The hash
// adds ≈microseconds to the auth path (negligible vs. socket I/O)
// and removes any timing observability of length differences.
//
// We deliberately do NOT use HMAC + a process-local key: the
// inputs are themselves high-entropy CSPRNG tokens and we're
// comparing for equality, not protecting against precomputation
// of "what's the token?" — the digest never leaves this comparison.
func constantTimeStringMatch(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func (a *APIServer) emitHTTPAuthFailure(ctx context.Context, r *http.Request, route string, code gatewaylog.ErrorCode, metricReason string) {
	a.emitHTTPAuthFailureForConnector(ctx, r, route, code, metricReason, "")
}

// emitHTTPAuthFailureForConnector is emitHTTPAuthFailure for a refusal that
// knows the connector route the caller asked for.
func (a *APIServer) emitHTTPAuthFailureForConnector(ctx context.Context, r *http.Request, route string, _ gatewaylog.ErrorCode, metricReason, connectorName string) {
	// Ordinary sidecar authentication failures use the canonical compliance
	// event plus its generated platform-health metric. OTLP receivers own the
	// more specific telemetry.authentication.failed event, including the inbound
	// signal and connector when those facts are known, and share the same
	// generated metric family. Both paths use fixed route labels and never fall
	// back to the legacy gateway event or Provider metric.
	if r != nil && !isOTLPEndpointPath(r.URL.Path) {
		// Target runtime startup guarantees the v8 graph. Missing capability,
		// collection disablement, or persistence failure cannot revive a legacy
		// gateway event or Provider metric.
		a.emitAPIAuthenticationFailureV8(ctx, metricReason, apiAuthenticationFailureFactsFor(ctx, route, connectorName))
		return
	}
	if r != nil {
		a.emitOTLPAuthenticationFailureV8(ctx, r, metricReason)
		metricRoute := "otlp"
		if signal, ok := otlpSignalFromRequestPath(r.URL.Path); ok {
			metricRoute += "-" + string(signal)
		}
		a.recordAPIAuthenticationFailureMetricV8(ctx, metricRoute, metricReason)
	}
}

// apiCSRFProtect is the CSRF gate for the REST API with structured auth telemetry.
//
// Plan A3 (S0.13): GET/HEAD remain exempt because the inspect handlers (and
// every state-changing endpoint) reject non-POST. OPTIONS is no longer a
// blanket exemption — CORS preflight is rejected via the same Sec-Fetch-Site
// gate that protects POST. There is no legitimate cross-origin caller of
// the sidecar API today; if one is added, it must explicitly bypass this
// gate by setting Sec-Fetch-Site to same-origin or none in a non-browser
// caller (where the header is absent).
func (a *APIServer) apiCSRFProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		route := r.Pattern
		if route == "" {
			// SECURITY (Plan B5): never let the path-token reach a metric label.
			route = sanitizeRouteForTelemetry(r.URL.Path)
		}
		ctx := r.Context()

		// Sec-Fetch-Site is a browser-enforced header that cannot be spoofed
		// by JavaScript. When present, reject cross-site requests outright.
		// For OPTIONS (CORS preflight), this is the primary signal.
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" {
			if sfs != "same-origin" && sfs != "none" {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "sec_fetch_site_rejected")
				writeJSONRefusal(w, `{"error":"cross-site request rejected"}`, http.StatusForbidden)
				return
			}
		}
		if _, _, ok := parseOTLPPathToken(r.URL.Path); ok && connector.IsLoopback(r) {
			// SECURITY (Plan B5 follow-up): the X-DefenseClaw-Client header
			// CANNOT be enforced here because some OTLP exporters cannot set
			// arbitrary HTTP headers — only
			// path / Content-Type / body. We do however enforce:
			//   1. Loopback (the conditional above; a non-loopback request
			//      bypasses this branch entirely and falls into the standard
			//      CSRF gate).
			//   2. localhost Origin if the browser supplied one (prevents
			//      non-loopback DNS rebinding from sneaking through).
			//   3. An OTLP Content-Type, mirroring the unparameterized
			//      /v1/logs|metrics|traces gate below, so a browser cannot
			//      smuggle a CSRF POST with default text/plain or
			//      application/x-www-form-urlencoded.
			if origin := r.Header.Get("Origin"); origin != "" && !isLocalhostOrigin(origin) {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthOriginBlocked, "origin_blocked")
				writeJSONRefusal(w, `{"error":"non-localhost Origin rejected"}`, http.StatusForbidden)
				return
			}
			if !isOTLPContentType(r.Header.Get("Content-Type")) {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "bad_content_type")
				writeJSONRefusal(w, `{"error":"Content-Type must be application/json or application/x-protobuf"}`, http.StatusUnsupportedMediaType)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// CORS preflights legitimately have no body / Content-Type but
		// browsers always set Origin and Sec-Fetch-Site=cross-site for them.
		// If an OPTIONS reaches here with same-origin / no Sec-Fetch-Site
		// (curl, internal callers) it must still present the CSRF tag.
		if r.Method == http.MethodOptions {
			if r.Header.Get("X-DefenseClaw-Client") == "" {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "csrf_mismatch_options")
				writeJSONRefusal(w, `{"error":"missing X-DefenseClaw-Client header"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if r.Header.Get("X-DefenseClaw-Client") == "" {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "csrf_mismatch")
			writeJSONRefusal(w, `{"error":"missing X-DefenseClaw-Client header"}`, http.StatusForbidden)
			return
		}

		ct := r.Header.Get("Content-Type")
		if isOTLPEndpointPath(r.URL.Path) || isSandboxRelayOTLPPath(r.URL.Path) {
			if !isOTLPContentType(ct) {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "bad_content_type")
				writeJSONRefusal(w, `{"error":"Content-Type must be application/json or application/x-protobuf"}`, http.StatusUnsupportedMediaType)
				return
			}
		} else if !strings.Contains(ct, "application/json") {
			a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthCSRFMismatch, "bad_content_type")
			writeJSONRefusal(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !isLocalhostOrigin(origin) {
				a.emitHTTPAuthFailure(ctx, r, route, gatewaylog.ErrCodeAuthOriginBlocked, "origin_blocked")
				writeJSONRefusal(w, `{"error":"non-localhost Origin rejected"}`, http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

const otlpRequestBodyMaxBytes int64 = 64 << 20

// apiRequestBodyMaxBytes is the ordinary API request body limit, read from the
// embedded limits file the OpenClaw plugin build copies too.
var apiRequestBodyMaxBytes = func() int64 {
	var limits struct {
		BodyMax int64 `json:"body_max_bytes"`
	}
	if err := json.Unmarshal(publicschemas.InspectToolRequestLimits, &limits); err != nil || limits.BodyMax <= 0 {
		panic("gateway: schemas/inspect-tool-request-limits.json has no body_max_bytes")
	}
	return limits.BodyMax
}()

// apiBodyLimitMiddleware preserves the ordinary API mutation ceiling while
// allowing exact OTLP-HTTP ingest routes to receive exporter batches. The
// 64 MiB OTLP limit follows the protocol's recommended receiver default and
// matches the observability pipeline's supported maximum export batch size.
func apiBodyLimitMiddleware(next http.Handler, maxBytes, otlpMaxBytes int64) http.Handler {
	return bodyLimitMiddleware(next, func(r *http.Request) int64 {
		if isOTLPEndpointPath(r.URL.Path) {
			return otlpMaxBytes
		}
		return maxBytes
	})
}

// maxBodyMiddleware applies one uniform cap to all state-changing methods.
func maxBodyMiddleware(next http.Handler, maxBytes int64) http.Handler {
	return bodyLimitMiddleware(next, func(*http.Request) int64 { return maxBytes })
}

func bodyLimitMiddleware(next http.Handler, maxBytes func(*http.Request) int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			limit := maxBytes(r)
			if r.Header.Get(hookexec.HookDeliveryReceiptHeader) == "1" {
				limit += int64(len(hookexec.HookDeliveryReceiptBlock))
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// csrfProtect wraps a handler with localhost CSRF defenses. Mutating methods
// (POST, PUT, PATCH, DELETE) require:
//  1. X-DefenseClaw-Client header (blocks simple/no-cors browser requests)
//  2. Content-Type containing "application/json"
//  3. Origin, if present, must be a localhost address
//
// Read-only requests (GET, HEAD, OPTIONS) are exempt.
func csrfProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" {
			if sfs != "same-origin" && sfs != "none" {
				writeJSONRefusal(w, `{"error":"cross-site request rejected"}`, http.StatusForbidden)
				return
			}
		}

		if r.Header.Get("X-DefenseClaw-Client") == "" {
			writeJSONRefusal(w, `{"error":"missing X-DefenseClaw-Client header"}`, http.StatusForbidden)
			return
		}

		ct := r.Header.Get("Content-Type")
		if !strings.Contains(ct, "application/json") {
			writeJSONRefusal(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !isLocalhostOrigin(origin) {
				writeJSONRefusal(w, `{"error":"non-localhost Origin rejected"}`, http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// writeJSONRefusal writes a CSRF gate refusal: its body is JSON, so it is
// served as application/json like every other API error (GAP-0569), not as
// http.Error's text/plain. Bodies and status codes are unchanged.
func writeJSONRefusal(w http.ResponseWriter, body string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body+"\n")
}

func isLocalhostOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (a *APIServer) writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// componentScanTimeout bounds one REST or hook scan of component. A skill
// scan follows scanners.skill_scanner.timeouts.scan_s, as the install watcher
// does, so a judge-on scan of a large skill is not cut at two minutes while
// the watcher waits for it (GAP-0301). Plugin and MCP scans keep two minutes,
// and so does a Secure Client host, as on main (issue #1092).
func componentScanTimeout(cfg *config.Config, component string) time.Duration {
	if component == "skill" && cfg != nil && !cfg.SecureClientIntegration() {
		return time.Duration(cfg.Scanners.SkillScanner.ScanTimeoutSeconds()) * time.Second
	}
	return 120 * time.Second
}

func toEnforcementEntries(entries []audit.ActionEntry) []enforcementEntry {
	out := make([]enforcementEntry, 0, len(entries))
	for _, entry := range entries {
		out = append(out, enforcementEntry{
			ID:         entry.ID,
			TargetType: entry.TargetType,
			TargetName: entry.TargetName,
			Reason:     entry.Reason,
			UpdatedAt:  entry.UpdatedAt,
		})
	}
	return out
}

// evaluateAdmissionPolicy evaluates admission with the input built from the
// config of the generation the request is pinned to (else the live config):
// the compiled admission: and the asset_policy lists. The built-in Go twin
// runs only when OPA fails. OPA is that generation's prepared query
// (prepared once for an API server without a generation), so a reload during
// the request cannot pair one generation's query with another's lists
// (GAP-0873).
func (a *APIServer) evaluateAdmissionPolicy(ctx context.Context, input policy.AdmissionInput, connector string) (*policy.AdmissionOutput, error) {
	cfg := a.requestConfig(ctx)
	input.BlockList, input.AllowList = policy.AssetPolicyListsFor(cfg, config.AssetPolicyInput{
		TargetType: input.TargetType, Name: input.TargetName, Connector: connector, SourcePath: input.Path,
	})
	input.Admission = policy.AdmissionFor(policy.CompileAdmission(cfg), input.TargetType)
	secureClient := cfg != nil && cfg.SecureClientIntegration()
	if !secureClient {
		input.VerifyFirstParty()
	}
	if secureClient {
		input.BlockList, input.AllowList = a.legacyPolicyListEntries(true), a.legacyPolicyListEntries(false)
		// The engine of main needed data.json: without it, main answered from
		// its fallback even when policy_dir held Rego modules (issue #1092).
		if policy.SecureClientPolicyLoadError(a.startPolicyDir()) != nil {
			return policy.EvaluateSecureClientAdmission(input, a.startPolicyDir()), nil
		}
	}
	if a.generationSource != nil || (a.scannerCfg != nil && a.scannerCfg.PolicyDir != "") {
		if prepared, err := a.preparedPolicy(ctx); err == nil {
			if out, err := prepared.EvaluateAdmission(ctx, input); err == nil && out != nil {
				return out, nil
			}
		}
	}
	if secureClient {
		// Secure Client keeps the admission fallback of main (issue #1092).
		return policy.EvaluateSecureClientAdmission(input, a.startPolicyDir()), nil
	}
	return policy.EvaluateAdmissionFallback(input), nil
}

// startPolicyDir is the policy_dir of the start-time configuration.
func (a *APIServer) startPolicyDir() string {
	if a.scannerCfg == nil {
		return ""
	}
	return a.scannerCfg.PolicyDir
}

// legacyPolicyListEntries is the Secure Client block/allow list read from
// the actions table, unchanged.
func (a *APIServer) legacyPolicyListEntries(blocked bool) []policy.ListEntry {
	if a.store == nil {
		return nil
	}
	value := "allow"
	if blocked {
		value = "block"
	}
	actions, err := a.store.ListByAction("install", value)
	if err != nil {
		return nil
	}
	entries := make([]policy.ListEntry, 0, len(actions))
	for _, action := range actions {
		entries = append(entries, policy.ListEntry{
			TargetType: action.TargetType,
			TargetName: action.TargetName,
			Reason:     action.Reason,
		})
	}
	return entries
}

func classifyScanError(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "not_found"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found") || strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "cannot find the file specified") ||
		strings.Contains(msg, "cannot find the path specified"):
		return "not_found"
	case strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "parse") || strings.Contains(msg, "unmarshal") || strings.Contains(msg, "json"):
		return "parse"
	default:
		return "crash"
	}
}

// ---------------------------------------------------------------------------
// POST /policy/reload — rebuild the live config and policy generation from disk
// ---------------------------------------------------------------------------

func (a *APIServer) handlePolicyReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	policyCfg := a.policyConfigSnapshot(a.generation())
	if policyCfg == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy configuration unavailable"})
		return
	}
	if policyCfg.SecureClientIntegration() && strings.TrimSpace(policyCfg.PolicyDir) == "" {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Secure Client policy_dir not configured"})
		return
	}
	if a.observabilityV8RuntimeEmitter() == nil || a.logger == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "observability runtime unavailable"})
		return
	}
	recordFailure := func(reason string) {
		_ = a.recordAPIPolicyReloadMetricV8(r.Context(), "failed")
		_ = a.emitAPIPolicyReloadRejectedV8(r.Context(), reason)
	}
	// On a standalone managed computer only the lifecycle records a new
	// config or policy generation (a signed bundle once trust anchors are
	// installed). The API loads that recorded generation and nothing else:
	// the Windows lifecycle asks for it because a directory notification can
	// be lost during the atomic config replacement. The lifecycle still
	// confirms the generation the gateway then reports.
	reload, managedHost := a.policyReloader, false
	if cfg := a.runtimeConfigSnapshot(); policyCfg.StandaloneEnterprise() || cfg != nil && cfg.StandaloneEnterprise() {
		reload, managedHost = a.recordedGenerationReloader, true
	}
	refuse := func(cause string) {
		message := managedPolicyReloadRefusal(cause)
		recordFailure(message)
		a.writeJSON(w, http.StatusForbidden, map[string]string{
			"error":  message,
			"status": "refused",
		})
	}
	if managedHost && reload == nil {
		refuse("this gateway cannot load a recorded generation over the API")
		return
	}

	// Secure Client keeps the reload check of main (issue #1092): it fails
	// while the policy directory has no data.json.
	if policyCfg.SecureClientIntegration() {
		if err := policy.SecureClientPolicyLoadError(policyCfg.PolicyDir); err != nil {
			recordFailure(err.Error())
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error":  "reload failed: " + err.Error(),
				"status": "failed",
			})
			return
		}
	}

	// Rebuild the configuration generation now: Rego modules and rule packs
	// are prepared once and swapped atomically, or the live generation stays.
	if reload == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy reload is not available"})
		return
	}
	if err := reload(); err != nil {
		if managedHost && errors.Is(err, errNoRecordedGeneration) {
			refuse(strings.TrimPrefix(err.Error(), errNoRecordedGeneration.Error()+": "))
			return
		}
		recordFailure(err.Error())
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":  "reload failed: " + err.Error(),
			"status": "failed",
		})
		return
	}

	if err := a.logger.LogActionCtx(r.Context(), string(audit.ActionPolicyReload), policyCfg.PolicyDir, "policy and config reloaded via API"); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy reloaded but compliance logging failed"})
		return
	}
	if err := a.recordAPIPolicyReloadMetricV8(r.Context(), "success"); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy reloaded but observability metric failed"})
		return
	}

	reloaded := map[string]any{
		"status":     "reloaded",
		"policy_dir": policyCfg.PolicyDir,
	}
	// The live generation after the rebuild, so a caller can say which policy is enforcing now.
	if g := livePolicyGeneration(); g != nil {
		reloaded["generation"] = g.N
		reloaded["digest"] = g.Digest
	}
	a.writeJSON(w, http.StatusOK, reloaded)
}

// codeScanRequest is the payload for POST /api/v1/scan/code.
type codeScanRequest struct {
	Path string `json:"path"`
}

// handleCodeScan runs the built-in source-code scanner suite on the given
// filesystem path and returns the ScanResult with OTel signals emitted via
// the shared audit logger.
func (a *APIServer) handleCodeScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req codeScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Path == "" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path is required"})
		return
	}

	rulesDir := ""
	if a.scannerCfg != nil {
		rulesDir = a.scannerCfg.Scanners.CodeGuard
	}

	codeScanner := scanner.ScanCode
	if a.codeScanner != nil {
		codeScanner = a.codeScanner
	}
	if a.refuseOpenClawPluginPath(w, r, req.Path) {
		return
	}
	scanPath, release, ok := a.openClawScanPath(w, r, req.Path)
	if !ok {
		return
	}
	defer release()
	result, err := codeScanner(r.Context(), scanPath, rulesDir)
	rebaseOpenClawScanResult(result, scanPath, req.Path)
	if err != nil {
		a.recordAPIScanErrorV8(r.Context(), "codeguard", "code", classifyScanError(err))
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// The canonical logger intentionally neutralizes sensitive findings in
	// place before persistence. Snapshot scanner-owned response facts first so
	// the detached output projector can preserve safe location/remediation
	// context while independently removing detected spans.
	responseSource := scanoutput.Clone(result)
	if a.logger != nil {
		_ = a.logger.LogScanWithCorrelation(r.Context(), result, "", ScanCorrelationFromContext(r.Context()))
	}

	// Canonical persistence above owns the raw local facts. Project a detached
	// response copy so detector-recognized spans are protected while ordinary
	// file/line and remediation context remains useful. The REST contract has
	// no raw-output switch; only the local CLI can make that explicit choice.
	a.writeJSON(w, http.StatusOK, a.codeScanOutputProjector().Project(responseSource))
}

func (a *APIServer) codeScanOutputProjector() *scanoutput.Redactor {
	if a == nil {
		return scanoutput.NewUnavailableRedactor()
	}
	a.scanOutputRedactionMu.Lock()
	defer a.scanOutputRedactionMu.Unlock()
	if a.scanOutputRedactor != nil {
		return a.scanOutputRedactor
	}
	cfg := a.runtimeConfigSnapshot()
	dataDir := ""
	if cfg != nil {
		dataDir = strings.TrimSpace(cfg.DataDir)
	}
	var (
		redactor *scanoutput.Redactor
		err      error
	)
	if dataDir == "" {
		redactor, err = scanoutput.NewEphemeralRedactor()
	} else {
		redactor, err = scanoutput.LoadRedactor(dataDir)
	}
	if err != nil || redactor == nil {
		// Fail closed for this response, but retry after an operator repairs
		// key custody instead of pinning degraded output for process lifetime.
		return scanoutput.NewUnavailableRedactor()
	}
	a.scanOutputRedactor = redactor
	return redactor
}

// handleNetworkEgress serves GET /api/v1/network-egress and
// POST /api/v1/network-egress.
//
// GET  — list structured outbound network call records from the audit DB.
//
//	Query params:
//	  limit=N    (default 50, max 500)
//	  hostname=H (filter to exact hostname)
//
// POST — ingest a single egress event from an external observer (e.g. a
//
//	runtime hook running inside the agent process) so that it is
//	persisted alongside tool-lifecycle events.
func (a *APIServer) handleNetworkEgress(w http.ResponseWriter, r *http.Request) {
	if a.store == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store not configured"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		a.handleNetworkEgressList(w, r)
	case http.MethodPost:
		a.handleNetworkEgressIngest(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *APIServer) handleNetworkEgressList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	limit := 50
	if raw := q.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 500 {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be 1–500"})
			return
		}
		limit = parsed
	}

	f := audit.NetworkEgressFilter{
		Hostname:    q.Get("hostname"),
		SessionID:   q.Get("session_id"),
		AgentID:     q.Get("agent_id"),
		RootAgentID: q.Get("root_agent_id"),
		UserID:      q.Get("user_id"),
		Limit:       limit,
	}

	// ?blocked=true|false — optional boolean filter
	if raw := q.Get("blocked"); raw != "" {
		var b bool
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "true", "1":
			b = true
		case "false", "0":
			b = false
		default:
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "blocked must be true, false, 1, or 0"})
			return
		}
		f.Blocked = &b
	}

	// ?since=<RFC3339> — optional time lower-bound filter
	if raw := q.Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "since must be RFC3339 (e.g. 2026-01-02T15:04:05Z)"})
			return
		}
		f.Since = t
	}

	events, err := a.store.QueryNetworkEgressEvents(f)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	type response struct {
		Events []audit.NetworkEgressRow `json:"events"`
		Count  int                      `json:"count"`
	}
	if events == nil {
		events = []audit.NetworkEgressRow{}
	}
	a.writeJSON(w, http.StatusOK, response{Events: events, Count: len(events)})
}

func (a *APIServer) handleNetworkEgressIngest(w http.ResponseWriter, r *http.Request) {
	var evt audit.NetworkEgressEvent
	if err := json.NewDecoder(r.Body).Decode(&evt); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := evt.Validate(); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	env := audit.EnvelopeFromContext(r.Context())
	identity := AgentIdentityFromContext(r.Context())
	evt.SessionID = firstNonEmpty(SessionIDFromContext(r.Context()), env.SessionID, evt.SessionID)
	evt.Connector = firstNonEmpty(env.Connector, evt.Connector)
	evt.AgentID = firstNonEmpty(identity.AgentID, env.AgentID, evt.AgentID)
	evt.ToolID = firstNonEmpty(env.ToolID, evt.ToolID)
	requestUser := resolveHTTPUserIdentity(r, nil)
	evt.UserID = firstNonEmpty(requestUser.ID, evt.UserID)
	evt.UserIDKind = ""
	if evt.UserID == requestUser.ID {
		evt.UserIDKind = requestUser.IDKind
	}
	if evt.AgentLifecycleID == "" && evt.Connector != "" && evt.SessionID != "" && evt.AgentID != "" {
		evt.AgentLifecycleID = stableLLMEventID("lifecycle", evt.Connector, evt.SessionID, evt.AgentID)
	}
	if snapshot, ok := a.hookLifecycleSnapshot(evt.Connector, evt.SessionID, evt.AgentID); ok {
		evt.RootAgentID = firstNonEmpty(evt.RootAgentID, snapshot.RootAgentID, snapshot.AgentID)
		evt.ParentAgentID = firstNonEmpty(evt.ParentAgentID, snapshot.ParentAgentID)
		evt.RootSessionID = firstNonEmpty(evt.RootSessionID, snapshot.RootSessionID, snapshot.SessionID)
		if snapshot.LifecycleID != "" {
			evt.AgentLifecycleID = snapshot.LifecycleID
		}
		if snapshot.ExecutionID != "" {
			evt.AgentExecutionID = snapshot.ExecutionID
		}
	}
	evt.RootAgentID = firstNonEmpty(evt.RootAgentID, evt.AgentID)
	evt.RootSessionID = firstNonEmpty(evt.RootSessionID, evt.SessionID)

	if a.logger == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit logger not configured"})
		return
	}
	if err := a.logger.LogNetworkEgress(r.Context(), evt); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// connectorProxyBindsByName reports whether the named connector puts the
// DefenseClaw proxy in its LLM data path, resolved through the connector
// registry so status can never disagree with what the sidecar actually binds.
// An unknown or unregistered name keeps the conservative proxy default that
// plugin connectors have always had.
func connectorProxyBindsByName(name string) bool {
	conn, ok := sharedDefaultRegistry().Get(strings.ToLower(strings.TrimSpace(name)))
	if !ok {
		return true
	}
	return proxyShouldBindForConnector(conn, nil)
}

// scanCorrelationWithJudge is ScanCorrelationFromContext plus the LLM judge
// model the skill or plugin scan ran with, so its audit rows say the judge
// ran, as the install watcher rows do (GAP-0575, GAP-2435).
// scanCorrelationForTarget is scanCorrelationWithJudge plus, when the request
// names no verified caller (an administrator's scan on a managed host), the
// enrolled user whose home holds target: the scan, scan-finding rows then
// name the user whose asset it was, as the watcher's rows do (GAP-0575).
// Secure Client rows keep their shape.
func scanCorrelationForTarget(ctx context.Context, result *scanner.ScanResult, target string) audit.ScanCorrelation {
	correlation := scanCorrelationWithJudge(ctx, result)
	if correlation.UserID != "" || ManagedEnterpriseActive() {
		return correlation
	}
	if owners := scanAssetOwners.Load(); owners != nil {
		if owner, ok := watcher.AssetOwnerOf(*owners, target); ok {
			correlation.UserID, correlation.UserIDKind, correlation.UserName = owner.ID, owner.IDKind, owner.Name
		}
	}
	return correlation
}

func scanCorrelationWithJudge(ctx context.Context, result *scanner.ScanResult) audit.ScanCorrelation {
	correlation := ScanCorrelationFromContext(ctx)
	if result != nil {
		correlation.JudgeModel = result.JudgeModel
	}
	return correlation
}
