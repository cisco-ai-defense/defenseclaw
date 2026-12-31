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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/configs"
	"github.com/defenseclaw/defenseclaw/internal/daemon"
	"github.com/defenseclaw/defenseclaw/internal/enforce"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/fleet"
	fleetmanager "github.com/defenseclaw/defenseclaw/internal/fleet/manager"
	fleetmqtt "github.com/defenseclaw/defenseclaw/internal/fleet/mqtt"
	fleetpolicy "github.com/defenseclaw/defenseclaw/internal/fleet/policy"
	fleetverdict "github.com/defenseclaw/defenseclaw/internal/fleet/verdict"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/notifier"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/managed/cmidbroker"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/notify"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/policy"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/routing"
	"github.com/defenseclaw/defenseclaw/internal/routing/engine"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
	"github.com/defenseclaw/defenseclaw/internal/version"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
	"github.com/google/uuid"
)

var launchConfigRestartHelper = defaultLaunchConfigRestartHelper
var validateManagedGuardianAuthorization = managed.AcceptTrustedFileDrift

const (
	modelRouterHealthCheckInterval = 10 * time.Second
	modelRouterHealthCheckTimeout  = 2 * time.Second
	modelRouterHealthProbeError    = "semantic router health probe failed"
)

type modelRouterHealthChecker interface {
	Healthy(context.Context) bool
}

// Sidecar is the long-running process that connects to the agent gateway,
// watches for skill installs, and exposes a local REST API.
type Sidecar struct {
	// substrateBuild, set by serve --substrate, makes the API server also
	// serve the Agent Substrate listeners (substrate_leader.go).
	substrateBuild SubstrateBuilder
	// installWatcher is the running install watcher, nil while none runs;
	// a reload that changes a denied list asks it to rescan (GAP-0627).
	installWatcher atomic.Pointer[watcher.InstallWatcher]
	// enrolledMCPRefresh brings the running watcher's list of the enrolled
	// users' MCP servers up to date before an MCP tool call is decided
	// (managed Windows only, GAP-0216); nil while no such watcher runs.
	enrolledMCPRefresh atomic.Pointer[enrolledMCPRefresher]
	// projectSkills are the project skill folders the hooks report, which
	// the install watcher watches next to the connectors' (GAP-1063).
	projectSkills projectSkillRoots
	// hookMCP are the MCP servers the hooks of a managed Linux or macOS
	// gateway report, which its install watcher admits (GAP-2591).
	hookMCP hookReportedMCPServers
	// mcpTools joins scanner listings and authenticated hook observations to
	// currently configured server IDs for endpoint inventory publication.
	mcpTools mcpToolInventory

	// modelUsageRT is the model usage engine and its local store (inert until
	// observability.tokenomics turns them on); see sidecar_modelusage.go.
	modelUsageRT atomic.Pointer[modelUsageRuntime]

	startedAt  time.Time
	cfg        *config.Config
	cfgCurrent atomic.Pointer[config.Config]
	// Last local preflight for a requested native Codex review registration.
	codexNativeReview atomic.Pointer[codexNativeReviewCheck]
	// generation is the configuration generation this sidecar last
	// published (also the process-wide liveGeneration).
	generation    atomic.Pointer[Generation]
	client        *Client
	router        *EventRouter
	store         *audit.Store
	logger        *audit.Logger
	health        *SidecarHealth
	notify        *NotificationQueue
	hilt          *HILTApprovalManager
	webhooks      *WebhookDispatcher
	aiDiscovery   *inventory.ContinuousDiscoveryService
	aiRuntime     *sensor.Service
	appProtection *applicationProtectionController
	osNotifier    *notifier.Dispatcher
	configMgr     *ConfigManager
	emergencyStop *EmergencyStopRuntime
	// esSandboxes puts the Emergency Stop sandbox layer in force on the
	// sandbox runtime this process runs (emergency_stop_sandbox.go).
	esSandboxes emergencyStopSandboxBridge
	// esContainMu guards esContain and esContainCtx for the OSS per-user
	// process layer (emergency_stop_contain.go) so hot-reloading
	// emergency_stop.layers.process off <-> auto can initialize or disarm it.
	esContainMu  sync.Mutex
	esContain    *ossEmergencyStopContain
	esContainCtx context.Context
	modelRouter  ModelRouter

	// inventoryPublish is the endpoint inventory change gate (new, changed,
	// removed; a daily resend), in every product. It lives here, not inside the emitter
	// closures, because those closures are rebuilt on every config reload while
	// the publish memory must survive reloads.
	inventoryPublish   *managedInventoryPublishState
	managedSkillScanMu sync.Mutex

	// ipcRunner is injected by the CLI layer to avoid a gateway/ipc import
	// cycle. A nil runner disables the managed UDS server.
	ipcRunner IPCRunner

	// sandboxRecorder is the process's one OpenShell sandbox telemetry
	// recorder (sidecar_sandbox.go).
	sandboxRecorderOnce sync.Once
	sandboxRecorder     *audit.SandboxRecorder

	webhooksMu    sync.RWMutex
	aiDiscoveryMu sync.RWMutex
	aiRuntimeMu   sync.RWMutex
	apiMu         sync.RWMutex
	apiServer     *APIServer
	// protectedFiles is the protected-file watch, nil when it is off.
	protectedFiles    *protectedFileWatch
	apiProfilesReady  chan struct{}
	hookGuardsMu      sync.RWMutex
	hookGuards        map[*HookConfigGuard]struct{}
	hookGuardsChanged chan struct{}
	// hookPolicyMu makes current-policy guard repair a read lease over the
	// complete verification/Setup transaction. Config publication takes the
	// write side, so an older fail-mode Setup cannot finish after a newer
	// runtime policy becomes authoritative.
	hookPolicyMu     sync.RWMutex
	proxyMu          sync.RWMutex
	guardrailProxy   *GuardrailProxy
	apiRestartCh     chan struct{}
	fleetReloadCh    chan struct{}
	watcherRestartCh chan struct{}
	// enrolledWatchRoots are the enrolled user folders the previous
	// watcher of this process watched (runWatcher only); nil before the
	// first.
	enrolledWatchRoots map[string]struct{}
	guardrailRestartCh chan struct{}
	aiRestartCh        chan struct{}
	// endpointHealthReloadCh asks the endpoint health reporter for a
	// config_reload report after a committed reload.
	endpointHealthReloadCh chan struct{}
	aiRuntimeRestartCh     chan struct{}
	runCancelMu            sync.Mutex
	runCancel              context.CancelFunc
	// observabilityV8Resolver, when set (tests), resolves destination
	// endpoints instead of the system resolver (GAP-0272).
	observabilityV8Resolver netguard.V8Resolver
	observabilityV8Mu       sync.Mutex
	// deliveryOutages coalesces repeated exporter failures until recovery.
	deliveryOutageMu         sync.Mutex
	deliveryOutages          map[deliveryOutageKey]uint64
	observabilityV8          sidecarRuntimeEmitter
	observabilityV8Lifecycle lifecycleV8Runtime
	// observabilityV8ConsumersDetached prevents a consumer constructed during
	// shutdown from republishing capabilities for the retiring owned runtime.
	observabilityV8ConsumersDetached bool
	observabilityV8Run               bool
	// observabilityV8ShutdownLosses keeps what the closed runtime dropped or
	// left unsent, for the shutdown warning (GAP-1096).
	observabilityV8ShutdownLosses      []observabilityruntime.ShutdownLoss
	observabilityV8ShutdownLossesNoted bool
	// localWriteGapV8Mu serializes the sqlite.write_failed loss reports
	// (GAP-1129).
	localWriteGapV8Mu sync.Mutex
	// bootConfigSourceName and bootConfigSource are the config.yaml bytes
	// the observability runtime was bootstrapped from, the source the
	// gateway runs (GAP-0264).
	bootConfigSourceName string
	bootConfigSource     []byte
	// exporterHealthMetric* retains only monotonic, content-free delivery
	// counters for the active graph generation. It converts runtime health
	// snapshots into delta exporter-error metrics without resurrecting a global
	// OTel provider or double-counting the same failed delivery on every tick.
	exporterHealthMetricMu         sync.Mutex
	exporterHealthMetricGeneration uint64
	exporterHealthMetricCounters   map[exporterHealthMetricKey]uint64
	destinationLossMetricCounters  map[exporterHealthMetricKey]destinationLossMetricCounters
	// auditSinkMetric* retains generation-scoped baselines for the six
	// defenseclaw.audit.sink.* metric families (#1532).
	auditSinkMetricMu         sync.Mutex
	auditSinkMetricGeneration uint64
	auditSinkSourceCounters   map[exporterHealthMetricKey]auditSinkSourceCounters
	auditSinkDestBaselines    map[string]auditSinkDestinationBaselines
	// destinationCircuit* retains only the last-observed circuit state per
	// destination for the active graph generation. It exists so a durable
	// health log is emitted exactly once per state transition instead of once
	// per 15s poll, and so a fresh config generation cannot inherit a stale
	// "closed" baseline that would suppress a real reopen as a no-op.
	destinationCircuitMu         sync.Mutex
	destinationCircuitGeneration uint64
	destinationCircuitState      map[string]delivery.CircuitState

	alertCtx    context.Context
	alertCancel context.CancelFunc
	alertWg     sync.WaitGroup

	// judge is the LLM judge instance shared between the proxy lane
	// (EventRouter.SetJudge) and the hook lane (APIServer.SetHookJudge
	// in runAPI) so both lanes use one Bifrost client cache and one
	// verdict cache. nil when guardrail.judge.enabled is false.
	judgeMu sync.RWMutex
	judge   *LLMJudge

	// judgeStore is the async judge completion queue. It remains active when
	// guardrail.retain_judge_bodies is off so canonical allow/block/error logs
	// are policy-independent; its optional body inserter is enabled only when
	// retention is on. Sidecar.Run drains it on shutdown.
	judgeStore *JudgeStore

	// judgeBodyStore is the Phase 4 split-out SQLite database
	// dedicated to judge_responses. Held here so Sidecar.Run can
	// close it after the queue drains; the audit.Store keeps
	// audit_events / activity_events on its own file.
	judgeBodyStore *audit.JudgeBodyStore

	// Schema-v8 construction opens the forensic store before the canonical
	// observability runtime can be bound. Retain the content-free readiness
	// occurrence until the CLI completes that binding; v7 continues to emit it
	// synchronously from NewSidecar.
	judgeBodiesReadyMu      sync.Mutex
	judgeBodiesReadyPending bool
	judgeBodiesReadyDetails string

	// cmidProviderMu guards cmidProviderInst AND cmidBuildLastLog.
	// The provider is lazily constructed on first request via
	// ensureCMIDProvider and reused for the sidecar's lifetime.
	// Managed-mode wiring only.
	cmidProviderMu    sync.Mutex
	cmidProviderInst  cloudreg.Provider
	cmidBuildLastLog  time.Time
	cmidBuildLastKind string

	// Last outcome of building the managed cloud auth provider, so
	// /health can report whether inspection is reachable.
	inspectionMu        sync.RWMutex
	inspectionAvailable bool
	inspectionDetail    string
	// inspectionObserved is false while a freshly built client has not
	// had a request answered yet: its credential is not proven.
	inspectionObserved bool
	// inspectionEpoch advances on every setInspectionAvailability, so an
	// observer bound to a replaced inspector stops publishing (see
	// inspectionAvailabilityObserver).
	inspectionEpoch uint64
}

// osToastSenderFor returns the sender the OS-toast lane of the
// notifier should use. In managed_enterprise the Secure Client GUI
// is the intended surface for user-visible notifications (routed
// via the internal/ipc UDS observer), so the daemon's own
// osascript / notify-send calls would double-deliver. This helper
// swaps in a silent no-op for that lane; the observer lane
// (feeding IPC subscribers) is unaffected because notifier.dispatch
// fires observers independently of whether the sender was invoked.
func osToastSenderFor(cfg *config.Config) func(notify.Notification) error {
	if cfg != nil && managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return func(notify.Notification) error { return nil }
	}
	return notify.SendNotification
}

// NewSidecar creates a sidecar instance ready to connect.
func NewSidecar(cfg *config.Config, store *audit.Store, logger *audit.Logger) (*Sidecar, error) {
	if cfg == nil || !config.CurrentSchemaVersion(cfg.ConfigVersion) {
		return nil, fmt.Errorf("sidecar: the configuration is from an older DefenseClaw; run 'defenseclaw migrate' first")
	}
	// Fleet credential provisioning and decommission authorization require a
	// durable audit emitter. Reject a partially functional Fleet API before
	// opening its stores or starting the MQTT subscriber.
	if cfg.Fleet.Enabled && (store == nil || logger == nil) {
		return nil, fmt.Errorf("sidecar: fleet.enabled requires a durable audit store and emitter")
	}
	// Record managed data-store drift before anything opens it. Read-only:
	// the gateway never re-stamps descriptors.
	AssessManagedDataPaths(cfg)
	// The boot generation and the hook judge read the provider overlay
	// below; a managed gateway must already ignore the env path override
	// then. Only ever tightened here; the posture is published at the end.
	if managed.IsManagedEnterprise(cfg.DeploymentMode) {
		configs.SetIgnoreCustomProvidersPathEnv(true)
	}
	// Rule-pack integrity is a construction precondition. Load both the global
	// pack and the effective pack for an enabled single-connector deployment
	// before creating a client or returning any runnable sidecar state.
	globalPack, rp, startRulePacks, err := loadInitialSidecarRulePack(cfg)
	if err != nil {
		return nil, err
	}
	initialRules, err := compileRulePackCategories(rp)
	if err != nil {
		return nil, fmt.Errorf("sidecar: prepare guardrail rule-pack activation: %w", err)
	}
	initialPatterns, err := prepareLocalPatternsOverride(rp.LocalPatterns)
	if err != nil {
		return nil, fmt.Errorf("sidecar: prepare guardrail local-pattern activation: %w", err)
	}
	initialHarnessRules := prepareInitialSandboxHarnessRules(cfg)
	// The first configuration generation. Boot is tolerant where it always
	// was: multi-connector packs stay isolated to their setup, a profile
	// pack that fails scans with the base rules, and Rego that fails to
	// load leaves the guardrail on the resolved thresholds.
	bootProfiles, profileErr := newGuardrailProfileSet(cfg, startRulePacks, false)
	if profileErr != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] guardrail profiles unavailable: %v\n", profileErr)
	}
	// The connector packs a reload would compose are digested too, so the
	// boot digest equals the one a reload or `policy digest` computes.
	bootPacks := &sidecarRulePackCandidate{cache: startRulePacks, global: globalPack, active: rp}
	if preflight, preflightErr := preflightSidecarRulePacksWithCacheMode(startRulePacks, cfg, true); preflightErr == nil {
		bootPacks.connectors = preflight.connectors
	}
	bootGen, err := buildGeneration(context.Background(), generationInputs{
		cfg:       cloneConfig(cfg),
		rulePacks: bootPacks,
		profiles:  bootProfiles,
	})
	if err != nil {
		return nil, fmt.Errorf("sidecar: build configuration generation: %w", err)
	}
	bootGen.activeRules = initialRules
	bootGen.activePatterns = initialPatterns
	if bootGen.scannerPinError != "" {
		fmt.Fprintf(os.Stderr, "[sidecar] scanner file pin: %s (scans that load the file fail closed until it matches)\n", bootGen.scannerPinError)
	}
	// The boot judge and proxy read the provider registry before the
	// generation is published.
	applyGenerationProviders(bootGen.Providers)
	// A hook-only topology (managed standalone, no OpenClaw fleet) never
	// dials gateway.host:port, so only announce the fleet client when the
	// gateway loop will actually use it; the device identity still loads.
	// Secure Client keeps the line of its service log (issue #1092).
	if RequiresFleetGateway(cfg) || cfg.SecureClientIntegration() {
		fmt.Fprintf(os.Stderr, "[sidecar] initializing client (host=%s port=%d device_key=%s)\n",
			cfg.Gateway.Host, cfg.Gateway.Port, cfg.Gateway.DeviceKeyFile)
	}

	// Mint a per-process agent instance id immediately so every
	// audit row that fires during sidecar boot (device-identity
	// load, guardrail init, WS client dial) carries the same
	// stable id we later advertise on tool/approval events. The
	// router also stamps a per-session id on conversation-scoped
	// events; this one is the process-lifetime fallback.
	agentInstanceID := uuid.New().String()
	audit.SetProcessAgentInstanceID(agentInstanceID)
	// Keep the compatibility identity registry aligned because correlation
	// helpers and imported event adapters still read it; production delivery is
	// owned by the v8 runtime rather than the compatibility identity registry.
	gatewaylog.SetSidecarInstanceID(agentInstanceID)
	gatewaylog.SetAgentWatchContext(gatewaylog.AgentWatchContext{
		TenantID:        cfg.TenantID,
		WorkspaceID:     cfg.WorkspaceID,
		Environment:     cfg.Environment,
		DeploymentMode:  cfg.DeploymentMode,
		DiscoverySource: cfg.DiscoverySource,
	})

	// Seed run_id so every audit row and generated observability record
	// record in this sidecar run carries a non-empty correlation
	// key. Precedence:
	//   1. DEFENSECLAW_RUN_ID from the env (set by the daemon
	//      launcher or an operator pinning a specific run id).
	//   2. Newly minted UUID — covers `go run`, direct
	//      `defenseclaw-gateway` invocations, and test harnesses
	//      that never exported the env var.
	// We mirror the resolved value back into the env so legacy
	// readers (Python scanners, subprocess judges) and future
	// child processes still pick it up transparently, and install
	// the atomic copy for in-process readers that now prefer
	// gatewaylog.ProcessRunID().
	runID := strings.TrimSpace(envvars.Getenv("DEFENSECLAW_RUN_ID"))
	if runID == "" {
		runID = uuid.NewString()
		_ = os.Setenv("DEFENSECLAW_RUN_ID", runID)
	}
	gatewaylog.SetProcessRunID(runID)
	// Persist the retention flag before any goroutines start so the
	// very first judge invocation sees the operator-configured value
	// (otherwise the default atomic would race with early traffic).
	//
	// Upgrade has already materialized any legacy environment override. Runtime
	// retention is controlled only by committed v8 policy.
	retainJudge := cfg.Guardrail.RetainJudgeBodies
	SetRetainJudgeBodies(retainJudge)

	// Loopback gateways serve plain WS.
	if !cfg.Gateway.RequiresTLS() {
		cfg.Gateway.NoTLS = true
	}

	client, err := NewClient(&cfg.Gateway, cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("sidecar: create client: %w", err)
	}
	client.SetOperatorAdmin(cfg.OpenClawOperatorAdmin())
	fmt.Fprintf(os.Stderr, "[sidecar] device identity loaded (id=%s)\n", client.device.DeviceID)

	// Plan B6 / S0.10: install the per-boot HMAC seed for telemetry
	// payload integrity. We feed the ed25519 device-key seed to HKDF
	// inside SetTelemetryHMACSeed so the HMAC key is derived (not
	// reused) — the device key never ends up on the wire even
	// indirectly. Done as early as possible so every event emitted
	// after this point is HMAC-stamped at the writer choke point.
	gatewaylog.SetTelemetryHMACSeed(client.device.PrivateKey.Seed())

	notify := NewNotificationQueue()

	// User-session OS notifier dispatcher. Constructed unconditionally
	// so every block / approval site can call into it without nil
	// checks; the dispatcher's master Enabled gate keeps it silent
	// when the operator hasn't opted in (or is on a platform without
	// a display server). The setup wizard flips Enabled=true after
	// asking the user — see cli/defenseclaw/commands/cmd_setup.py.
	//
	// managed_enterprise routes user-visible notifications through
	// the local UDS IPC surface (Cisco Secure Client GUI is the
	// presentation layer) so we suppress the daemon's own OS toasts
	// to avoid double-delivery. Observers (the IPC bridge) keep
	// firing regardless — see osToastSenderFor.
	osNotifier := notifier.NewWithSender(cfg.Notifications, osToastSenderFor(cfg))

	router := NewEventRouter(client, store, logger, cfg.Gateway.AutoApprove)
	router.notify = notify
	router.SetGuardrailConfig(&cfg.Guardrail)
	hilt := NewHILTApprovalManager(client)
	hilt.SetNotifier(osNotifier)
	router.SetHILTApprovalManager(hilt)
	// Seed defaults for the observability contract so every span /
	// audit row knows which agent (framework mode) and policy
	// signed off on the event even when the incoming stream does
	// not carry a hint.
	router.SetDefaultAgentName(string(cfg.Claw.Mode))
	// We use Guardrail.Mode ("default" | "strict" | "permissive") as
	// the policy identifier because it is the only operator-selected,
	// version-controlled handle on the guardrail configuration today.
	// When a richer policy catalog exists (rule-pack id, Rego bundle
	// digest) callers can override this via SetDefaultPolicyID.
	router.SetDefaultPolicyID(cfg.Guardrail.Mode)

	// Wire LLM judge when enabled. The judge handles tool-call injection
	// detection AND tool-result PII inspection (via inspectToolResult),
	// so it must be initialized whenever judge is enabled — not only when
	// tool_injection is on.
	hookJudge, err := buildInitialSidecarJudge(client, cfg, rp)
	if err != nil {
		return nil, err
	}
	if hookJudge != nil {
		router.SetJudge(hookJudge)
	}

	previousClientOnEvent := client.OnEvent
	client.OnEvent = router.Route

	alertCtx, alertCancel := context.WithCancel(context.Background())

	var webhooks *WebhookDispatcher
	// Construct when there are global webhooks OR any per-connector
	// observability override (D5b); NewWebhookDispatcher returns nil when
	// neither yields an endpoint, and the nil-checks below tolerate that.
	if len(cfg.Webhooks) > 0 || len(cfg.Observability.Connectors) > 0 {
		webhooks = NewWebhookDispatcher(cfg.Webhooks, cfg.Observability)
		if webhooks != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] webhook dispatcher initialized (%d global endpoints, %d per-connector overrides)\n",
				len(webhooks.endpoints), len(webhooks.connectorOverride))
		}
	}

	var (
		judgeStore              *JudgeStore
		judgeBodyStore          *audit.JudgeBodyStore
		judgeBodiesReadyPending bool
		judgeBodiesReadyDetails string
	)
	cleanupFailedConstruction := func() {
		alertCancel()
		client.OnEvent = previousClientOnEvent
		if webhooks != nil {
			webhooks.Close()
		}
		SetJudgeResponseStore(nil)
		if judgeStore != nil {
			_ = shutdownJudgeStore(judgeStore)
		}
		if judgeBodyStore != nil {
			_ = judgeBodyStore.Close()
		}
	}

	// Phase 3: always enqueue structured judge completions so every configured
	// sink sees the canonical summary. Raw body persistence is a separate,
	// optional side effect controlled by retain_judge_bodies.
	//
	// Retention defaults to on (see viper.SetDefault); operators who opt out via
	// guardrail.retain_judge_bodies: false get no judge_responses body row but
	// retain the canonical completion. The raw body is only touched inside this
	// process; route-specific central projection owns export redaction, and the
	// InsertJudgeResponse body stays on disk under the data-directory ACLs.
	queueDepth := cfg.Guardrail.JudgePersistQueueDepth
	legacyJudgeBodies := false
	if store != nil {
		var legacyErr error
		legacyJudgeBodies, legacyErr = audit.HasLegacyJudgeBodies(context.Background(), store)
		if legacyErr != nil {
			cleanupFailedConstruction()
			return nil, fmt.Errorf("inspect legacy judge-body cutover work: %w", legacyErr)
		}
	}
	if (retainJudge || legacyJudgeBodies) && store != nil {
		// V8 cutover: judge bodies live exclusively in the dedicated
		// SQLite file. The cutover constructor blocks reads/writes until
		// every legacy row has committed and verified by stable ID. Any
		// open/copy/verification failure aborts startup; audit.db is never
		// used as a raw-body fallback.
		bodyDBPath := strings.TrimSpace(cfg.JudgeBodiesDB)
		if bodyDBPath == "" {
			bodyDBPath = filepath.Join(cfg.DataDir, config.DefaultJudgeBodiesDBName)
		}
		bs, openErr := openAuthoritativeJudgeBodyStore(context.Background(), bodyDBPath, store)
		switch {
		case openErr == nil:
			judgeBodyStore = bs
			judgeBodyStore.BindSQLiteBusyObservabilityV8(logger)
			judgeBodiesReadyDetails = "path=" + bodyDBPath
			judgeBodiesReadyPending = deferJudgeBodiesReady(logger)
		case !legacyJudgeBodies:
			// Body retention is optional. When its store cannot be opened
			// (permission drift the guardian has not repaired yet), keep the
			// gateway and its canonical judge summaries running without raw
			// bodies instead of refusing to start. A pending legacy cutover
			// is not skipped this way.
			managed.EmitResilienceEvent(managed.MarkerDegraded, map[string]string{
				"subsystem": "judge-bodies",
				"reason":    openErr.Error(),
				"path":      bodyDBPath,
			})
		default:
			cleanupFailedConstruction()
			return nil, openErr
		}
	}
	var bodyInserter JudgeBodyInserter
	if retainJudge && judgeBodyStore != nil {
		bodyInserter = &judgeBodyStoreInserter{s: judgeBodyStore}
	}
	// One bounded queue owns completion ordering in both retention modes. With
	// bodyInserter nil it emits canonical summaries only; with an inserter it
	// attempts the body transaction first and then emits the same summary.
	judgeStore = NewJudgeStore(bodyInserter, logger, queueDepth)
	SetJudgeResponseStore(judgeStore)

	aiDiscovery, err := inventory.NewContinuousDiscoveryService(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] ai discovery init failed: %v\n", err)
	}
	sidecar := &Sidecar{
		startedAt:               time.Now(),
		cfg:                     cfg,
		client:                  client,
		store:                   store,
		logger:                  logger,
		health:                  NewSidecarHealth(),
		notify:                  notify,
		webhooks:                webhooks,
		hilt:                    hilt,
		aiDiscovery:             aiDiscovery,
		inventoryPublish:        newManagedInventoryPublishState(cfg),
		osNotifier:              osNotifier,
		apiRestartCh:            make(chan struct{}, 1),
		fleetReloadCh:           make(chan struct{}, 1),
		watcherRestartCh:        make(chan struct{}, 1),
		guardrailRestartCh:      make(chan struct{}, 1),
		aiRestartCh:             make(chan struct{}, 1),
		endpointHealthReloadCh:  make(chan struct{}, 1),
		aiRuntimeRestartCh:      make(chan struct{}, 1),
		alertCtx:                alertCtx,
		alertCancel:             alertCancel,
		judge:                   hookJudge,
		judgeStore:              judgeStore,
		judgeBodyStore:          judgeBodyStore,
		judgeBodiesReadyPending: judgeBodiesReadyPending,
		judgeBodiesReadyDetails: judgeBodiesReadyDetails,
	}
	sidecar.mcpTools.metric = func(ctx context.Context, stage, outcome, reason string) {
		runtime, _ := sidecar.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
		recordMCPToolInventoryMetric(ctx, runtime, stage, outcome, reason)
	}
	if loadErr := sidecar.mcpTools.attachStore(context.Background(), cfg, store); loadErr != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] observed MCP tool state unavailable: %v\n", loadErr)
	}
	// Commit the already-validated cold-start policy candidate only after every
	// fallible constructor has succeeded. A rejected candidate must leave the
	// process-global scanners unchanged, and must not publish a rule pack to
	// its router before that router is part of a runnable Sidecar.
	publishRulePackOverrides(initialRules)
	publishLocalPatternsOverride(initialPatterns)
	for name, compiled := range initialHarnessRules {
		publishConnectorRulePackOverrides(name, compiled)
	}
	router.SetHealth(sidecar.health)
	sidecar.setEventRouter(router)
	// The boot generation carries the enforcement inputs just published to
	// the process-wide scanners, so a request reads them with its digest.
	bootGen.activeRules = initialRules
	bootGen.activePatterns = initialPatterns
	bootGen.judge = hookJudge
	bootGen.decisionJudge = newDecisionOnlyJudge(cfg)
	bootGen.Config = sidecar.publishConfig(cfg)
	sidecar.publishGeneration(bootGen)
	// Publish the process-global managed carve-out only after every fallible
	// constructor has succeeded. A rejected Sidecar candidate must not change
	// redaction behavior for an already-running embedder or a later retry. Cisco
	// AI Defense failure diagnostics remain sink-redacted in every posture; this
	// flag must never authorize raw upstream response bytes in gateway logs.
	setManagedEnterpriseRedactionPosture(cfg.ManagedAIDOnly())
	setStandaloneEnterpriseActive(cfg.StandaloneEnterprise())
	setManagedServiceHosted(managed.IsManagedEnterprise(cfg.DeploymentMode))
	SetUserEmailCollectionEnabled(cfg.AIDiscovery.IncludeUserEmail || cfg.SecureClientIntegration())
	setAgentIdentityConfig(cfg)
	applyIdentityPosture(cfg)
	applyHermesProfilePosture(cfg)
	setProviderRegistryManagedEnterprise(managed.IsManagedEnterprise(cfg.DeploymentMode))
	return sidecar, nil
}

func deferJudgeBodiesReady(logger *audit.Logger) bool {
	return logger != nil
}

// EmitPostBootstrapPlatformHealth publishes construction-time health facts
// that schema v8 must not emit before its canonical runtime is authoritative.
// It is idempotent and clears the pending occurrence only after persistence.
func (s *Sidecar) EmitPostBootstrapPlatformHealth() error {
	if s == nil {
		return fmt.Errorf("sidecar: post-bootstrap platform health is unavailable")
	}
	s.judgeBodiesReadyMu.Lock()
	defer s.judgeBodiesReadyMu.Unlock()
	if !s.judgeBodiesReadyPending {
		return nil
	}
	if s.logger == nil || s.observabilityV8Emitter() == nil {
		return fmt.Errorf("sidecar: post-bootstrap platform health runtime is unavailable")
	}
	if err := s.logger.LogEvent(audit.Event{
		Action:   string(audit.ActionGatewayJudgeBodiesReady),
		Actor:    "defenseclaw-gateway",
		Severity: "INFO",
		Details:  s.judgeBodiesReadyDetails,
	}); err != nil {
		return err
	}
	s.judgeBodiesReadyPending = false
	s.judgeBodiesReadyDetails = ""
	return nil
}

// Generation returns the configuration generation this sidecar last
// published, or nil before NewSidecar finished.
func (s *Sidecar) Generation() *Generation {
	if s == nil {
		return nil
	}
	return s.generation.Load()
}

// activeRulePack is the active rule pack of the published generation, else
// the one the event router reads.
func (s *Sidecar) activeRulePack() *guardrail.RulePack {
	if g := s.Generation(); g != nil && g.active != nil {
		return g.active
	}
	return s.router.rulePack()
}

func (s *Sidecar) publishGeneration(g *Generation) {
	if s == nil || g == nil {
		return
	}
	publishGeneration(g)
	s.generation.Store(g)
	noteCascade(s.logger, g)
	// Sandbox and security-action records need the applied policy stamp even
	// when the install watcher is disabled or has no directories to watch.
	audit.SetPolicyStamp(livePolicyStampV8)
}

// activeRulePackKey is the composed-pack key of the pack the shared scanners
// use: the single enabled connector's, else the global one.
func activeRulePackKey(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	names := cfg.ActiveConnectors()
	if cfg.Guardrail.Enabled && len(names) == 1 {
		if name := canonicalConnectorRulePackKey(names[0]); name != "" && cfg.Guardrail.EffectiveEnabled(name) {
			return connectorRulePackScope(cfg, name).key()
		}
	}
	return globalRulePackScope(cfg).key()
}

func (s *Sidecar) currentConfig() *config.Config {
	if s == nil {
		return nil
	}
	if cfg := s.cfgCurrent.Load(); cfg != nil {
		return cfg
	}
	return s.cfg
}

// liveGuardrailMode returns name's guardrail mode, "action" or "observe",
// from the configuration generation in force. The Guardrail status block
// reads it at every publication, so it agrees with the Connector Mode
// section after a hot guardrail.mode change (GAP-0905).
func (s *Sidecar) liveGuardrailMode(name string) string {
	if strings.EqualFold(strings.TrimSpace(s.currentConfig().EffectiveGuardrailModeForConnector(name)), "action") {
		return "action"
	}
	return "observe"
}

// guardrailHealthRefreshInterval is how often a direct-upstream guardrail
// checks the live mode its status block describes.
var guardrailHealthRefreshInterval = 5 * time.Second

// republishGuardrailOnModeChange calls publish whenever key, the live mode a
// direct-upstream Guardrail status block describes, changes after a hot
// reload. It returns when ctx ends (GAP-0905).
func (s *Sidecar) republishGuardrailOnModeChange(ctx context.Context, key func() string, publish func()) {
	last := key()
	ticker := time.NewTicker(guardrailHealthRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if current := key(); current != last {
				last = current
				publish()
			}
		}
	}
}

func (s *Sidecar) sharedJudge() *LLMJudge {
	if s == nil {
		return nil
	}
	s.judgeMu.RLock()
	defer s.judgeMu.RUnlock()
	return s.judge
}

func (s *Sidecar) setSharedJudge(judge *LLMJudge) {
	if s == nil {
		return
	}
	s.judgeMu.Lock()
	s.judge = judge
	s.judgeMu.Unlock()
}

func (s *Sidecar) publishConfig(cfg *config.Config) *config.Config {
	if s == nil || cfg == nil {
		return nil
	}
	snapshot := cloneConfig(cfg)
	snapshot.BindRulePackPosturesFrom(cfg)
	s.hookPolicyMu.Lock()
	s.cfgCurrent.Store(snapshot)
	s.hookPolicyMu.Unlock()
	return snapshot
}

// buildTranslateInput converts config.RoutingConfig to routing.TranslateInput.
func buildTranslateInput(cfg *config.Config) routing.TranslateInput {
	if cfg == nil {
		return routing.TranslateInput{}
	}

	rcfg := cfg.Routing
	input := routing.TranslateInput{
		Port:      rcfg.Port,
		Algorithm: rcfg.Algorithm,
	}

	// Models
	for _, m := range rcfg.Models {
		input.Models = append(input.Models, routing.TranslateModel{
			Name:         m.Name,
			Provider:     m.Provider,
			Model:        m.Model,
			BaseURL:      m.BaseURL,
			APIKeyEnv:    m.APIKeyEnv,
			Capabilities: m.Capabilities,
		})
	}

	// Signals
	for _, k := range rcfg.Signals.Keywords {
		input.Signals.Keywords = append(input.Signals.Keywords, routing.TranslateKeyword{
			Name:     k.Name,
			Keywords: k.Keywords,
			Operator: k.Operator,
		})
	}

	// Decisions
	for _, d := range rcfg.Decisions {
		dec := routing.TranslateDecision{
			Name:      d.Name,
			Priority:  d.Priority,
			Operator:  d.Operator,
			ModelRefs: d.ModelRefs,
			Algorithm: d.Algorithm,
		}
		for _, c := range d.Conditions {
			dec.Conditions = append(dec.Conditions, routing.TranslateCondition{
				Signal:        c.Type,
				MinConfidence: 0.0,
				Value:         c.Name,
			})
		}
		input.Decisions = append(input.Decisions, dec)
	}

	return input
}

// refreshRoutingHealthOnReload publishes the routing health of a reload that
// turned routing.enabled on or off, or changed its classifier or backends,
// with a classifier that runs in the gateway: the routing engine is built per
// generation, so the new state is live, and boot (and the vllm_sr probe loop)
// are the only other writers of this subsystem (rel-1-0-10 GAP-1744). A
// vllm_sr router is a container that starts and stops with the process, so
// its health stays with boot and the probe loop whenever either generation
// runs it.
func (s *Sidecar) refreshRoutingHealthOnReload(prev, next config.RoutingConfig) {
	if s == nil || s.health == nil {
		return
	}
	runsContainer := func(r config.RoutingConfig) bool {
		return r.Enabled && r.EffectiveClassifier() == config.RoutingClassifierVLLMSR
	}
	if runsContainer(prev) || runsContainer(next) {
		return
	}
	if !next.Enabled {
		if prev.Enabled {
			s.health.SetRouting(StateDisabled, "", map[string]interface{}{"enabled": false})
		}
		return
	}
	details := effectiveRoutingHealthDetails(next)
	if prev.Enabled && reflect.DeepEqual(effectiveRoutingHealthDetails(prev), details) {
		return
	}
	s.health.SetRouting(StateRunning, "", details)
}

func effectiveRoutingHealthDetails(cfg config.RoutingConfig) map[string]interface{} {
	mode := "managed"
	if strings.TrimSpace(cfg.Remote.Endpoint) != "" {
		mode = "remote"
	}

	version := strings.TrimPrefix(strings.TrimSpace(cfg.Version), "v")
	if version == "" {
		version = routing.TestedVersion
	}
	details := map[string]interface{}{
		"enabled":     true,
		"classifier":  cfg.EffectiveClassifier(),
		"mode":        mode,
		"version":     version,
		"model_count": len(cfg.Models),
	}
	if mode == "managed" {
		port := cfg.Port
		if port == 0 {
			port = routing.DefaultAPIPort
		}
		details["port"] = port
	}
	return details
}

func (s *Sidecar) publishRoutingHealthTransitionV8(
	ctx context.Context,
	transition routingHealthTransitionV8,
) {
	if s == nil {
		return
	}
	metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
	recordRoutingHealthTransitionV8(
		ctx,
		s.observabilityV8Emitter(),
		metricRuntime,
		transition,
	)
}

// runModelRouterHealthMonitor keeps the published routing health aligned with
// the live classifier after startup. The checker must honor its context; the
// production RemoteRouterClient does so for every HTTP request.
func (s *Sidecar) runModelRouterHealthMonitor(
	ctx context.Context,
	checker modelRouterHealthChecker,
	details map[string]interface{},
	interval time.Duration,
	probeTimeout time.Duration,
) {
	if s == nil || s.health == nil || checker == nil {
		return
	}
	if interval <= 0 {
		interval = modelRouterHealthCheckInterval
	}
	if probeTimeout <= 0 {
		probeTimeout = modelRouterHealthCheckTimeout
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastState := StateRunning
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			healthy := checker.Healthy(probeCtx)
			cancel()
			if ctx.Err() != nil {
				return
			}

			nextState := StateRunning
			lastErr := ""
			if !healthy {
				nextState = StateError
				lastErr = modelRouterHealthProbeError
			}
			if nextState == lastState {
				continue
			}
			s.health.SetRouting(nextState, lastErr, details)
			if nextState == StateError {
				s.publishRoutingHealthTransitionV8(ctx, routingHealthV8ProbeFailed)
			} else {
				s.publishRoutingHealthTransitionV8(ctx, routingHealthV8Restored)
			}
			lastState = nextState
		}
	}
}

func (s *Sidecar) webhooksSnapshot() *WebhookDispatcher {
	if s == nil {
		return nil
	}
	s.webhooksMu.RLock()
	defer s.webhooksMu.RUnlock()
	return s.webhooks
}

func (s *Sidecar) swapWebhooks(next *WebhookDispatcher) *WebhookDispatcher {
	if s == nil {
		return nil
	}
	s.webhooksMu.Lock()
	defer s.webhooksMu.Unlock()
	previous := s.webhooks
	s.webhooks = next
	return previous
}

func (s *Sidecar) aiDiscoverySnapshot() *inventory.ContinuousDiscoveryService {
	if s == nil {
		return nil
	}
	s.aiDiscoveryMu.RLock()
	defer s.aiDiscoveryMu.RUnlock()
	return s.aiDiscovery
}

func (s *Sidecar) swapAIDiscovery(next *inventory.ContinuousDiscoveryService) *inventory.ContinuousDiscoveryService {
	if s == nil {
		return nil
	}
	s.aiDiscoveryMu.Lock()
	defer s.aiDiscoveryMu.Unlock()
	previous := s.aiDiscovery
	s.aiDiscovery = next
	return previous
}

// claimAIDiscoveryRun snapshots and claims the current service under the same
// lock used by swapAIDiscovery. A coalesced reload therefore cannot strand an
// intermediate generation between the pointer snapshot and ClaimRun.
func (s *Sidecar) claimAIDiscoveryRun() (*inventory.ContinuousDiscoveryService, func(context.Context) error, bool) {
	if s == nil {
		return nil, nil, false
	}
	s.aiDiscoveryMu.Lock()
	defer s.aiDiscoveryMu.Unlock()
	service := s.aiDiscovery
	if service == nil {
		return nil, nil, false
	}
	runner, ok := service.ClaimRun()
	return service, runner, ok
}

// Run starts all subsystems as independent goroutines. Each subsystem runs
// in its own goroutine so that a gateway disconnect does not stop the watcher
// or API server. Run blocks until ctx is cancelled, then shuts everything down.
// sidecarWorkerCount is how many goroutines can send into errCh: config
// manager, gateway loop, watcher, guardrail, AI discovery, AI runtime planes.
// The API reports to fatalCh, and the IPC server retries in place. Keep it
// in step when adding one -- the accompanying test fails if the two drift.
const sidecarWorkerCount = 6

// logSecureClientPolicyEngine prints the policy engine start-up line of
// main on a Secure Client host (issue #1092).
func (s *Sidecar) logSecureClientPolicyEngine() {
	cfg := s.currentConfig()
	if cfg == nil || !cfg.SecureClientIntegration() || cfg.PolicyDir == "" {
		return
	}
	g := s.Generation()
	switch err := policy.SecureClientPolicyLoadError(cfg.PolicyDir); {
	case err != nil:
		fmt.Fprintf(os.Stderr, "[sidecar] OPA init skipped (falling back to built-in): %v\n", err)
	case g != nil && g.OPA != nil:
		fmt.Fprintf(os.Stderr, "[sidecar] OPA policy engine loaded from %s\n", cfg.PolicyDir)
	case g != nil && g.opaError != "":
		fmt.Fprintf(os.Stderr, "[sidecar] OPA compile error (falling back to built-in): %s\n", g.opaError)
	}
}

func (s *Sidecar) Run(ctx context.Context) (runErr error) {
	if err := s.beginObservabilityV8Run(); err != nil {
		return err
	}
	// The API starts independently of connector setup. Mark every per-user
	// connector pending before it can answer a retained native hook.
	s.beginPerUserConnectorHookSetup()
	s.applyModelUsage(s.cfg)
	defer s.stopRoutingAdmin()
	defer s.stopModelUsage()
	s.startRoutingAdmin(ctx)
	s.carryObservabilityV8ShutdownDrops()
	// Report the records an earlier run lost from the local history; the loss
	// journal kept them across the restart (GAP-1129).
	go s.recordLocalWriteGapV8()
	// While it runs, report the hook calls that ran fail-open since
	// (rel-1-0-2 GAP-0446 item 3); no timer on a managed gateway.
	go s.watchHookFailureCalls(ctx)
	// The first watch list of a Claude Code session started in the home
	// folder is the whole one (GAP-2099).
	s.prewarmClaudeCodeHomeSkillWalk()
	if cfg := s.currentConfig(); cfg.StandaloneEnterprise() && !cfg.SecureClientIntegration() {
		// The first count of the managed hook's host records, so status and
		// doctor have it once the gateway answers (rel-1-0-10:GAP-2042).
		hostRecords.kick()
	}
	// A changed cached OpenClaw version re-checks the install policy, and the
	// retry timers of a failed refresh stop with the gateway (GAP-1198).
	defer s.startOpenClawInstallPolicyWatch(ctx)()
	// Bootstrap-owned workers must retire on every return path, including
	// failures before the normal shutdown block is reached. The explicit normal
	// close below preserves close-before-store ordering; this deferred call is
	// idempotent and covers startup lifecycle/token/watcher failures.
	shutdownFlushWarned := false
	defer func() {
		// A telemetry flush that cannot finish on shutdown (for example an
		// unreachable collector) is not a reason to fail the stop: warn once
		// instead of returning an "Error:" that reads as a startup failure
		// (GAP-2166).
		if err := s.closeOwnedObservabilityV8Runtime(); err != nil && runErr == nil && !shutdownFlushWarned {
			fmt.Fprint(os.Stderr, s.observabilityV8ShutdownFlushWarning())
		}
	}()
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	s.setRunCancel(runCancel)
	defer s.setRunCancel(nil)
	// An idle gateway gives back the memory its calls left (GAP-2013,
	// rel-1-0-3 GAP-0244).
	go runIdleMemoryRelease(runCtx, func() { releaseIdleGatewayMemory(s.apiSnapshot(), s.store) })
	// Package-level patterns compile on first use (internal/lazyregexp), so
	// that a hook process does not compile them all at start. The gateway
	// compiles them now, off the request path, so that its first hook does
	// not pay for them either.
	go lazyregexp.CompileAll()
	// The endpoint inventory cannot be emitted from NewSidecar: schema v8
	// deliberately binds its generation-owned runtime afterward. Publish the
	// first complete connector/MCP snapshot after the installation-keyed identity
	// is ready below, then retain the same callback for each managed discovery scan.
	var initialInventoryEmit func(context.Context)
	if managed.IsManagedEnterprise(s.currentConfig().DeploymentMode) {
		var snapshotFn func() inventory.AIDiscoveryReport
		discovery := s.aiDiscoverySnapshot()
		if discovery != nil {
			snapshotFn = discovery.Snapshot
		}
		inventoryEmit := makeEndpointInventoryEmitter(
			s.currentConfig(), s.observabilityV8Emitter(), snapshotFn, s.inventoryPublish, &s.mcpTools,
		)
		if discovery != nil {
			s.inventoryPublish.SetSkillManifestReader(discovery.SkillManifest)
			// Full scans list the agent installs only under the AI Defense
			// 2.0 contracts (avc_agent_id.go).
			discovery.SetAgentInstallCollection(avcAgentActive)
			discovery.SetManagedInventoryEmitHook(s.withManagedSkillScan(discovery, inventoryEmit))
		}
		initialInventoryEmit = inventoryEmit
	} else if discovery := s.aiDiscoverySnapshot(); discovery != nil {
		// An OSS per-user gateway publishes the endpoint inventory to local
		// audit and the user's own destinations after each full scan.
		s.inventoryPublish.SetSkillManifestReader(discovery.SkillManifest)
		discovery.SetSkillInventoryEmitHook(makeEndpointInventoryEmitter(
			s.currentConfig(), s.observabilityV8Emitter(), discovery.Snapshot, s.inventoryPublish, &s.mcpTools,
		))
	}

	runID := gatewaylog.ProcessRunID()
	fmt.Fprintf(os.Stderr, "[sidecar] starting subsystems (auto_approve=%v watcher=%v api_port=%d guardrail=%v run_id=%s)\n",
		s.currentConfig().Gateway.AutoApprove, watcherStartupEnabled(s.currentConfig()), s.currentConfig().Gateway.APIPort, s.currentConfig().Guardrail.Enabled, runID)
	if err := s.recordSidecarLifecycle(runCtx, audit.ActionSidecarStart); err != nil {
		return err
	}

	if strings.EqualFold(s.currentConfig().Guardrail.Host, "localhost") {
		fmt.Fprintf(os.Stderr, "[sidecar] WARNING: guardrail.host is set to \"localhost\" which may resolve to IPv6 (::1) on macOS.\n")
		fmt.Fprintf(os.Stderr, "[sidecar]          The proxy binds 127.0.0.1 only. Set guardrail.host to \"127.0.0.1\" to avoid silent connection failures.\n")
	}

	// Initialize private-upstream allowlist from config + env var.
	// Always call SetAllowedPrivateIPs so config removals clear stale entries.
	allowedIPs := netguard.ParseAllowedPrivateUpstreams(s.currentConfig().Guardrail.AllowPrivateUpstreams)
	netguard.SetAllowedPrivateIPs(allowedIPs)
	if len(allowedIPs) > 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] private-upstream allowlist: %d IPs configured\n", len(allowedIPs))
	}

	// Initialize semantic routing. The routing engine (internal/routing/
	// engine) is built per config generation, so policy changes apply
	// without a restart and routing.enabled can be turned on by a reload.
	// Only classifier vllm_sr starts the vLLM Semantic Router container (or
	// uses its remote endpoint); that part stays restart-bound. Sidecar owns
	// these instances so repeated in-process runs cannot inherit a stale
	// global router.
	var routingHealthChecker modelRouterHealthChecker
	var routingHealthDetails map[string]interface{}
	var vllmClassifier engine.Classifier
	s.modelRouter = nil
	s.health.SetRouting(StateDisabled, "", map[string]interface{}{"enabled": false})
	if rcfg := s.currentConfig().Routing; rcfg.Enabled {
		routingHealthDetails = effectiveRoutingHealthDetails(rcfg)
		if rcfg.EffectiveClassifier() != config.RoutingClassifierVLLMSR {
			s.health.SetRouting(StateRunning, "", routingHealthDetails)
		} else {
			s.health.SetRouting(StateStarting, "", routingHealthDetails)
			orchCfg := routing.OrchestratorConfig{
				Enabled:        true,
				Version:        rcfg.Version,
				Port:           rcfg.Port,
				DataDir:        s.currentConfig().DataDir,
				RemoteEndpoint: rcfg.Remote.Endpoint,
				TimeoutMs:      rcfg.Remote.TimeoutMs,
				TranslateInput: buildTranslateInput(s.currentConfig()),
			}
			result, err := routing.StartManagedRouter(runCtx, orchCfg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[routing] startup failed: %v (routing disabled)\n", err)
				s.health.SetRouting(StateError, err.Error(), routingHealthDetails)
				s.publishRoutingHealthTransitionV8(runCtx, routingHealthV8StartupFailed)
				emitError(runCtx, "routing", "init-failed", "semantic router disabled", err)
			} else if result != nil {
				timeoutMs := orchCfg.TimeoutMs
				if timeoutMs == 0 {
					timeoutMs = 50
				}
				client := NewRemoteRouterClient(result.Endpoint, timeoutMs)
				if !client.Healthy(runCtx) {
					err := errors.New(modelRouterHealthProbeError)
					fmt.Fprintf(os.Stderr, "[routing] startup failed: %v (routing disabled)\n", err)
					s.health.SetRouting(StateError, err.Error(), routingHealthDetails)
					s.publishRoutingHealthTransitionV8(runCtx, routingHealthV8StartupFailed)
					if result.Lifecycle != nil {
						_ = result.Lifecycle.Stop()
					}
				} else {
					vllmClassifier = client
					routingHealthChecker = client
					s.health.SetRouting(StateRunning, "", routingHealthDetails)
					fmt.Fprintf(os.Stderr, "[guardrail] semantic model router enabled (endpoint=%s)\n", result.Endpoint)
					defer func() {
						if result.Lifecycle != nil {
							_ = result.Lifecycle.Stop()
						}
						s.health.SetRouting(StateStopped, "", routingHealthDetails)
					}()
				}
			}
		}
	}
	router := newEngineRouter(s.currentConfig(), vllmClassifier, filepath.Join(s.currentConfig().DataDir, ".env"))
	router.SetJudgeSource(s.sharedJudge)
	router.SetAuditLogger(s.logger)
	s.modelRouter = router
	activeEngineRouter.Store(router)

	s.logSecureClientPolicyEngine()

	// ("Redacted AI discovery events expose reversible
	// path fingerprints"): the AI-discovery service runs in goroutine 5
	// below and calls runScan(..., "startup") immediately, so it can
	// produce path digests BEFORE any code inside runGuardrail
	// executes. If we delay installing the keyed HMAC path-hash key
	// until runGuardrail (which is goroutine 4 and may even error out
	// on bad connector config), the first round of AI-discovery payloads
	// will leak the legacy reversible `sha256:` digests — exactly the
	// regression flagged.
	//
	// Solve this by resolving (and persisting if needed) the gateway
	// token SYNCHRONOUSLY here, then installing the inventory hash key
	// before any goroutine starts. ensureGatewayTokenSynthesis is
	// idempotent: runGuardrail later calls the same helper and gets the
	// cached value, so the existing Setup() / connector wiring is
	// unchanged. SetPathHashKey is also idempotent (mutex-protected),
	// so re-derivation in tests or restart paths stays safe.
	//
	// If token synthesis fails here we cannot proceed — the API server
	// authenticates inbound hook calls with this token. Fail loudly.
	apiToken, tokErr := s.ensureGatewayTokenSynthesis()
	if tokErr != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] FATAL: failed to synthesize gateway token: %v\n", tokErr)
		return fmt.Errorf("sidecar: gateway token synthesis: %w", tokErr)
	}
	inventory.SetPathHashKey(deriveAIInventoryHashKey(apiToken))
	if initialInventoryEmit != nil {
		initialInventoryEmit(runCtx)
	}

	s.attachApplicationProtectionObserver(runCtx, apiToken)

	var wg sync.WaitGroup
	// One slot per worker that can report an error. Nothing drains this
	// channel until after wg.Wait(), so a worker whose send blocks never
	// reaches its deferred wg.Done() and the gateway hangs on shutdown
	// instead of exiting. Sized from the count rather than a literal so
	// adding a worker cannot quietly overrun it again.
	errCh := make(chan error, sidecarWorkerCount)
	// fatalCh carries the death of a subsystem the gateway cannot serve
	// without: the REST API. The process stops so the service manager
	// restarts it. A config manager or guardrail error is reported in health
	// and the gateway keeps its API and hook inspection running with the
	// last good config: a deterministic error there would otherwise become a
	// restart loop that drops every hook to its fail mode. The IPC server
	// retries in place (runIPCWithRetry) and sends nothing.
	fatalCh := make(chan error, 4)
	// A managed gateway retries its guardrail with backoff. A standalone or
	// unmanaged gateway waits for the next connector change
	// (runGuardrailRestartable) instead.
	runCfg := s.currentConfig()
	retryGuardrail := managed.IsManagedEnterprise(runCfg.DeploymentMode) && !runCfg.StandaloneEnterprise()

	configPath := s.currentConfig().ConfigFilePath
	if strings.TrimSpace(configPath) == "" {
		configPath = config.ConfigPath()
	}
	s.configMgr = newConfigManagerWithSnapshot(
		configPath,
		s.currentConfig(),
		s.logger,
		s.health,
		s.observabilityV8ActivePlanDigest(),
		s.applyConfigReloadSnapshot,
	)
	s.configMgr.bindInitialObservabilityV8Plan(s.observabilityV8ActivePlan())
	s.watchGenerationAssets()
	s.configMgr.setStartupSource(s.bootConfigSourceName, s.bootConfigSource)
	metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
	s.configMgr.bindObservabilityV8(metricRuntime)
	// managed_enterprise: wire the AVC-authored env_config.json so the
	// ConfigManager overlays cisco_ai_defense_endpoint on every reload
	// and watches its parent dir for late arrivals (AVC packaging can
	// drop the file AFTER DefenseClaw is installed). OSS installs skip
	// this call and get the pre-overlay behavior verbatim.
	if s.currentConfig().SecureClientIntegration() {
		envConfigPath, err := config.ResolveDefaultEnvConfigPath()
		if err != nil {
			return fmt.Errorf("resolve managed env_config path: %w", err)
		}
		s.configMgr.SetEnvConfigPath(envConfigPath)
		s.configMgr.restoreAIDEndpointGeneration(s.currentConfig().DataDir)
		s.configMgr.aidEndpointConfigWake = make(chan struct{}, 1)
	}
	// Initialize and load Emergency Stop store BEFORE any API, hook, proxy, or
	// ACP listener begins serving, and attach its state directory to
	// ConfigManager's existing fsnotify watcher (zero idle goroutines).
	if esStore := EmergencyStopStoreForConfig(s.currentConfig()); esStore != nil {
		s.emergencyStop = NewEmergencyStopRuntime(
			esStore,
			s.logger,
			s.health,
			s.currentConfig,
			func() sidecarRuntimeEmitter {
				e, _ := s.observabilityV8LifecycleRuntime().(sidecarRuntimeEmitter)
				return e
			},
		)
		s.emergencyStop.SetBaseContext(runCtx)
		s.emergencyStop.Reload(runCtx, "startup")
		defer s.emergencyStop.Stop()
		s.configMgr.SetEmergencyStopWatch(esStore.Layout().StateDir, func() {
			s.emergencyStop.Reload(runCtx, "fsnotify")
		})
		// Layer 3 (sandboxes): every engage and release reaches the
		// in-process sandboxes at once. The managed sandbox routes read
		// the live snapshot on every call, so a daemon's next answer
		// carries the suspension and its moved generation.
		s.emergencyStop.OnChange(s.esSandboxes.onChange)
		// Layer 4 (processes), OSS per-user install only: keep the
		// gateway's own agent trees contained while a contain/terminate
		// directive is active and resume them on release or TTL expiry.
		// Managed hosts run it in the hook guardian. No timer or goroutine
		// while nothing is engaged or recorded; nil when
		// emergency_stop.layers.process is off until hot-reloaded on.
		s.initOSSEmergencyStopContain(runCtx)
		defer s.stopOSSEmergencyStopContain()
		registerKernelEmergencyStop(s.emergencyStop)
		defer registerKernelEmergencyStop(nil)
	}
	configStartupReady := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := s.configMgr.runWithStartupReconcile(runCtx, configStartupReady)
		if err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] config manager exited with error: %v\n", err)
			errCh <- err
		}
	}()
	if err := <-configStartupReady; err != nil {
		runCancel()
		wg.Wait()
		return fmt.Errorf("sidecar: reconcile observability v8 config: %w", err)
	}
	// Now that the observability v8 runtime is reconciled, import any
	// emergency-stop history entries written while the gateway was down.
	if s.emergencyStop != nil {
		s.emergencyStop.Reload(runCtx, "v8-ready")
	}
	if s.configMgr.aidEndpointConfigWake != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runAIDEndpointConfigPoller(runCtx)
		}()
	}
	if routingHealthChecker != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runModelRouterHealthMonitor(
				runCtx,
				routingHealthChecker,
				routingHealthDetails,
				modelRouterHealthCheckInterval,
				modelRouterHealthCheckTimeout,
			)
		}()
	}

	// Process and mandatory-SQLite capacity metrics are generated lazily under
	// the active v8 graph. If every corresponding family is disabled, neither
	// runtime.ReadMemStats nor SQLite PRAGMA work occurs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runCapacityObservabilityV8(runCtx, sidecarCapacityInterval)
	}()

	// The audit write-ahead log is checkpointed once it passes a size limit, so
	// sustained hook traffic cannot grow it without bound.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runAuditWALGuard(runCtx)
	}()

	// Query-planner statistics are taken as the audit history grows, so ledger
	// lookups stay index seeks.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runAuditPlannerStats(runCtx)
	}()

	// Agent identities seen on the hook path are written to inventory.db in
	// one batch per flush interval, never per hook.
	agentIdentityStoreToken := sharedAgentIdentities.setStoreSource(func() *inventory.InventoryStore {
		if discovery := s.aiDiscoverySnapshot(); discovery != nil {
			return discovery.InventoryStore()
		}
		return nil
	}, func() string {
		if cfg := s.currentConfig(); cfg != nil {
			return cfg.DataDir
		}
		return ""
	}, func() int {
		// The audit retention window, as AI discovery's history uses.
		if plan := s.observabilityV8ActivePlan(); plan != nil {
			return plan.Snapshot().Local.RetentionDays
		}
		return config.ObservabilityV8DefaultRetentionDays
	})
	// Restore the claimed roots of resumed sessions before the API serves
	// hooks; the flusher tries again while no store can be read.
	if !ManagedEnterpriseActive() {
		warmCtx, cancelWarm := context.WithTimeout(runCtx, 5*time.Second)
		sharedAgentIdentities.warmSessionRoots(warmCtx)
		cancelWarm()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		sharedAgentIdentities.runFlusher(runCtx, agentIdentityFlushInterval, agentIdentityStoreToken)
	}()

	// Goroutine 1: Gateway connection loop. Runs only when an OpenClaw
	// fleet is configured (see gatewayShouldConnectForConfiguredConnector).
	// In standalone hook-connector mode (no fleet, local hooks/native OTLP)
	// runGatewayLoop short-circuits to StateDisabled and parks on ctx.Done()
	// instead of spinning ConnectWithRetry against a port nothing is bound
	// to. The goroutine is still spawned in both cases so shutdown / wg
	// accounting / health snapshots stay symmetric across modes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.runGatewayLoop(runCtx); err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] gateway loop exited with error: %v\n", err)
			errCh <- err
		}
	}()

	// The protected-file watch (#1172): alerts on an agent's change to an
	// SSH authorized keys file, shell startup file or autostart entry.
	s.startProtectedFileWatch(runCtx)

	// Goroutine 2: Skill/MCP watcher (opt-in via config)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.runRestartable(runCtx, "watcher", s.watcherRestartCh, s.runWatcher); err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] watcher exited with error: %v\n", err)
			errCh <- err
		}
	}()

	// A proxy with configured profiles must not bind before the API worker
	// publishes its initial profile set. Secure Client has no profiles.
	if !s.currentConfig().SecureClientIntegration() && s.currentConfig().Guardrail.HasProfiles() {
		s.apiMu.Lock()
		s.apiProfilesReady = make(chan struct{})
		s.apiMu.Unlock()
	}

	// Goroutine 3: REST API server (always runs)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.runRestartable(runCtx, "api", s.apiRestartCh, s.runAPI); err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] api server exited with error: %v\n", err)
			fatalCh <- subsystemFailure("api", err)
		}
	}()

	// Goroutine 4: guardrail (connector hooks and the proxy). A reload that
	// changes the connector set runs it again in-process.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if retryGuardrail {
			// A managed gateway has no operator to re-run setup, so it
			// retries the guardrail with backoff: a transient sharing or
			// access error on a token or rule pack heals once the guardian
			// repairs it, without restarting the API.
			runSubsystemWithRetry(
				runCtx,
				"guardrail",
				true,
				managedInspectorRetryInitial,
				s.guardrailRestartCh,
				errCh,
				func(ctx context.Context) error {
					return s.runRestartable(ctx, "guardrail", s.guardrailRestartCh, s.runActiveGuardrail)
				},
			)
			return
		}
		reported := false
		s.runGuardrailRestartable(runCtx, func(err error) {
			fmt.Fprintf(os.Stderr, "[sidecar] guardrail exited with error: %v\n", err)
			if reported {
				return
			}
			reported = true
			errCh <- err
		})
	}()

	// Goroutine 5: continuous AI discovery (opt-in via config)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.runRestartable(runCtx, "ai discovery", s.aiRestartCh, s.runAIDiscovery); err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] ai discovery exited with error: %v\n", err)
			errCh <- err
		}
	}()

	// Goroutine 5b: AI discovery runtime planes (opt-in via config). Separate
	// from the inventory scanner above because the two fail independently: a
	// blind runtime plane must not stop the inventory, and a failing inventory
	// scan must not stop the planes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.runRestartable(runCtx, "ai runtime", s.aiRuntimeRestartCh, s.runAIRuntime); err != nil && runCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[sidecar] ai runtime exited with error: %v\n", err)
			errCh <- err
		}
	}()

	// Goroutine 5c: endpoint health reports to Cisco AI Defense. Only a
	// managed Secure Client deployment has the destination; elsewhere no
	// goroutine or timer is started.
	if endpointHealthReporterEnabled(s.currentConfig()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runEndpointHealthReporter(runCtx)
		}()
	}

	// Goroutine 6: local UDS gRPC IPC server for AVC (opt-in via
	// managed.enabled or deployment_mode=managed_enterprise). No-op
	// when no IPCRunner has been installed by the CLI wiring layer.
	if s.ipcRunner != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runIPCWithRetry(runCtx)
		}()
	}
	// Wait for context cancellation (signal handler in CLI layer) or for a
	// subsystem the gateway cannot run without to die.
	subsystemErr := waitForStopOrSubsystemFailure(runCtx, fatalCh)
	if subsystemErr != nil {
		managed.EmitResilienceEvent(managed.MarkerDegraded, map[string]string{
			"subsystem": "gateway",
			"reason":    subsystemErr.Error(),
			"action":    "exit-for-service-restart",
		})
		runCancel()
	}
	fmt.Fprintf(os.Stderr, "[sidecar] context cancelled, waiting for subsystems to stop ...\n")
	wg.Wait()

	s.alertCancel()
	s.alertWg.Wait()

	// Shutdown — ctx is already Done, but still carries correlation values.
	stopObservabilityErr := s.recordSidecarLifecycle(runCtx, audit.ActionSidecarStop)
	if webhooks := s.webhooksSnapshot(); webhooks != nil {
		webhooks.Close()
	}
	// Drain the async judge completion queue BEFORE the audit DB handle is
	// closed: canonical summaries and any enabled body rows still buffered after
	// SIGTERM must be processed. Shutdown
	// bounds the wait to judgePersistShutdownTimeout (5s) so a
	// pathological DB doesn't wedge the process; drops still
	// surface as defenseclaw.judge.persist.drops with
	// reason="shutdown" if we run out of time.
	judgeStoreClosed := true
	if s.judgeStore != nil {
		// Detach from the global so any post-drain emit path sees a
		// nil store instead of racing the worker.
		SetJudgeResponseStore(nil)
		if err := shutdownJudgeStore(s.judgeStore); err != nil {
			if s.logger != nil {
				_ = s.logger.LogEvent(audit.Event{
					Action:   string(audit.ActionGatewayJudgeStoreDrainTimeout),
					Actor:    "defenseclaw-gateway",
					Severity: "ERROR",
					Details:  "error=" + err.Error(),
				})
			} else {
				fmt.Fprintf(os.Stderr, "[sidecar] judge-store drain: %v\n", err)
			}
		}
		// Even on a returned error, the worker eventually drains. We
		// MUST NOT close the underlying DB until IsClosed() is true,
		// otherwise the worker hits a use-after-close on tx.Commit /
		// tx.Insert and either panics or corrupts the connection
		// pool. IsClosed becomes true the instant doneCh is closed
		// (the worker's only defer).
		judgeStoreClosed = s.judgeStore.IsClosed()
	}
	// Close the dedicated judge-bodies DB AFTER the queue has drained
	// so the worker's final batch lands on disk before we drop the
	// connection. If Shutdown timed out and the worker is still
	// inside a tx, skipping Close is the only safe option — the OS
	// reclaims the file handle on process exit (which is imminent
	// for a SIGTERM-driven Stop path) and the alternative is a
	// guaranteed panic on the writer goroutine. audit.Logger.Close()
	// below still flushes audit.db.
	if s.judgeBodyStore != nil {
		if !judgeStoreClosed {
			if s.logger != nil {
				_ = s.logger.LogEvent(audit.Event{
					Action:   string(audit.ActionGatewayJudgeBodiesCloseSkipped),
					Actor:    "defenseclaw-gateway",
					Severity: "ERROR",
					Details:  "reason=worker_still_running",
				})
			} else {
				fmt.Fprintf(os.Stderr, "[sidecar] judge-bodies db close skipped: worker still running\n")
			}
		} else if err := s.judgeBodyStore.Close(); err != nil {
			if s.logger != nil {
				_ = s.logger.LogEvent(audit.Event{
					Action:   string(audit.ActionGatewayJudgeBodiesCloseError),
					Actor:    "defenseclaw-gateway",
					Severity: "ERROR",
					Details:  "error=" + err.Error(),
				})
			} else {
				fmt.Fprintf(os.Stderr, "[sidecar] judge-bodies db close: %v\n", err)
			}
		}
	}
	// Keep the canonical runtime authoritative through judge-queue drain and
	// forensic-store close so their terminal health failures can persist without
	// a legacy fallback. Retire it immediately afterward, while audit.db is still
	// open; the deferred close above remains the abnormal-return safety net.
	if err := s.closeOwnedObservabilityV8Runtime(); err != nil {
		// Runtime.Close contract: the stores stay open until the deferred close
		// above retries with a fresh context.
		fmt.Fprint(os.Stderr, s.observabilityV8ShutdownFlushWarning())
		shutdownFlushWarned = true
	} else {
		s.logger.Close()
		_ = s.client.Close()
	}
	// Return the first non-nil error if any subsystem failed before shutdown
	if subsystemErr != nil {
		return subsystemErr
	}
	select {
	case err := <-fatalCh:
		return err
	case err := <-errCh:
		return err
	default:
		return stopObservabilityErr
	}
}

// subsystemFailure names the subsystem in a fatal error.
func subsystemFailure(name string, err error) error {
	return fmt.Errorf("sidecar: %s subsystem stopped: %w", name, err)
}

// runSubsystemWithRetry runs a subsystem until ctx is done. Every error is
// logged. With retry it runs again after an exponential backoff starting at
// delay, or at once when restart is signalled (a config reload); a recovered
// error is not reported on errCh, so a clean stop still exits cleanly.
// Without retry the error is reported on errCh and the subsystem stops.
func runSubsystemWithRetry(ctx context.Context, name string, retry bool, delay time.Duration, restart <-chan struct{}, errCh chan<- error, run func(context.Context) error) {
	initialDelay := delay
	for {
		started := time.Now()
		err := run(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		if time.Since(started) >= managedInspectorRetryMax {
			// A run that stayed up past the longest backoff was healthy;
			// a later, unrelated failure starts the backoff over.
			delay = initialDelay
		}
		fmt.Fprintf(os.Stderr, "[sidecar] %s exited with error: %v\n", name, err)
		if !retry {
			select {
			case errCh <- err:
			default:
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-restart:
		case <-time.After(delay):
		}
		delay = nextManagedInspectorRetry(delay)
	}
}

// waitForStopOrSubsystemFailure blocks until ctx is done, returning nil, or
// until a fatal subsystem failure arrives, returning it.
func waitForStopOrSubsystemFailure(ctx context.Context, fatal <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-fatal:
		return err
	}
}

// shutdownJudgeStore gives the persistence worker its own bounded drain
// budget. Sidecar.Run reaches this point only after runCtx has been cancelled;
// passing that lifecycle context to Shutdown would therefore abort the drain
// immediately and could lose queued raw judge bodies during normal shutdown.
func shutdownJudgeStore(store *JudgeStore) error {
	if store == nil {
		return nil
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), judgePersistShutdownTimeout)
	defer cancel()
	return store.Shutdown(drainCtx)
}

func (s *Sidecar) attachApplicationProtectionObserver(ctx context.Context, apiToken string) {
	if s == nil || s.currentConfig() == nil || s.health == nil {
		return
	}
	aiDiscovery := s.aiDiscoverySnapshot()
	if aiDiscovery == nil {
		s.health.SetApplicationProtection(StateDisabled, "ai discovery disabled", map[string]interface{}{
			"enabled": s.currentConfig().ApplicationProtection.Enabled,
		})
		return
	}
	// Token synthesis is deliberately completed before this method is called.
	// Keeping observer attachment infallible prevents a reload from publishing
	// new configuration and then reporting failure after old resources closed.
	if strings.TrimSpace(apiToken) == "" {
		s.health.SetApplicationProtection(StateError, "gateway token unavailable", nil)
		return
	}

	registry := connector.NewDefaultRegistry()
	if s.currentConfig().PluginDir != "" {
		if err := registry.DiscoverPlugins(s.currentConfig().PluginDir); err != nil {
			fmt.Fprintf(os.Stderr, "[application-protection] plugin discovery: %v\n", err)
		}
	}
	apiAddr := apiListenAddr(s.currentConfig())
	proxyAddr := guardrailListenAddr(s.currentConfig().Guardrail.Port, s.currentConfig().Guardrail.Host)
	if s.appProtection == nil {
		s.appProtection = newApplicationProtectionController(s, registry, apiToken, proxyAddr, apiAddr)
	} else {
		s.appProtection.UpdateRuntime(registry, apiToken, proxyAddr, apiAddr)
	}
	controller := s.appProtection
	aiDiscovery.AddReportObserver(func(reportCtx context.Context, report inventory.AIDiscoveryReport) {
		controller.OnDiscoveryReport(reportCtx, report)
	})
	s.health.SetApplicationProtection(StateStarting, "", map[string]interface{}{
		"enabled":    s.currentConfig().ApplicationProtection.Enabled,
		"state_file": filepath.Join(s.currentConfig().DataDir, applicationProtectionStateFile),
	})
}

func (s *Sidecar) runActiveGuardrail(ctx context.Context) error {
	if s.substrateBuild != nil {
		// serve --substrate runs no host connector guardrail in any mode:
		// actors use the /llm proxy (substrateLLMProxy), so a managed pod
		// does not boot the default openclaw connector and log that it is
		// not bundled (GAP-0155). A reload that restarts the guardrail
		// lands here too.
		return nil
	}
	if err := s.waitForAPIProfilePublication(ctx); err != nil {
		return err
	}
	runGuardrailFn := s.runGuardrail
	if multi, _, _ := s.currentConfig().GuardrailBootSet(); multi {
		runGuardrailFn = s.runGuardrailMulti
	}
	err := runGuardrailFn(ctx)
	if err != nil && ctx.Err() == nil {
		s.health.SetGuardrail(StateError, err.Error(), guardrailFailureDetails(err))
	}
	return err
}

func (s *Sidecar) beginPerUserConnectorHookSetup() {
	if s == nil || s.health == nil {
		return
	}
	cfg := s.currentConfig()
	if cfg == nil || !cfg.Guardrail.Enabled || cfg.SecureClientIntegration() ||
		managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return
	}
	names := cfg.ActiveConnectors()
	if len(names) < 2 {
		return
	}
	s.health.beginConnectorSetup(names)
}

// runGuardrailRestartable runs the guardrail and runs it again when a reload
// changes the connector set. A run that fails is passed to failed and then
// waits for the next connector change, so a corrected connector set applies
// without a gateway restart.
func (s *Sidecar) runGuardrailRestartable(ctx context.Context, failed func(error)) {
	for {
		err := s.runRestartable(ctx, "guardrail", s.guardrailRestartCh, s.runActiveGuardrail)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			failed(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.guardrailRestartCh:
			fmt.Fprintf(os.Stderr, "[sidecar] restarting guardrail after config reload\n")
		}
	}
}

func (s *Sidecar) runRestartable(ctx context.Context, name string, restart <-chan struct{}, run func(context.Context) error) error {
	for {
		childCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- run(childCtx)
		}()
		select {
		case <-ctx.Done():
			cancel()
			if err := <-done; err != nil && !isContextTermination(err) {
				return err
			}
			return ctx.Err()
		case <-restart:
			fmt.Fprintf(os.Stderr, "[sidecar] restarting %s after config reload\n", name)
			cancel()
			if err := <-done; err != nil && !isContextTermination(err) {
				return err
			}
			continue
		case err := <-done:
			cancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

func isContextTermination(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func signalRestart(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Sidecar) setRunCancel(cancel context.CancelFunc) {
	if s == nil {
		return
	}
	s.runCancelMu.Lock()
	defer s.runCancelMu.Unlock()
	s.runCancel = cancel
}

func (s *Sidecar) requestProcessRestart() {
	if s == nil {
		return
	}
	s.runCancelMu.Lock()
	cancel := s.runCancel
	s.runCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// requestProcessShutdown cancels the complete Sidecar run context. It is kept
// separate from requestProcessRestart at the API boundary so a local graceful
// stop cannot accidentally acquire restart-helper semantics later.
func (s *Sidecar) requestProcessShutdown() {
	if s == nil {
		return
	}
	s.runCancelMu.Lock()
	cancel := s.runCancel
	s.runCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func configReloadMode(cfg *config.Config) string {
	if cfg == nil {
		return "hot"
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Gateway.ConfigReload.Mode))
	if mode == "" {
		return "hot"
	}
	return mode
}

func onlyConfigReloadModeChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	oldCopy := *oldCfg
	oldCopy.Gateway.ConfigReload = newCfg.Gateway.ConfigReload
	return reflect.DeepEqual(&oldCopy, newCfg)
}

func defaultLaunchConfigRestartHelper() error {
	if !daemon.IsDaemonChild() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("config reload restart: resolve executable: %w", err)
	}
	cmd := exec.Command(exe, configRestartHelperArgs(os.Args)...)
	cmd.Env = os.Environ()
	// The helper outlives this process: give it the log file itself, not
	// the in-process line-stamping pipe (GAP-1319).
	logFile := daemon.RawStderr()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("config reload restart: launch helper: %w", err)
	}
	return nil
}

func configRestartHelperArgs(argv []string) []string {
	args := []string{"restart"}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--host" && i+1 < len(argv):
			args = append(args, "--host", argv[i+1])
			i++
		case strings.HasPrefix(arg, "--host="):
			args = append(args, arg)
		case arg == "--port" && i+1 < len(argv):
			args = append(args, "--port", argv[i+1])
			i++
		case strings.HasPrefix(arg, "--port="):
			args = append(args, arg)
		}
	}
	return args
}

type sidecarRulePackCandidate struct {
	// global is the global scope's composed pack; active is the pack the
	// shared scanners and judge use (the single enabled connector's, else
	// global).
	global *guardrail.RulePack
	// cache holds every pack of this candidate, for the profile set of the same
	// transaction.
	cache          *guardrail.RulePackCache
	active         *guardrail.RulePack
	activeRules    *compiledRulePackCategories
	activePatterns *localPatternsActivation
	connectors     map[string]*guardrail.RulePack
	connectorRules map[string]*compiledRulePackCategories
}

func loadValidatedRulePack(cache *guardrail.RulePackCache, dir, scope string) (*guardrail.RulePack, error) {
	if cache == nil {
		return nil, fmt.Errorf("%s rule pack: cache is unavailable", scope)
	}
	rp, err := cache.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("%s rule pack %q: %w", scope, dir, err)
	}
	if rp == nil {
		return nil, fmt.Errorf("%s rule pack %q: loader returned no rule pack", scope, dir)
	}
	if err := cache.Validate(rp); err != nil {
		return nil, fmt.Errorf("%s rule pack %q: %w", scope, dir, err)
	}
	return rp, nil
}

// loadInitialSidecarRulePack performs the cold-start contract. Multi-connector
// packs remain isolated to their individual setup transactions, but the global
// pack and an enabled single connector's effective pack must be valid before a
// runnable Sidecar can be returned. The cache that holds them is returned for
// the start-time guardrail profile set, which resolves to the same packs and
// need not load and validate them again (GAP-0264).
func loadInitialSidecarRulePack(cfg *config.Config) (global, active *guardrail.RulePack, cache *guardrail.RulePackCache, err error) {
	if cfg == nil {
		return nil, nil, nil, fmt.Errorf("sidecar: guardrail rule pack config is unavailable")
	}
	cache = guardrail.NewRulePackCache()
	global, err = loadGlobalRulePack(cache, cfg, "global")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sidecar: %w", err)
	}
	active = global
	names := cfg.ActiveConnectors()
	if cfg.Guardrail.Enabled && len(names) == 1 {
		name := canonicalConnectorRulePackKey(names[0])
		if name != "" && cfg.Guardrail.EffectiveEnabled(name) {
			active, err = loadConnectorRulePack(cache, cfg, name, "connector "+name)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("sidecar: %w", err)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "[sidecar] guardrail rule pack loaded: %s\n", active)
	return global, active, cache, nil
}

// preflightSidecarRulePacks loads a reload candidate through a fresh cache.
// It validates the global pack plus every enabled manual per-connector pack,
// and all explicitly selectable application-protection packs, before any
// runtime generation, restart helper, config snapshot, or scanner is changed.
func preflightSidecarRulePacks(cfg *config.Config) (*sidecarRulePackCandidate, error) {
	return preflightSidecarRulePacksWithCache(guardrail.NewRulePackCache(), cfg)
}

// preflightSidecarRulePacksWithCache is preflightSidecarRulePacks over the
// rule packs cache already holds: the boot generation shares the cache of the
// cold-start load, which read the same files a moment before (GAP-0264).
func preflightSidecarRulePacksWithCache(cache *guardrail.RulePackCache, cfg *config.Config) (*sidecarRulePackCandidate, error) {
	return preflightSidecarRulePacksWithCacheMode(cache, cfg, false)
}

// Boot isolates invalid connector packs so valid peers remain available.
// Reload remains atomic and rejects the entire candidate on any error.
func preflightSidecarRulePacksWithCacheMode(cache *guardrail.RulePackCache, cfg *config.Config, boot bool) (*sidecarRulePackCandidate, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config reload rule pack candidate is unavailable")
	}
	boot = boot && !cfg.SecureClientIntegration()
	global, err := loadGlobalRulePack(cache, cfg, "global")
	if err != nil {
		return nil, err
	}
	candidate := &sidecarRulePackCandidate{
		global:         global,
		cache:          cache,
		active:         global,
		connectors:     make(map[string]*guardrail.RulePack),
		connectorRules: make(map[string]*compiledRulePackCategories),
	}

	activeConnectors := cfg.ActiveConnectors()
	enabledManual := make([]string, 0, len(activeConnectors))
	if cfg.Guardrail.Enabled {
		for _, rawName := range activeConnectors {
			name := canonicalConnectorRulePackKey(rawName)
			if name == "" || !cfg.Guardrail.EffectiveEnabled(name) {
				continue
			}
			rp, loadErr := loadConnectorRulePack(cache, cfg, name, "connector "+name)
			if loadErr != nil {
				if !boot {
					return nil, loadErr
				}
				fmt.Fprintf(os.Stderr, "[sidecar] skipping invalid connector rule pack: %v\n", loadErr)
				continue
			}
			candidate.connectors[name] = rp
			enabledManual = append(enabledManual, name)
		}
	}
	if len(activeConnectors) == 1 && len(enabledManual) == 1 {
		candidate.active = candidate.connectors[enabledManual[0]]
	}
	// Harnesses enabled only for OpenShell sandboxes scan with their own
	// effective pack too (sandboxHarnessRulePackConnectors).
	for _, name := range sandboxHarnessRulePackConnectors(cfg) {
		rp, loadErr := loadSandboxHarnessRulePack(cache, cfg, name)
		if loadErr != nil {
			if !boot {
				return nil, loadErr
			}
			fmt.Fprintf(os.Stderr, "[sidecar] skipping invalid sandbox harness rule pack: %v\n", loadErr)
			continue
		}
		candidate.connectors[name] = rp
	}

	if cfg.ApplicationProtection.Enabled {
		// The global automatic-protection override can apply to a connector
		// discovered after publication, so validate it even when no explicit
		// connector entry currently names it.
		if overlay, ok := applicationProtectionRulePackScope(cfg); ok {
			if _, loadErr := loadScopedRulePack(cache, cfg, overlay, "application protection"); loadErr != nil {
				if !boot {
					return nil, loadErr
				}
				fmt.Fprintf(os.Stderr, "[sidecar] skipping invalid application protection rule pack: %v\n", loadErr)
			}
		}
		autoNames := make(map[string]struct{}, len(cfg.ApplicationProtection.Connectors)+len(cfg.ApplicationProtection.IncludeConnectors))
		for rawName := range cfg.ApplicationProtection.Connectors {
			if name := canonicalConnectorRulePackKey(rawName); name != "" {
				autoNames[name] = struct{}{}
			}
		}
		for _, rawName := range cfg.ApplicationProtection.IncludeConnectors {
			if name := canonicalConnectorRulePackKey(rawName); name != "" {
				autoNames[name] = struct{}{}
			}
		}
		for name := range autoNames {
			if cfg.ManualConnectorConfigured(name) ||
				!cfg.ApplicationProtection.EffectiveEnabled(name) ||
				!cfg.ApplicationProtection.AllowsConnector(name) {
				continue
			}
			if _, loadErr := loadConnectorRulePack(cache, cfg, name, "application protection connector "+name); loadErr != nil {
				if !boot {
					return nil, loadErr
				}
				fmt.Fprintf(os.Stderr, "[sidecar] skipping invalid application protection connector rule pack: %v\n", loadErr)
			}
		}
	}
	candidate.activeRules, err = compileRulePackCategories(candidate.active)
	if err != nil {
		return nil, fmt.Errorf("active rule pack activation: %w", err)
	}
	candidate.activePatterns, err = prepareLocalPatternsOverride(candidate.active.LocalPatterns)
	if err != nil {
		return nil, fmt.Errorf("active local-pattern activation: %w", err)
	}
	for name, rp := range candidate.connectors {
		compiled, compileErr := compileRulePackCategories(rp)
		if compileErr != nil {
			if !boot {
				return nil, fmt.Errorf("connector %s rule pack activation: %w", name, compileErr)
			}
			fmt.Fprintf(os.Stderr, "[sidecar] skipping invalid connector rule pack activation for %s: %v\n", name, compileErr)
			delete(candidate.connectors, name)
			continue
		}
		candidate.connectorRules[name] = compiled
	}
	return candidate, nil
}

// buildSharedJudge builds the shared judge. providers is the candidate
// generation's registry; nil uses the published one.
func buildSharedJudge(cfg *config.Config, rp *guardrail.RulePack, providers *generationProviders) (*LLMJudge, string, error) {
	if cfg == nil || !cfg.Guardrail.Judge.Enabled {
		return nil, "", nil
	}
	if rp == nil {
		return nil, "", fmt.Errorf("sidecar: guardrail judge requires a validated rule pack")
	}
	dotenvPath := filepath.Join(cfg.DataDir, ".env")
	judgeLLM := cfg.ResolveLLM("guardrail.judge")
	registry, _, _ := providerRegistrySnapshot()
	if providers != nil {
		registry = &configs.ProvidersConfig{Providers: providers.Providers, OllamaPorts: providers.OllamaPorts}
	}
	judge, unavailable := newLLMJudgeWithReason(&cfg.Guardrail.Judge, judgeLLM, dotenvPath, rp, registry)
	if judge == nil {
		if unavailable != "" {
			fmt.Fprintf(os.Stderr, "[sidecar] LLM judge is enabled but not running: %s; the rules decide alone\n", unavailable)
		}
		return nil, unavailable, nil
	}
	judge.secureClient = cfg.SecureClientIntegration()
	if judge.secureClient && !cfg.Guardrail.Judge.MaxParallelExplicit && cfg.Guardrail.Judge.MaxParallel == 0 {
		judge.calls = nil
	}
	if !judge.secureClient {
		judge.decision = newDecisionModel(cfg, dotenvPath)
		if judge.decision != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] decision model enabled in front of the tool-call judge (model=%s, allow<=%.2f, block>=%.2f)\n",
				judge.decision.model, judge.decision.allowAt, judge.decision.blockAt)
		}
	}

	features := "tool-result-pii"
	if cfg.Guardrail.Judge.ToolInjection {
		features += ", tool-injection"
	}
	fmt.Fprintf(os.Stderr, "[sidecar] LLM judge enabled (%s) (model=%s)\n", features, judgeLLM.Model)
	if hooks := cfg.Guardrail.Judge.HookConnectors; len(hooks) > 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] LLM judge hook lane enabled for: %s\n", strings.Join(hooks, ", "))
	} else if unjudged := hookConnectorsOutsideJudge(cfg); len(unjudged) > 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] LLM judge hook lane off (guardrail.judge.hook_connectors is empty): the rules alone decide for %s; to judge them: defenseclaw guardrail judge add all\n", strings.Join(unjudged, ", "))
	}
	return judge, "", nil
}

// hookConnectorsOutsideJudge lists the active hook connectors the hook-lane
// judge does not cover. An enabled judge with an empty
// guardrail.judge.hook_connectors judges proxy traffic only; setup, the TUI
// and "guardrail judge add" write the list, a hand-written or pushed config
// may not, so the gateway says which connectors the rules decide alone.
func hookConnectorsOutsideJudge(cfg *config.Config) []string {
	if cfg == nil || !cfg.Guardrail.Judge.Enabled {
		return nil
	}
	_, enabled, _ := cfg.GuardrailBootSet()
	var out []string
	for _, name := range enabled {
		if connector.IsProxyConnector(name) || cfg.Guardrail.Judge.HookConnectorEnabled(name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// buildInitialSidecarJudge prepares the construction-time judge while the
// newly created gateway client is still owned by NewSidecar. A judge failure
// aborts construction, so close that client before returning the primary
// policy error. Successful construction transfers client ownership to the
// returned Sidecar and must leave it open.
func buildInitialSidecarJudge(
	client *Client,
	cfg *config.Config,
	rp *guardrail.RulePack,
) (*LLMJudge, error) {
	judge, unavailable, err := buildSharedJudge(cfg, rp, nil)
	if err != nil {
		if client != nil {
			_ = client.Close()
		}
		return nil, err
	}
	judgeHealth.applyJudge(judge, unavailable)
	return judge, nil
}

// generationUnchanged reports a rebuild that matches the live generation: the
// same effective digest, bundle identity, and policy-load errors. A newly
// signed bundle still needs a published generation and an apply audit event
// even when its effective policy bytes happen to match the live one.
func generationUnchanged(live, next *Generation) bool {
	return live != nil && next != nil && live.Digest == next.Digest && live.opaError == next.opaError &&
		live.scannerPinError == next.scannerPinError && live.BundleID == next.BundleID &&
		live.BundleVersion == next.BundleVersion
}

func managedGenerationDifference(live, next *Generation) string {
	if live == nil || next == nil {
		return "the published generation is unavailable"
	}
	if live.BundleID != next.BundleID || live.BundleVersion != next.BundleVersion {
		return "signed bundle identity or version changed"
	}
	if live.opaError != next.opaError {
		return "Rego load state changed"
	}
	if live.scannerPinError != next.scannerPinError {
		return "scanner pin state changed"
	}
	keys := make([]string, 0, len(live.Components)+len(next.Components))
	seen := make(map[string]struct{}, cap(keys))
	for key := range live.Components {
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	for key := range next.Components {
		if _, ok := seen[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if live.Components[key] != next.Components[key] {
			return "changed component " + key
		}
	}
	return "effective policy digest changed"
}

func (s *Sidecar) applyConfigReloadSnapshot(
	ctx context.Context,
	oldCfg, newCfg *config.Config,
	diff ConfigDiff,
	source configReloadSource,
) error {
	if oldCfg == nil || newCfg == nil || !config.CurrentSchemaVersion(oldCfg.ConfigVersion) ||
		!config.CurrentSchemaVersion(newCfg.ConfigVersion) {
		return fmt.Errorf("config reload: the configuration is from an older DefenseClaw; run 'defenseclaw migrate' first")
	}
	// An invalid top-level guardrail.cascade is refused: the running
	// generation (and its cascade) stays, instead of publishing the
	// candidate's fallback. policy.last_reload_error and doctor name it.
	if inv := newCfg.Guardrail.Cascade.Invalid(); inv != nil {
		err := fmt.Errorf("config reload refused: guardrail.cascade is invalid: %s; the running configuration stays until it is fixed (defenseclaw guardrail cascade explain)", inv.Error)
		recordGenerationBuildError(err)
		return err
	}
	v8PlanChanged := false
	if strings.TrimSpace(source.sourceName) == "" || len(source.raw) == 0 ||
		source.compiledV8 == nil || source.compiledV8.Plan == nil {
		return fmt.Errorf("config reload schema v8 requires the validated source snapshot")
	}
	compiledLocal := source.compiledV8.Plan.Snapshot().Local
	if source.compiledV8.DataDir != newCfg.DataDir ||
		compiledLocal.Path != newCfg.AuditDB ||
		compiledLocal.JudgeBodiesPath != newCfg.JudgeBodiesDB {
		return fmt.Errorf("config reload schema v8 candidate does not match its compiled local paths")
	}
	activePlan := s.observabilityV8ActivePlan()
	if activePlan == nil {
		return fmt.Errorf("config reload schema v8 has no active owned runtime graph")
	}
	candidatePlan, candidateChanged, err := sidecarObservabilityV8ManagedReloadCandidate(
		source.compiledV8, newCfg, activePlan, source.raw,
	)
	if err != nil {
		return fmt.Errorf("config reload observability v8 managed destination: %w", err)
	}
	v8PlanChanged = candidateChanged
	if source.proveUnchanged {
		for _, changed := range diff.Changed {
			if changed != configDiffAssets {
				return fmt.Errorf("config reload refused: managed config field %s differs from the applied generation; apply a new signed policy bundle", changed)
			}
		}
		if len(diff.RestartRequired) > 0 {
			return fmt.Errorf("config reload refused: managed config field %s requires a restart; apply a new signed policy bundle", diff.RestartRequired[0])
		}
		if candidateChanged {
			return fmt.Errorf("config reload refused: managed observability plan differs from the applied generation; apply a new signed policy bundle")
		}
	}
	// Rule packs are part of the same candidate transaction as configuration
	// and the owned observability graph. Use a new cache for every candidate so
	// an earlier failed or successful generation cannot mask on-disk state.
	rulePackCandidate, err := preflightSidecarRulePacks(newCfg)
	if err != nil {
		return fmt.Errorf("config reload rule pack preflight: %w", err)
	}
	// Identity-based guardrail profiles are derived, digested and their rule
	// packs preloaded in the same candidate transaction.
	profileCandidate, err := newGuardrailProfileSet(newCfg, rulePackCandidate.cache, true)
	if err != nil {
		return fmt.Errorf("config reload guardrail profiles: %w", err)
	}
	previousGen := s.Generation()
	onlyReloadModeChange := onlyConfigReloadModeChanged(oldCfg, newCfg) &&
		len(diff.Changed) == 1 && diff.Changed[0] == "gateway"
	// restart mode authorizes a process replacement for changes that cannot be
	// reconciled safely in-process.  Keep genuinely hot-reloadable edits hot:
	// local-observability setup only changes the v8 destination plan and must
	// not disrupt active hook sessions merely because an operator previously
	// armed restart mode for topology or storage changes.
	if configReloadMode(newCfg) == "restart" && !onlyReloadModeChange && len(diff.RestartRequired) > 0 {
		if s == nil || s.currentConfig() == nil || newCfg == nil {
			return nil
		}
		fmt.Fprintf(os.Stderr, "[sidecar] config reload mode=restart: validated config change; requesting process restart\n")
		if launchConfigRestartHelper != nil {
			if err := launchConfigRestartHelper(); err != nil {
				return err
			}
		}
		if s.health != nil {
			s.health.SetConfig(StateStopped, "restart requested by config reload", map[string]interface{}{
				"changed": diff.Changed,
			})
		}
		s.requestProcessRestart()
		return nil
	}
	if len(diff.RestartRequired) > 0 {
		return fmt.Errorf("config reload requires gateway restart for: %s", strings.Join(diff.RestartRequired, ", "))
	}
	if s == nil || s.currentConfig() == nil || newCfg == nil {
		return nil
	}
	current := s.currentConfig()

	apiRestart := apiNeedsRestart(oldCfg, newCfg)
	fleetAccessChanged := gatewayShouldConnectForConfiguredConnector(oldCfg) != gatewayShouldConnectForConfiguredConnector(newCfg)
	// A connector added, removed, enabled or disabled re-runs the connector
	// setup in-process and restarts the install watcher, which watches the
	// skill and plugin dirs of the connectors. Secure Client never gets here
	// with such a change: diffConfigs keeps it restart-required. A hook runtime
	// policy change no hook guard rewrites re-runs the setup too.
	aiRestart := aiDiscoveryNeedsRestart(oldCfg, newCfg) || discoveryAssetsChanged(previousGen, newCfg)
	privateUpstreamsReload := !reflect.DeepEqual(
		oldCfg.Guardrail.AllowPrivateUpstreams,
		newCfg.Guardrail.AllowPrivateUpstreams,
	)

	next := *newCfg
	if next.Gateway.Token == "" && current.Gateway.Token != "" {
		next.Gateway.Token = current.Gateway.Token
	}

	var nextAIDiscovery *inventory.ContinuousDiscoveryService
	preparedCommitted := false
	defer func() {
		if preparedCommitted {
			return
		}
		if nextAIDiscovery != nil {
			_, _ = nextAIDiscovery.CloseIfNeverStarted()
		}
	}()

	if aiRestart {
		svc, err := inventory.NewContinuousDiscoveryService(&next)
		if err != nil {
			return fmt.Errorf("config reload ai_discovery: %w", err)
		}
		nextAIDiscovery = svc
	}

	// The candidate generation compiles everything a request reads: the
	// composed rule packs, profiles, the prepared OPA queries and the
	// resolved thresholds. A Rego module that does not load rejects the
	// reload and keeps the previous generation, so last_reload_error names it
	// until it is fixed. A generation that already runs without Rego because
	// its modules did not load (the boot fallback) keeps the lenient build,
	// so a config change is not held back by a module it never used.
	nextGen, err := buildGeneration(ctx, generationInputs{
		cfg:       cloneConfig(&next),
		raw:       source.raw,
		rulePacks: rulePackCandidate,
		profiles:  profileCandidate,
		strictOPA: previousGen != nil && previousGen.opaError == "",
		// A scanner file edited away from its pin, or a pin that does not
		// match, rejects the reload like a stale custom_packs pin (GAP-0664).
		strictScannerPins: previousGen != nil && previousGen.scannerPinError == "",
	})
	if err != nil {
		recordGenerationBuildError(err)
		return fmt.Errorf("config reload generation: %w", err)
	}
	if source.proveUnchanged {
		if generationUnchanged(previousGen, nextGen) {
			return errGenerationUnchanged
		}
		return fmt.Errorf("config reload refused: managed config or referenced assets differ from the applied generation (%s); apply a new signed policy bundle",
			managedGenerationDifference(previousGen, nextGen))
	}
	if len(diff.Changed) == 1 && diff.Changed[0] == configDiffAssets && generationUnchanged(previousGen, nextGen) {
		return errGenerationUnchanged
	}
	oldHookCfg := oldCfg
	if previousGen != nil && previousGen.Config != nil {
		oldHookCfg = previousGen.Config
	}
	guardrailRestart := connectorSetChanged(oldCfg, newCfg) || hookPolicyNeedsSetup(oldHookCfg, nextGen.Config)
	watcherRestart := watcherNeedsRestart(oldCfg, newCfg) || guardrailRestart
	// Rule packs and the judge (which embeds the active pack's judge
	// prompts) follow the generation instead of a restart.
	rulePackChanged := activeRulePackKey(oldCfg) != activeRulePackKey(newCfg)
	if previousGen != nil && previousGen.active != nil {
		rulePackChanged = previousGen.active.Summary().Digest != rulePackCandidate.active.Summary().Digest
	}
	var oldProviders *generationProviders
	if previousGen != nil {
		oldProviders = previousGen.Providers
	}
	judgeChanged := judgeNeedsRebuild(oldCfg, newCfg, rulePackChanged, oldProviders, nextGen.Providers)

	var nextJudge *LLMJudge
	var nextJudgeUnavailable string
	if judgeChanged {
		nextJudge, nextJudgeUnavailable, err = buildSharedJudge(&next, rulePackCandidate.active, nextGen.Providers)
		if err != nil {
			return err
		}
		nextJudge.inheritToolJudgeContext(s.sharedJudge())
	}

	if judgeChanged {
		nextGen.judge = nextJudge
	} else {
		nextGen.judge = s.sharedJudge()
	}
	// The cascade-2 judge (decision model, no LLM) follows the same inputs.
	if judgeChanged || previousGen == nil {
		nextGen.decisionJudge = newDecisionOnlyJudge(&next)
		if previousGen != nil {
			nextGen.decisionJudge.inheritToolJudgeContext(previousGen.decisionJudge)
		}
	} else {
		nextGen.decisionJudge = previousGen.decisionJudge
	}

	// Application-protection observer attachment must be infallible after the
	// commit point below. Resolve the only fallible dependency (the gateway
	// token) while all old resources and the published config are still live.
	if aiRestart && nextAIDiscovery != nil && strings.TrimSpace(next.Gateway.Token) == "" {
		apiToken, err := s.ensureGatewayTokenSynthesis()
		if err != nil {
			return fmt.Errorf("config reload application protection gateway token: %w", err)
		}
		next.Gateway.Token = apiToken
	}

	// Resolve the managed posture before the v8 commit boundary without
	// mutating process-global state. The actual toggles are applied only after
	// the candidate runtime graph has passed its canaries and committed.
	nextManagedEnterprise := managed.IsManagedEnterprise(next.DeploymentMode)
	// Only the Secure Client profile runs the AID-only posture; a
	// standalone deployment keeps the local engine and ordinary redaction.
	nextManagedAIDOnly := next.ManagedAIDOnly()
	// The v8 runtime graph is the first mutation and the commit boundary. Its
	// reload builds and canary-validates the complete candidate off-path, then
	// atomically publishes it. Everything below is deliberately infallible, so
	// a rejected graph leaves both the prior graph and Config authoritative.
	if v8PlanChanged {
		s.observabilityV8Mu.Lock()
		owner, ok := s.observabilityV8.(*sidecarOwnedObservabilityV8Runtime)
		s.observabilityV8Mu.Unlock()
		if !ok || owner == nil {
			return fmt.Errorf("config reload observability v8: active runtime is unavailable")
		}
		if _, err := owner.reload(ctx, candidatePlan, owner.retainJudgeBodies); err != nil {
			return newSidecarObservabilityV8BootstrapError(
				sidecarObservabilityV8BootstrapReload,
				err,
			)
		}
		s.applyAIDiscoveryHistoryRetention(s.aiDiscoverySnapshot())
	}

	// Canonical v8 redaction is selected per destination, so there is no
	// process-wide privacy kill switch to mutate on reload. Keep only the
	// managed-enterprise local-agent carve-out and cloud-controlled
	// per-inspection redaction gate in sync with the committed deployment mode.
	setManagedEnterpriseRedactionPosture(nextManagedAIDOnly)
	setStandaloneEnterpriseActive(next.StandaloneEnterprise())
	setManagedServiceHosted(nextManagedEnterprise)
	SetUserEmailCollectionEnabled(next.AIDiscovery.IncludeUserEmail || next.SecureClientIntegration())
	setAgentIdentityConfig(&next)
	applyIdentityPosture(&next)
	applyHermesProfilePosture(&next)
	setProviderRegistryManagedEnterprise(nextManagedEnterprise)

	// The judge is wired before the generation is published: a request
	// that pins the next generation runs its judge, already bound to the
	// trace runtime (GAP-0455). The router reads it from the generation.
	if judgeChanged {
		if nextJudge != nil {
			s.observabilityV8Mu.Lock()
			judgeRuntime, _ := s.observabilityV8.(judgeTraceV8Runtime)
			if s.observabilityV8ConsumersDetached {
				judgeRuntime = nil
			}
			nextJudge.bindJudgeTraceV8(judgeRuntime)
			s.observabilityV8Mu.Unlock()
		}
		s.setSharedJudge(nextJudge)
		judgeHealth.applyJudge(nextJudge, nextJudgeUnavailable)
		// The decision model is rebuilt with the judge (judgeNeedsRebuild), so
		// its calls start a new window too: a fixed or disabled endpoint no
		// longer reads as failing in status and doctor (GAP-1596).
		decisionModelHealth.reset()
		if api := s.apiSnapshot(); api != nil {
			api.SetHookJudge(nextJudge)
			api.SetHookDecisionJudge(nextGen.decisionJudge)
		}
		if proxy := s.proxySnapshot(); proxy != nil {
			proxy.SetJudge(nextJudge)
		}
		nextGen.judge = nextJudge
	} else if previousGen != nil {
		nextGen.judge = previousGen.judge
	} else {
		nextGen.judge = s.sharedJudge()
	}
	if !rulePackChanged && previousGen != nil {
		// The same pack stays: keep its compiled rules and patterns, which
		// the process-wide scanners keep too.
		nextGen.activeRules, nextGen.activePatterns = previousGen.activeRules, previousGen.activePatterns
	}

	appliedCfg := current
	// A config reload can restart connector setup while the API keeps its
	// existing hook routes. Close those routes before the new config and rule
	// generation become visible, then release only successful setups.
	if guardrailRestart && s.health != nil && next.Guardrail.Enabled &&
		!next.SecureClientIntegration() && !nextManagedEnterprise && len(next.ActiveConnectors()) > 1 {
		s.health.beginConnectorSetup(next.ActiveConnectors())
	}
	if !onlyReloadModeChange {
		next.BindRulePackPosturesFrom(nextGen.Config)
		appliedCfg = s.publishConfig(&next)
	} else {
		// The reload mode belongs to the manager until a restart. Publish the
		// candidate pack posture on a fresh copy of the live settings: the
		// previous generation can still hold the current config for hook
		// registration repair and in-flight decisions.
		modeApplied := cloneConfig(current)
		modeApplied.BindRulePackPosturesFrom(nextGen.Config)
		appliedCfg = s.publishConfig(modeApplied)
	}
	nextGen.Config = appliedCfg
	// The connector rule sets are replaced before the generation is
	// published, which binds them; a request pinned to the previous
	// generation keeps that generation's sets (GAP-1466).
	publishConnectorRulePackGeneration(
		ruleManagedConnectors(current),
		rulePackCandidate.connectorRules,
	)
	s.publishGeneration(nextGen)
	s.refreshHookGuardPolicies(oldHookCfg, appliedCfg)
	// Route-only is hot (DESIGN 16.11): re-render the agent config of every
	// connector whose route-only rendering changed.
	s.applyRouteOnlyRenders(oldCfg, appliedCfg)
	// A rule pack switched to or from strict turns the OpenClaw install
	// admission on or off (install_policy auto). It runs off the reload
	// path: it takes the openclaw.json lock that setup holds.
	if openClawInstallPolicyReloadWanted(oldHookCfg, appliedCfg) {
		go s.refreshOpenClawInstallPolicy()
	}
	if assetAdmissionListsChanged(oldCfg, appliedCfg) || mcpUnscannedAdmissionChanged(oldCfg, appliedCfg) {
		// Installed skills, plugins and MCP servers affected by a list
		// change are readmitted now, without waiting for content drift
		// (GAP-0627, GAP-0993, GAP-1211), and an MCP server a new allow pin or scan_on_install
		// false admits without a scan is admitted now, not at the next
		// interval (GAP-0910).
		if w := s.installWatcher.Load(); w != nil {
			w.RequestRescan()
		}
	}
	if privateUpstreamsReload {
		// Replace, rather than merge, so removing the last entry takes effect.
		// Drop pooled transports as well: an already-idle connection otherwise
		// bypasses DialContext and could survive an allowlist revocation.
		netguard.SetAllowedPrivateIPs(netguard.ParseAllowedPrivateUpstreams(appliedCfg.Guardrail.AllowPrivateUpstreams))
		providerHTTPClient.CloseIdleConnections()
	}

	if rulePackChanged {
		publishRulePackOverrides(rulePackCandidate.activeRules)
		publishLocalPatternsOverride(rulePackCandidate.activePatterns)
	}
	if api := s.apiSnapshot(); api != nil {
		previousProfiles := api.guardrailProfileSet()
		api.setGuardrailProfiles(profileCandidate)
		refreshDirectoryFactsOnProfileChange(oldCfg, newCfg)
		auditGuardrailProfileChanges(s.logger, diffGuardrailProfileDigests(previousProfiles, profileCandidate))
		if profileCandidate != nil {
			profileCandidate.logProfileWarnings()
		}
	}
	if s.router != nil {
		s.router.SetGuardrailConfig(&appliedCfg.Guardrail)
		s.router.SetDefaultAgentName(string(appliedCfg.Claw.Mode))
		s.router.SetDefaultPolicyID(appliedCfg.Guardrail.Mode)
	}

	if notifierChanged(oldCfg, newCfg) {
		s.osNotifier = notifier.NewWithSender(appliedCfg.Notifications, osToastSenderFor(appliedCfg))
		if s.hilt != nil {
			s.hilt.SetNotifier(s.osNotifier)
		}
		if api := s.apiSnapshot(); api != nil {
			api.SetNotifier(s.osNotifier)
		}
		if proxy := s.proxySnapshot(); proxy != nil {
			proxy.SetNotifier(s.osNotifier)
		}
	}

	if webhooksChanged(oldCfg, newCfg) {
		nextWebhooks := NewWebhookDispatcher(appliedCfg.Webhooks, appliedCfg.Observability)
		if nextWebhooks != nil {
			metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
			nextWebhooks.BindObservabilityV8(metricRuntime)
		}
		oldWebhooks := s.swapWebhooks(nextWebhooks)
		if proxy := s.proxySnapshot(); proxy != nil {
			proxy.SetWebhookDispatcher(nextWebhooks)
		}
		if oldWebhooks != nil {
			oldWebhooks.Close()
		}
	}

	if proxy := s.proxySnapshot(); proxy != nil {
		proxy.ApplyGuardrailConfig(&appliedCfg.Guardrail)
		proxy.SetDefaultAgentName(string(appliedCfg.Claw.Mode))
		proxy.SetDefaultPolicyID(appliedCfg.Guardrail.Mode)
	}
	s.applyModelUsage(appliedCfg)
	s.applyRoutingAdmin(appliedCfg)
	s.refreshRoutingHealthOnReload(oldCfg.Routing, appliedCfg.Routing)
	s.reconcileEmergencyStopOnConfigReload(ctx, oldCfg, appliedCfg)

	if aiRestart {
		if nextAIDiscovery != nil {
			nextAIDiscovery.BindObservabilityV8(newAIDiscoveryV8Adapter(s.observabilityV8Emitter(), s.inventoryPublish, aiDiscoveryV8SecureClient(appliedCfg)))
			// Before the swap, so the restart worker never runs the
			// replacement with a stale scan-history window.
			s.applyAIDiscoveryHistoryRetention(nextAIDiscovery)
		}
		oldDiscovery := s.swapAIDiscovery(nextAIDiscovery)
		if oldDiscovery != nil && oldDiscovery != nextAIDiscovery {
			oldDiscovery.BindObservabilityV8(nil)
		}
		if api := s.apiSnapshot(); api != nil {
			api.SetAIDiscoveryService(nextAIDiscovery)
			api.SetAIRuntimeService(s.aiRuntimeSnapshot())
		}
		// The API setter waits for leases using the old service before it
		// publishes the replacement. A coalesced intermediate that the restart
		// worker never claimed can now be retired without racing a query;
		// claimed/running services close from their Run defer.
		if oldDiscovery != nil && oldDiscovery != nextAIDiscovery {
			if _, err := oldDiscovery.CloseIfNeverStarted(); err != nil {
				fmt.Fprintf(os.Stderr, "[sidecar] close superseded ai discovery service: %v\n", err)
			}
		}
		s.attachApplicationProtectionObserver(ctx, next.Gateway.Token)
	}

	// AI Defense inspector hot-rebuild. Fires when any field on
	// CiscoAIDefense changes — most commonly a fresh
	// cisco_ai_defense_endpoint from AVC's env_config.json arriving
	// after DefenseClaw was installed. pickInspector reads
	// s.currentConfig() (already swapped to the applied snapshot
	// above via s.publishConfig), so it will construct against the
	// new endpoint. Same fail-closed contract as boot: a nil
	// inspector disables the hook-lane AID call entirely; the proxy
	// lane's SetManagedInspection is called only in managed_enterprise
	// mode.
	if inspectorNeedsRebuild(oldCfg, newCfg) {
		if inspector := s.pickInspector(ctx); inspector != nil {
			if api := s.apiSnapshot(); api != nil {
				api.SetCiscoInspector(inspector)
			}
		} else if api := s.apiSnapshot(); api != nil {
			// Reload rejected the inspector (managed provider now
			// unavailable, or endpoint now empty). Clear the API
			// binding so the hook lane fails open cleanly instead of
			// keeping stale state that points at the old endpoint.
			api.SetCiscoInspector(nil)
		}
		if nextManagedAIDOnly {
			if proxy := s.proxySnapshot(); proxy != nil {
				proxy.SetManagedInspection(true, s.newManagedInspector(ctx, "proxy remote inspection disabled"))
			}
		} else if !managed.IsManagedEnterprise(newCfg.DeploymentMode) {
			// The open-source proxy's AI Defense client is built from
			// cisco_ai_defense too; rebuild it so an edit applies hot.
			if proxy := s.proxySnapshot(); proxy != nil {
				proxy.ReloadCiscoClient(&newCfg.CiscoAIDefense, newCfg.DataDir)
			}
		}
	}

	// managed_enterprise: refresh the connector / MCP endpoint inventory
	// on every reload — MCP servers and connectors can change via config
	// without restarting the discovery scanner. Rebuild the emitter from
	// the just-published config, re-arm the scan-cadence hook (the
	// discovery service may have been recreated above), and emit an
	// immediate snapshot so AI Defense sees the change without waiting
	// for the next scan tick.
	s.observabilityV8Mu.Lock()
	manifestRuntime, _ := s.observabilityV8.(*sidecarOwnedObservabilityV8Runtime)
	s.observabilityV8Mu.Unlock()
	s.bindManifestReceipts(ctx, manifestRuntime, &next, candidatePlan)
	if nextManagedEnterprise {
		var snapshotFn func() inventory.AIDiscoveryReport
		svc := s.aiDiscoverySnapshot()
		if svc != nil {
			snapshotFn = svc.Snapshot
		}
		inventoryEmit := makeEndpointInventoryEmitter(
			s.currentConfig(), s.observabilityV8Emitter(), snapshotFn, s.inventoryPublish, &s.mcpTools,
		)
		if svc != nil {
			s.inventoryPublish.SetSkillManifestReader(svc.SkillManifest)
			svc.SetSkillInventoryEmitHook(nil)
			svc.SetAgentInstallCollection(avcAgentActive)
			svc.SetManagedInventoryEmitHook(s.withManagedSkillScan(svc, inventoryEmit))
		}
		inventoryEmit(ctx)
		// A scan from before AI Defense 2.0 was enabled has no agent
		// installs. Request a fresh scan after binding the live inventory
		// hook. A replacement discovery service runs its own startup scan.
		if svc != nil && !aiRestart && !current.AIDefense2() && appliedCfg.AIDefense2() {
			svc.RequestAgentInstallScan()
		}
	} else if svc := s.aiDiscoverySnapshot(); svc != nil {
		// The discovery service can survive a deployment-mode-only reload.
		// Clear the generation-owned callback so later scan cadences cannot
		// retain managed endpoint inventory behavior, and publish the
		// endpoint inventory the OSS way from the just-published config.
		svc.SetManagedInventoryEmitHook(nil)
		svc.SetAgentInstallCollection(nil)
		s.inventoryPublish.SetSkillManifestReader(svc.SkillManifest)
		svc.SetSkillInventoryEmitHook(makeEndpointInventoryEmitter(
			s.currentConfig(), s.observabilityV8Emitter(), svc.Snapshot, s.inventoryPublish, &s.mcpTools,
		))
	}

	if watcherRestart {
		signalRestart(s.watcherRestartCh)
	}
	if guardrailRestart {
		signalRestart(s.guardrailRestartCh)
	}
	if apiRestart {
		signalRestart(s.apiRestartCh)
	}
	if fleetAccessChanged {
		signalRestart(s.fleetReloadCh)
	}
	if aiRestart {
		signalRestart(s.aiRestartCh)
		signalRestart(s.aiRuntimeRestartCh)
	}
	if endpointHealthReporterEnabled(s.currentConfig()) {
		signalRestart(s.endpointHealthReloadCh)
	}
	preparedCommitted = true
	return nil
}

// assetAdmissionListsChanged reports a reload that changes skill or plugin
// allow/deny lists or the MCP denied list outside Secure Client, whose
// watcher keeps main's cycle (issue #1092).
func assetAdmissionListsChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil || newCfg.SecureClientIntegration() {
		return false
	}
	return !reflect.DeepEqual(oldCfg.AssetPolicy.Skill.Denied, newCfg.AssetPolicy.Skill.Denied) ||
		!reflect.DeepEqual(oldCfg.AssetPolicy.Plugin.Denied, newCfg.AssetPolicy.Plugin.Denied) ||
		!reflect.DeepEqual(oldCfg.AssetPolicy.MCP.Denied, newCfg.AssetPolicy.MCP.Denied) ||
		!reflect.DeepEqual(oldCfg.AssetPolicy.Skill.Allowed, newCfg.AssetPolicy.Skill.Allowed) ||
		!reflect.DeepEqual(oldCfg.AssetPolicy.Plugin.Allowed, newCfg.AssetPolicy.Plugin.Allowed)
}

// mcpUnscannedAdmissionChanged reports a reload that changes what admits an
// MCP server without a scan, asset_policy.mcp.allowed or admission:, outside
// Secure Client, whose watcher keeps the cycle of main (issue #1092).
func mcpUnscannedAdmissionChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil || newCfg.SecureClientIntegration() {
		return false
	}
	return !reflect.DeepEqual(oldCfg.AssetPolicy.MCP.Allowed, newCfg.AssetPolicy.MCP.Allowed) ||
		!reflect.DeepEqual(oldCfg.Admission, newCfg.Admission)
}

// inspectorNeedsRebuild reports whether any field on
// cfg.CiscoAIDefense has changed such that the AID inspector needs to
// be rebuilt. The inspector captures endpoint + timeout by value at
// construction (see NewCiscoDefenseClawInspectClient), so any change
// under this struct is a real signal — deep-equal is the right grain.
// Called from applyConfigReload after the env_config overlay so a
// late-arriving env_config.json reaches the running inspector without
// a full OTel teardown.
func inspectorNeedsRebuild(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	if !reflect.DeepEqual(oldCfg.CiscoAIDefense, newCfg.CiscoAIDefense) {
		return true
	}
	// A standalone deployment's AI Defense client also depends on the
	// enterprise block: whether it is enabled, which protected credential
	// holds its key, and the egress proxy it dials through.
	if !oldCfg.StandaloneEnterprise() && !newCfg.StandaloneEnterprise() {
		return false
	}
	return !reflect.DeepEqual(oldCfg.Enterprise.Inspection, newCfg.Enterprise.Inspection) ||
		!reflect.DeepEqual(oldCfg.Enterprise.Network, newCfg.Enterprise.Network)
}

// watchGenerationAssets points the config watcher at the policy assets of
// the live generation. Secure Client watches only its config and
// env_config.json, as before the configuration generation (issue #1092).
func (s *Sidecar) watchGenerationAssets() {
	if s.currentConfig().SecureClientIntegration() {
		return
	}
	s.configMgr.assetDirs = func() []string {
		if g := s.Generation(); g != nil {
			return g.assetDirs
		}
		return nil
	}
	s.configMgr.assetFiles = func() []string {
		if g := s.Generation(); g != nil {
			return g.assetFiles
		}
		return nil
	}
	s.configMgr.candidateAssets = func(cfg *config.Config) ([]string, []string) {
		return generationAssetDirs(cfg, &Generation{}), generationAssetFiles(cfg)
	}
}

// guardrailNeedsRestart reports a guardrail change that only a new gateway
// process applies: the proxy listener, the guardrail and connector
// enablement and the hook self-heal settings, and judge-body retention (its
// store opens at startup). Policy keys (levels, packs, rules, profiles,
// judge, mode, hook fail mode, HILT, trust level) reload through the
// generation: the hook guard reads the fail mode from the live config.
func guardrailNeedsRestart(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	oldG, newG := oldCfg.Guardrail, newCfg.Guardrail
	if oldCfg.SecureClientIntegration() || newCfg.SecureClientIntegration() {
		// Secure Client keeps the restart set it had before the configuration
		// generation (issue #1092): its hook decisions read the start-time
		// configuration, so the levels, the LLM, the connectors, the rule
		// pack and the judge restart with the listeners.
		return oldG.Host != newG.Host || oldG.Port != newG.Port || oldG.Enabled != newG.Enabled ||
			oldG.Connector != newG.Connector ||
			oldG.BlockAt != newG.BlockAt || oldG.AlertAt != newG.AlertAt ||
			oldG.RetainJudgeBodies != newG.RetainJudgeBodies ||
			oldG.IncludeHookEventContent != newG.IncludeHookEventContent ||
			!reflect.DeepEqual(oldCfg.LLM, newCfg.LLM) ||
			!reflect.DeepEqual(oldG.Connectors, newG.Connectors) ||
			!equalConfigPathForDiff(oldG.RulePackDir, newG.RulePackDir, runtime.GOOS) || oldG.HookSelfHeal != newG.HookSelfHeal ||
			oldG.HookSelfHealDebounceMs != newG.HookSelfHealDebounceMs ||
			!reflect.DeepEqual(oldG.Judge, newG.Judge)
	}
	return oldG.Host != newG.Host || oldG.Port != newG.Port || oldG.Enabled != newG.Enabled ||
		oldG.Connector != newG.Connector || oldG.ScannerMode != newG.ScannerMode ||
		oldG.RetainJudgeBodies != newG.RetainJudgeBodies ||
		oldG.HookSelfHeal != newG.HookSelfHeal ||
		oldG.HookSelfHealDebounceMs != newG.HookSelfHealDebounceMs
}

// connectorSetChanged reports a change to the set of connectors whose hooks
// are installed: a connector added, removed, enabled or disabled. Off Secure
// Client it applies in-process (guardrailRestartCh, spec section 4).
func connectorSetChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	return !reflect.DeepEqual(connectorHookSettings(oldCfg.Guardrail.Connectors), connectorHookSettings(newCfg.Guardrail.Connectors))
}

// hookPolicyNeedsSetup reports a runtime hook-policy change that no hook guard
// applies. With self-heal off, connector setup runs again so the generated
// hooks carry the new mode, HILT and fail-mode settings without a restart.
// The enterprise hook guardian owns managed hooks; Secure Client is unchanged.
func hookPolicyNeedsSetup(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil || !newCfg.Guardrail.Enabled ||
		managed.IsManagedEnterprise(newCfg.DeploymentMode) || newCfg.SecureClientIntegration() {
		return false
	}
	if runtime.GOOS == "darwin" && oldCfg.Connectors.Codex.NativeReviewTeamID != newCfg.Connectors.Codex.NativeReviewTeamID &&
		slices.Contains(newCfg.ActiveConnectors(), "codex") {
		// This changes the vendor registration itself, even with self-heal on.
		return true
	}
	if newCfg.Guardrail.HookSelfHeal {
		return false
	}
	for _, name := range newCfg.ActiveConnectors() {
		if hookRuntimePolicyChanged(oldCfg, newCfg, name) {
			return true
		}
	}
	return false
}

func hookRuntimePolicyChanged(oldCfg, newCfg *config.Config, name string) bool {
	oldTier, newTier := oldCfg.HookPolicyTierForConnector(name), newCfg.HookPolicyTierForConnector(name)
	return oldCfg.EffectiveHookFailModeForConnector(name) != newCfg.EffectiveHookFailModeForConnector(name) ||
		oldCfg.EffectiveHookOutageFailModeForConnectorAtTier(name, oldTier) != newCfg.EffectiveHookOutageFailModeForConnectorAtTier(name, newTier) ||
		oldTier != newTier ||
		oldCfg.EffectiveGuardrailModeForConnector(name) != newCfg.EffectiveGuardrailModeForConnector(name) ||
		oldCfg.SetupGuardrailModeForConnector(name) != newCfg.SetupGuardrailModeForConnector(name) ||
		(config.NormalizeConnectorName(name) == "hermes" && !slices.Equal(oldCfg.HermesProfileNames(), newCfg.HermesProfileNames())) ||
		oldCfg.EffectiveHILTForConnector(name).Enabled != newCfg.EffectiveHILTForConnector(name).Enabled
}

// connectorHookSettings keeps, per connector, only whether its hooks are
// installed (membership and enablement).
func connectorHookSettings(connectors map[string]config.PerConnectorGuardrailConfig) map[string]config.PerConnectorGuardrailConfig {
	out := make(map[string]config.PerConnectorGuardrailConfig, len(connectors))
	for name, pc := range connectors {
		// An unset enabled is enabled, so enabled: true is not a change.
		enabled := pc.Enabled == nil || *pc.Enabled
		out[name] = config.PerConnectorGuardrailConfig{Enabled: &enabled}
	}
	return out
}

func judgeNeedsRebuild(oldCfg, newCfg *config.Config, rulePackChanged bool, oldProviders, newProviders *generationProviders) bool {
	return rulePackChanged ||
		oldProviders.digest() != newProviders.digest() ||
		!reflect.DeepEqual(oldCfg.LLM, newCfg.LLM) ||
		!reflect.DeepEqual(oldCfg.LLMProviders, newCfg.LLMProviders) ||
		!reflect.DeepEqual(oldCfg.Guardrail.Judge, newCfg.Guardrail.Judge) ||
		!reflect.DeepEqual(oldCfg.DecisionModel, newCfg.DecisionModel)
}

func apiNeedsRestart(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	// Every openshell key but the listeners' is read per sandbox launch, so
	// none may bounce the API listener.
	return oldCfg.Gateway.APIPort != newCfg.Gateway.APIPort ||
		oldCfg.Gateway.APIBind != newCfg.Gateway.APIBind ||
		oldCfg.Guardrail.Host != newCfg.Guardrail.Host ||
		(!newCfg.SecureClientIntegration() && slices.Contains(oldCfg.ActiveConnectors(), "openclaw") != slices.Contains(newCfg.ActiveConnectors(), "openclaw")) ||
		openShellListenersChanged(oldCfg, newCfg)
}

// openShellListenersChanged reports whether the sandbox hook ingress or egress
// proxy listener must be rebound: the integration was switched on or off, or
// an enabled integration moved either port.
func openShellListenersChanged(oldCfg, newCfg *config.Config) bool {
	if !oldCfg.Sandbox.Enabled && !newCfg.Sandbox.Enabled {
		return false
	}
	return oldCfg.Sandbox.Enabled != newCfg.Sandbox.Enabled ||
		oldCfg.OpenShellIngressPort() != newCfg.OpenShellIngressPort() ||
		oldCfg.OpenShellEgressPort() != newCfg.OpenShellEgressPort()
}

// watcherNeedsRestart reports whether a reload must rebuild the install
// watcher. admission and asset_policy are not in the list: the watcher reads
// them from the published config on every decision (SetConfigSource), and a
// restart cancels the scans in flight, which fail closed. Every operator
// block/allow writes asset_policy, so restarting for it blocked clean assets
// whose scan was running (GAP-0315).
func watcherNeedsRestart(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	return !reflect.DeepEqual(oldCfg.Gateway.Watcher, newCfg.Gateway.Watcher) ||
		!reflect.DeepEqual(oldCfg.LLM, newCfg.LLM) ||
		!reflect.DeepEqual(oldCfg.Watch, newCfg.Watch) ||
		!reflect.DeepEqual(oldCfg.Scanners, newCfg.Scanners) ||
		oldCfg.Claw != newCfg.Claw ||
		(!newCfg.SecureClientIntegration() && oldCfg.QuarantineDir != newCfg.QuarantineDir)
}

func aiDiscoveryNeedsRestart(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	// application_protection acts on discovery reports, so the rebuilt
	// service's first report applies an edit at once. The scan record
	// folders a full scan reads are fixed when the service is built: the
	// sandboxes' one exists only while sandbox.enabled is on, which a
	// hot-reloaded `sandbox setup` turns on, so what a sandbox scan found
	// never reached the inventory until the gateway restarted (GAP-1962).
	return !reflect.DeepEqual(oldCfg.AIDiscovery, newCfg.AIDiscovery) ||
		inventory.SandboxScanDirForConfig(oldCfg) != inventory.SandboxScanDirForConfig(newCfg) ||
		inventory.UserScanDirForConfig(oldCfg) != inventory.UserScanDirForConfig(newCfg) ||
		!reflect.DeepEqual(oldCfg.ApplicationProtection, newCfg.ApplicationProtection) ||
		managed.IsManagedEnterprise(oldCfg.DeploymentMode) != managed.IsManagedEnterprise(newCfg.DeploymentMode) ||
		!slices.Equal(discoveryExcludeUsers(oldCfg), discoveryExcludeUsers(newCfg))
}

// discoveryExcludeUsers is the enterprise.enrollment.exclude_users list the
// standalone profile's AI Discovery scan leaves out. The scan reads it when
// it starts, so a hot apply that changes it rebuilds the scan: an excluded
// account otherwise kept the components the gateway could still see (a
// Copilot CLI package folder it may list) and sent their removal only after
// a restart (GAP-1024).
func discoveryExcludeUsers(cfg *config.Config) []string {
	if !cfg.StandaloneEnterprise() {
		return nil
	}
	return cfg.Enterprise.Enrollment.ExcludeUsers
}

func notifierChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	return !reflect.DeepEqual(oldCfg.Notifications, newCfg.Notifications)
}

func webhooksChanged(oldCfg, newCfg *config.Config) bool {
	if oldCfg == nil || newCfg == nil {
		return false
	}
	return !reflect.DeepEqual(oldCfg.Webhooks, newCfg.Webhooks) ||
		!reflect.DeepEqual(oldCfg.Observability, newCfg.Observability)
}

// waitForAPIProfilePublication keeps the proxy listener closed until the API
// worker has installed the initial profile set used by proxy requests.
func (s *Sidecar) waitForAPIProfilePublication(ctx context.Context) error {
	s.apiMu.RLock()
	ready := s.apiProfilesReady
	s.apiMu.RUnlock()
	if ready == nil {
		return nil
	}
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Sidecar) setAPIServer(api *APIServer) {
	if s == nil {
		return
	}
	// Lock order: observabilityV8Mu before apiMu. Runtime publication,
	// shutdown detach, and API construction therefore cannot pass each other.
	s.observabilityV8Mu.Lock()
	s.apiMu.Lock()
	previous := s.apiServer
	if previous != nil && previous != api {
		previous.SetHookRegistrationRepair(nil)
		previous.bindObservabilityV8Runtimes(nil, nil, nil, nil)
	}
	if api != nil {
		s.bindAPIServerObservabilityV8Locked(api)
		api.SetHookRegistrationRepair(s.ensureActiveHookRegistration)
		api.SetModelUsageQuerier(s.modelUsage().store)
		api.protectedFiles = s.protectedFiles
	}
	s.apiServer = api
	if api != nil && s.apiProfilesReady != nil {
		close(s.apiProfilesReady)
		s.apiProfilesReady = nil
	}
	s.apiMu.Unlock()
	s.observabilityV8Mu.Unlock()
}

func (s *Sidecar) registerHookConfigGuard(guard *HookConfigGuard) {
	if s == nil || guard == nil {
		return
	}
	s.bindHookRuntimePolicyResolver(guard)
	s.hookGuardsMu.Lock()
	if s.hookGuards == nil {
		s.hookGuards = make(map[*HookConfigGuard]struct{})
	}
	s.hookGuards[guard] = struct{}{}
	s.signalHookGuardsChangedLocked()
	s.hookGuardsMu.Unlock()
	guard.SetDeactivationNotifier(s.unregisterHookConfigGuard)
}

func (s *Sidecar) bindHookRuntimePolicyResolver(guard *HookConfigGuard) {
	if s == nil || guard == nil {
		return
	}
	guard.SetRuntimePolicyResolver(func(connectorName string) (hookRuntimePolicy, func(), bool) {
		s.hookPolicyMu.RLock()
		cfg := s.currentConfig()
		if cfg == nil {
			s.hookPolicyMu.RUnlock()
			return hookRuntimePolicy{}, nil, false
		}
		tier := cfg.HookPolicyTierForConnector(connectorName)
		return hookRuntimePolicy{
			hookFailMode: cfg.EffectiveHookOutageFailModeForConnectorAtTier(connectorName, tier),
			policyTier:   tier,
			// The mode Setup renders with (for Hermes, the strictest named-profile
			// mode), so a guard check compares like with like.
			guardrailMode: cfg.SetupGuardrailModeForConnector(connectorName),
			hiltEnabled:   cfg.EffectiveHILTForConnector(connectorName).Enabled,
			// As connectorSetupOptsChecked renders it (rel-1-0-10:GAP-1664).
			routeOnly: func(apiAddr string) *connector.RouteOnlySetup {
				return gatedRouteOnly(cfg, routeOnlySetupFor(cfg, connectorName, apiAddr))
			},
		}, sync.OnceFunc(s.hookPolicyMu.RUnlock), true
	})
}

// refreshHookGuardPolicies re-renders hook-only connectors when the published
// runtime policy changes. The saved fail mode can change without changing
// the effective one, so it, the guardrail mode and HILT are compared too.
// It runs off the reload path: Setup rewrites agent config files.
func (s *Sidecar) refreshHookGuardPolicies(oldCfg, newCfg *config.Config) {
	if s == nil || oldCfg == nil || newCfg == nil || !newCfg.Guardrail.Enabled || !newCfg.Guardrail.HookSelfHeal ||
		managed.IsManagedEnterprise(newCfg.DeploymentMode) || newCfg.SecureClientIntegration() {
		return
	}
	s.hookGuardsMu.RLock()
	guards := make([]*HookConfigGuard, 0, len(s.hookGuards))
	for guard := range s.hookGuards {
		guards = append(guards, guard)
	}
	s.hookGuardsMu.RUnlock()
	for _, guard := range guards {
		conn := guard.activeConnector()
		// A per-user hook's outage mode follows its policy tier
		// (config.HookOutageFailMode): a rule-pack change alone changes it.
		if conn == nil || proxyShouldBindForConnector(conn, &newCfg.Guardrail) ||
			!hookRuntimePolicyChanged(oldCfg, newCfg, conn.Name()) {
			continue
		}
		go func() {
			if err := guard.RefreshPolicy(context.Background()); err != nil {
				fmt.Fprintf(os.Stderr, "[hook-guard] hook policy refresh for %s: %v\n", conn.Name(), err)
			}
		}()
	}
}

func (s *Sidecar) unregisterHookConfigGuard(guard *HookConfigGuard) {
	if s == nil || guard == nil {
		return
	}
	s.hookGuardsMu.Lock()
	delete(s.hookGuards, guard)
	s.signalHookGuardsChangedLocked()
	s.hookGuardsMu.Unlock()
}

func (s *Sidecar) signalHookGuardsChangedLocked() {
	if s.hookGuardsChanged != nil {
		close(s.hookGuardsChanged)
	}
	s.hookGuardsChanged = make(chan struct{})
}

const hookRegistrationOwnerWaitTimeout = 10 * time.Second

func (s *Sidecar) ensureActiveHookRegistration(ctx context.Context, connectorName string) error {
	if s == nil {
		return errors.New("hook registration repair owner is unavailable")
	}
	cfg := s.currentConfig()
	if cfg == nil {
		return errors.New("hook registration repair owner is unavailable")
	}
	// Respect intentional lifecycle ownership boundaries. A disabled guardrail
	// or self-heal setting must not be turned back into a writer by cached hook
	// traffic, and managed-enterprise hook files belong exclusively to the
	// privileged guardian.
	if !cfg.Guardrail.Enabled || !cfg.Guardrail.HookSelfHeal || managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return nil
	}
	name := strings.ToLower(strings.TrimSpace(connectorName))
	if name != "codex" {
		return fmt.Errorf("hook registration repair is unsupported for connector %q", name)
	}
	if !cfg.EffectiveGuardrailEnabledForConnector(name) {
		return nil
	}
	dataDir := cfg.DataDir
	configured := false
	for _, active := range cfg.ActiveConnectors() {
		if strings.EqualFold(strings.TrimSpace(active), name) {
			configured = true
			break
		}
	}
	if !configured {
		return fmt.Errorf("no configured hook registration owner exists for connector %s", name)
	}
	if connector.ConnectorExplicitlyInactive(dataDir, name) {
		return fmt.Errorf("connector %s is explicitly inactive", name)
	}

	waitCtx := ctx
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	waitCtx, cancel := context.WithTimeout(waitCtx, hookRegistrationOwnerWaitTimeout)
	defer cancel()
	for {
		s.hookGuardsMu.Lock()
		if s.hookGuardsChanged == nil {
			s.hookGuardsChanged = make(chan struct{})
		}
		changed := s.hookGuardsChanged
		guards := make([]*HookConfigGuard, 0, len(s.hookGuards))
		for guard := range s.hookGuards {
			guards = append(guards, guard)
		}
		s.hookGuardsMu.Unlock()

		var owner *HookConfigGuard
		for _, guard := range guards {
			if guard.MatchesActiveConnector(name, dataDir) {
				if owner != nil {
					return fmt.Errorf("multiple active hook registration guards claim connector %s in the configured data home", name)
				}
				owner = guard
			}
		}
		if owner != nil {
			return owner.EnsurePresent(ctx, name, dataDir, "authenticated SessionStart")
		}
		if connector.ConnectorExplicitlyInactive(dataDir, name) {
			return fmt.Errorf("connector %s is explicitly inactive", name)
		}
		select {
		case <-changed:
			continue
		case <-waitCtx.Done():
			return fmt.Errorf("no active hook registration guard owns connector %s in the configured data home: %w", name, waitCtx.Err())
		}
	}
}

// errEnvConfigRejected is the inspection-availability reason while the AVC
// env_config.json overlay is present but rejected.
var errEnvConfigRejected = errors.New("env_config_rejected: managed inspection is off until env_config.json is trusted and readable")

// pickInspector selects the AID inspector implementation based on
// deployment_mode. Returns a non-nil Inspector interface only when the
// concrete constructor produced a non-nil value; the returned
// interface's nil-status is the sole signal the caller should trust.
//
// Managed-mode fail-closed behavior: when deployment_mode =
// managed_enterprise but ensureCMIDProvider errors (unsupported OS,
// no managed cloud auth provider registered, agent unavailable), this
// returns nil AND logs an ERROR — remote inspection is disabled
// entirely rather than silently falling back to API-key auth.
func (s *Sidecar) pickInspector(ctx context.Context) Inspector {
	cfg := s.currentConfig()
	if cfg.StandaloneEnterprise() {
		return s.newStandaloneInspector(ctx, cfg)
	}
	if cfg.ManagedAIDOnly() {
		// Re-check cloudreg.Registered() on every hot-reload (T5.3).
		// Factory registration is set once at init() time and does not
		// change during runtime, but a config reload that switches
		// deployment_mode from opensource to managed_enterprise on an
		// OSS build should surface a distinct "no factory registered"
		// state via /health instead of falling into the generic
		// "provider unavailable" path that ensureCMIDProvider would
		// otherwise take.
		if s.configMgr.EnvConfigRejected() {
			// Fail closed on the endpoint: the region overlay was rejected,
			// so the config.yaml endpoint must not receive managed traffic.
			s.setInspectionAvailability(errEnvConfigRejected)
			return nil
		}
		if !cloudreg.Registered() {
			s.setInspectionAvailability(cloudreg.ErrNoProviderRegistered)
			EmitCiscoError(ctx, gatewaylog.ErrCodeUpstreamError,
				"managed_enterprise + managed-cloud support absent: "+cloudreg.ErrNoProviderRegistered.Error())
			return nil
		}
		return s.newManagedInspector(ctx, "remote inspection disabled")
	}
	// Opensource path — unchanged from before the picker was added.
	if c := NewCiscoInspectClient(&cfg.CiscoAIDefense, filepath.Join(cfg.DataDir, ".env")); c != nil {
		metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
		c.bindObservabilityV8(metricRuntime)
		return c
	}
	return nil
}

// Managed inspector rebuild backoff after a failed build.
const (
	managedInspectorRetryInitial = 5 * time.Second
	managedInspectorRetryMax     = 2 * time.Minute
)

func nextManagedInspectorRetry(delay time.Duration) time.Duration {
	delay *= 2
	if delay > managedInspectorRetryMax {
		return managedInspectorRetryMax
	}
	return delay
}

// retryManagedInspector rebuilds the managed inspector with backoff until it
// succeeds or ctx ends, then binds it to api. While it is missing, the hook
// lane follows its configured fail mode and /health reports inspection as
// unavailable (setInspectionAvailability, called by every build attempt).
func (s *Sidecar) retryManagedInspector(ctx context.Context, api *APIServer) {
	managed.EmitResilienceEvent(managed.MarkerDegraded, map[string]string{
		"subsystem": "managed-inspector",
		"reason":    "managed cloud auth provider unavailable; retrying",
	})
	delay := managedInspectorRetryInitial
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if cfg := s.currentConfig(); cfg == nil || !cfg.ManagedAIDOnly() {
			return
		}
		if inspector := s.pickInspector(ctx); inspector != nil {
			api.SetCiscoInspector(inspector)
			fmt.Fprintf(os.Stderr, "[managed-cloud] managed inspector rebuilt after an earlier failure\n")
			return
		}
		delay = nextManagedInspectorRetry(delay)
	}
}

// cmidLibraryName is the Cloud Management identity library the platform's
// CMID provider loads, for operator-facing diagnostics.
func cmidLibraryName() string {
	switch runtime.GOOS {
	case "windows":
		return "cmidapi.dll"
	case "darwin":
		return "libcmidapi.dylib"
	default:
		return "the Cloud Management identity library"
	}
}

// newManagedInspector constructs the managed_enterprise Inspector:
// ensure the cloud auth provider is available, then build a
// CiscoDefenseClawInspectClient and wire telemetry. Returns nil (and
// logs a Cisco error using siteLabel) when the provider or client
// can't be constructed — callers rely on that nil to take the
// fail-closed path (see pickInspector's caller contract at
// [Sidecar.pickInspector] and the proxy-swap block in runGuardrail).
// Both call sites always read a fresh cfg snapshot, so this helper does
// too.
func (s *Sidecar) newManagedInspector(ctx context.Context, siteLabel string) Inspector {
	cfg := s.currentConfig()
	metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
	prov, err := s.ensureCMIDProvider(ctx)
	// Hard-failure gate: only bail when we truly have no provider to
	// hand to the inspector. A non-nil provider with err != nil means
	// the underlying library is currently unloadable (e.g. AVC hasn't
	// dropped libcmidapi.dylib yet) but the inspector should still be
	// constructed — every Inspect() call re-attempts Token()/Refresh(),
	// and the CMID module retries dlopen internally on each attempt,
	// so the lane self-heals once the library becomes loadable
	// without a daemon restart.
	if prov == nil {
		detail := "managed cloud auth provider unavailable"
		if err != nil {
			detail = err.Error()
		}
		EmitCiscoError(ctx, gatewaylog.ErrCodeUpstreamError,
			"managed_enterprise + managed cloud auth unavailable — "+siteLabel+": "+detail)
		recordCiscoInspectV8(ctx, metricRuntime, -1, observability.OutcomeFailed, gatewaylog.ErrCodeUpstreamError)
		return nil
	}
	if err != nil {
		// Provider exists but its first Refresh failed. Log once at
		// construction so operators tailing gateway.err.log see the
		// starting state; per-inspect warnings from
		// CiscoDefenseClawInspectClient.Inspect() will follow if the
		// condition persists.
		fmt.Fprintf(os.Stderr,
			"[managed-cloud] CMID provider constructed but not yet ready (%s): %v — "+
				"inspector will retry per-inspect; enforcement is fail-open until "+
				"%s becomes loadable\n",
			siteLabel, err, cmidLibraryName())
	}
	m := NewCiscoDefenseClawInspectClient(&cfg.CiscoAIDefense, prov)
	if m == nil {
		EmitCiscoError(ctx, gatewaylog.ErrCodeInvalidResponse,
			"managed_enterprise inspector unavailable — "+siteLabel)
		recordCiscoInspectV8(ctx, metricRuntime, -1, observability.OutcomeFailed, gatewaylog.ErrCodeInvalidResponse)
		return nil
	}
	m.bindObservabilityV8(metricRuntime)
	// Wire per-request availability into /health and the endpoint health
	// report so a dropped CMID auth after construction is visible without
	// a reload, and a working lane reads as observed rather than unknown.
	// The client fires this on every Inspect() call: failures publish the
	// error, successes publish nil so a self-healing lane clears the flag.
	// The observer is epoch-bound, so a replaced client cannot overwrite
	// its successor's state.
	m.bindAvailabilityObserver(s.inspectionAvailabilityObserver())
	return m
}

// cmidBuildLogCooldown throttles the "CMID provider build failed"
// stderr line emitted by logCMIDBuildError. Without a cooldown, every
// call to ensureCMIDProvider that hit a hard failure (e.g. the trust
// check on an untrusted lib path, or cloudreg factory not registered)
// would repeat the same line on every inspect — thousands per hour
// on a busy box. The first failure after each cooldown window is
// emitted; the rest are suppressed until the window elapses OR the
// stage changes (a different failure reason immediately re-arms so
// operators see the new signal without waiting out the cooldown).
const cmidBuildLogCooldown = 30 * time.Second

// cmidProviderTokenCacheTTL is the in-memory cache window applied to
// the singleton cloudreg.Provider returned from ensureCMIDProvider.
// The underlying provider makes a fresh IPC round-trip on every
// Token() call (Windows named-pipe RPC, macOS private CMID daemon);
// bearer tokens themselves live minutes to hours. Caching for 60s
// cuts the IPC rate an order of magnitude on hot hook-decision paths
// without holding a token past any realistic expiry. On a 401 the
// consumer calls Invalidate(), which drops the cache immediately —
// the TTL is a "reduce redundant refetches" bound, not a "risk
// expiring tokens" bound.
const cmidProviderTokenCacheTTL = 60 * time.Second

// logCMIDBuildError emits a rate-limited operator-visible stderr line
// describing why a CMID provider build or Refresh failed. Called from
// every error branch in buildCMIDProvider and from the cached-Refresh-
// failed branch of ensureCMIDProvider, so no failure mode is silent.
//
// stage is a short label naming which construction step tripped
// ("path-trust", "cloudreg-new", "refresh-at-boot", "refresh-cached")
// so operators reading the log can tell a fresh construction failure
// apart from a live provider whose Refresh started failing after
// working for a while.
//
// Caller must hold s.cmidProviderMu. cmidBuildLastLog and
// cmidBuildLastKind live inside that lock's scope, so no additional
// synchronisation is needed.
func (s *Sidecar) logCMIDBuildError(stage string, err error) {
	if err == nil {
		return
	}
	// A library the code-signing policy refuses is a host prerequisite, logged
	// once per streak with its remedy.
	managed.ReportCMIDLibraryLoadError(err)
	now := time.Now()
	if stage == s.cmidBuildLastKind && now.Sub(s.cmidBuildLastLog) < cmidBuildLogCooldown {
		return
	}
	s.cmidBuildLastLog = now
	s.cmidBuildLastKind = stage
	fmt.Fprintf(os.Stderr,
		"[managed-cloud] CMID provider build failed at %s: %v\n",
		stage, err)
}

// logCMIDBuildLane emits a one-line informational record naming the
// credential lane a successful CMID provider build resolved to
// ("broker" or "native"). Operators who set both CloudAuth.LibPath and
// broker environment variables can tell which lane actually served a
// token; logCMIDBuildError only fires on failure, so without this line
// success is indistinguishable across lanes.
func (s *Sidecar) logCMIDBuildLane(lane string) {
	managed.ReportCMIDLibraryLoadError(nil)
	fmt.Fprintf(os.Stderr,
		"[managed-cloud] CMID provider using %s credential lane\n",
		lane)
}

// ensureCMIDProvider lazily constructs the managed cloud auth provider
// on first use and caches it for the sidecar's lifetime.
// Managed_enterprise only. Returns an error when the underlying
// provider cannot be constructed (unsupported OS, no provider
// registered, agent unavailable after the retry ladder). The error is
// surfaced so the caller can take the fail-closed path.
//
// Callers today are (a) newManagedInspector at inspector construction
// and (b) the managedaid ProviderResolver bound in
// sidecar_observability_v8_bootstrap.go, which invokes this helper on
// every managedaid.Adapter.Deliver batch. Because (b) is per-batch —
// and, indirectly through the inspect lane's own re-entries, close to
// per-hook-decision — this helper must be cheap on the cached path.
// Historically it called Refresh() on every cached invocation to
// probe availability; that turned into a fresh CMID-broker IPC
// round-trip per Deliver on both macOS and Windows, defeating the
// whole point of the process-wide bearer-token cache.
//
// New behavior: the cached path is a plain pointer return. Availability
// is signaled through two orthogonal, already-wired channels:
//   - the CiscoDefenseClawInspectClient availability observer fires on
//     every Token() outcome (wired in newManagedInspector via
//     bindAvailabilityObserver), so a broker outage flips the health
//     signal within one hook decision;
//   - managedaid delivery outcomes bubble transport / auth failures
//     back through the dispatcher's classifyStatus / classifyTransport
//     path, which the destination health surface already inspects.
//
// Config reload / boot still Refresh via buildCMIDProvider on the
// first-construction branch below, so the boot-time availability
// signal is unchanged.
//
// The returned provider is wrapped with cloudreg.WithTokenCache so
// consumers that call Token() at a high cadence (inspect lane per
// hook, managedaid per batch) reuse the last-issued bearer token
// until either the TTL expires or a 401 → Invalidate() clears it.
func (s *Sidecar) ensureCMIDProvider(ctx context.Context) (cloudreg.Provider, error) {
	s.cmidProviderMu.Lock()
	defer s.cmidProviderMu.Unlock()
	if s.cmidProviderInst != nil {
		return s.cmidProviderInst, nil
	}
	prov, buildErr := s.buildCMIDProvider(ctx)
	if prov != nil && buildErr != nil {
		// The provider exists but its first token refresh failed, typically
		// because Secure Client's CMID is not ready while the machine boots.
		// That says nothing yet about inspection: leave it unknown, not
		// unavailable, so a device that inspects nothing after boot does not
		// report inspection unavailable until its next prompt. The first
		// inspection, or a token failure, records the real state.
		s.setInspectionAvailability(nil)
	} else {
		s.setInspectionAvailability(buildErr)
	}
	// buildCMIDProvider returns (nil, err) only on hard failures
	// (unregistered factory, untrusted path). A transient Refresh
	// error returns (prov, err) — cache the provider so subsequent
	// Token() calls can retry dlopen from the CMID module's own
	// acquire loop, and the inspection lane self-heals once the
	// library is loadable.
	if prov == nil {
		return nil, buildErr
	}
	// Wrap once with the token cache before storing on the sidecar so
	// every consumer that reaches for this provider observes the same
	// cached bearer-token state. See cloudreg.WithTokenCache for the
	// caching contract — notably that Invalidate() (called from the
	// 401-retry path in doInspectHTTP and from managedaid.remint)
	// drops the cache immediately, so a stale-token retry loop cannot
	// form.
	// The AI Defense 2.0 AVC agent IDs read the device ID from the tokens
	// this provider returns (avc_agent_id.go); a no-op off that gate.
	s.cmidProviderInst = withAvcAgentTokens(cloudreg.WithTokenCache(prov, cmidProviderTokenCacheTTL))
	return s.cmidProviderInst, buildErr
}

func (s *Sidecar) buildCMIDProvider(ctx context.Context) (cloudreg.Provider, error) {
	brokerConfig, brokerConfigured, brokerConfigErr := cmidbroker.ConfigFromEnvironment(os.Getenv)
	if brokerConfigErr != nil {
		wrapped := fmt.Errorf("managed cloud broker configuration rejected: %w", brokerConfigErr)
		s.logCMIDBuildError("broker-config", wrapped)
		return nil, wrapped
	}
	if brokerConfigured {
		provider, err := cmidbroker.NewClientProvider(brokerConfig)
		if err != nil {
			wrapped := fmt.Errorf("managed cloud broker unavailable: %w", err)
			s.logCMIDBuildError("broker-client", wrapped)
			return nil, wrapped
		}
		if err := provider.Refresh(ctx); err != nil {
			s.logCMIDBuildError("broker-refresh-at-boot", err)
			return provider, err
		}
		s.logCMIDBuildLane("broker")
		return provider, nil
	}

	libPath := strings.TrimSpace(s.currentConfig().CloudAuth.LibPath)
	if libPath == "" {
		// Secure Client nests the identity library under version
		// directories that move on its own upgrade schedule, so it
		// cannot be pinned at install time. Finding nothing leaves the
		// provider its own default.
		libPath = managed.DiscoverCMIDLibrary()
	}
	if libPath != "" {
		// This is the one config value that ends in native code running
		// inside the gateway's service account, so it faces the same path
		// trust the deployment demands of every other artifact: an
		// administrator-owned library, on an administrator-owned path. An
		// empty value leaves the provider to find its own library. On
		// Windows a permission finding on the library is logged (an
		// untrusted writer as a boundary finding) and the library still
		// loads, the same as in the CMID broker; structure stays fatal.
		if err := managed.ValidateExecutableFilePath(libPath, "managed cloud auth library"); err != nil {
			wrapped := fmt.Errorf("refusing untrusted managed cloud auth library: %w", err)
			s.logCMIDBuildError("path-trust", wrapped)
			return nil, wrapped
		}
	}
	prov, err := cloudreg.New(cloudreg.Config{LibPath: libPath})
	if err != nil {
		// Hard failure: no factory registered (OSS build) or unsupported
		// OS. Nothing to retry — return nil so caller fails closed.
		s.logCMIDBuildError("cloudreg-new", err)
		return nil, err
	}
	// Warm-up Refresh. Failure here is NOT fatal: on a fresh box, AVC
	// may not have placed libcmidapi.dylib yet, and dlopen returns
	// "not available". We still return the provider so the caller
	// (ensureCMIDProvider) can cache it — every subsequent Token()
	// call retries dlopen internally (see internal/managed/cmid/
	// cmid_impl.go acquire()), so the inspection lane self-heals the
	// moment the library becomes loadable. Previously we discarded
	// the provider on Refresh error, which caused newManagedInspector
	// to return a nil Inspector for the entire process lifetime and
	// silently converted every hook into fail-open on installs where
	// the CMID library arrived post-boot.
	//
	// The returned error is still surfaced so ensureCMIDProvider can
	// record the current availability state on /health; only the
	// provider-vs-nil signal changes.
	if err := prov.Refresh(ctx); err != nil {
		s.logCMIDBuildError("refresh-at-boot", err)
		return prov, err
	}
	s.logCMIDBuildLane("native")
	return prov, nil
}

// setInspectionAvailability records whether managed inspection can reach
// a credential provider. A failure here is what makes pickInspector
// return nil, so /health reports it alongside enforcement mode.
func (s *Sidecar) setInspectionAvailability(err error) {
	s.inspectionMu.Lock()
	defer s.inspectionMu.Unlock()
	s.inspectionEpoch++
	s.recordInspectionAvailabilityLocked(err)
	s.inspectionObserved = err != nil
}

func (s *Sidecar) recordInspectionAvailabilityLocked(err error) {
	s.inspectionAvailable = err == nil
	if err != nil {
		s.inspectionDetail = err.Error()
		return
	}
	s.inspectionDetail = ""
}

// inspectionAvailabilityObserver returns a callback for an inspector's
// per-request outcomes. It publishes them until the next
// setInspectionAvailability, which every inspector rebuild makes, so a late
// reply from a replaced client cannot overwrite its successor's state.
func (s *Sidecar) inspectionAvailabilityObserver() func(error) {
	s.inspectionMu.RLock()
	epoch := s.inspectionEpoch
	s.inspectionMu.RUnlock()
	return func(err error) {
		s.inspectionMu.Lock()
		defer s.inspectionMu.Unlock()
		if s.inspectionEpoch != epoch {
			return
		}
		s.recordInspectionAvailabilityLocked(err)
		s.inspectionObserved = true
	}
}

// inspectionSnapshot reads availability, its error detail and whether a
// managed-inspection outcome has been observed since the inspector was last
// rebuilt, under one lock.
func (s *Sidecar) inspectionSnapshot() (available bool, detail string, verified bool) {
	s.inspectionMu.RLock()
	defer s.inspectionMu.RUnlock()
	return s.inspectionAvailable, s.inspectionDetail, s.inspectionObserved
}

// inspectionAvailability reports the last managed-inspection outcome.
// False until a provider has been built at least once, which is why the
// managed guardrail probes at startup.
func (s *Sidecar) inspectionAvailability() (bool, string) {
	s.inspectionMu.RLock()
	defer s.inspectionMu.RUnlock()
	return s.inspectionAvailable, s.inspectionDetail
}

// addStandaloneAIDefenseHealth publishes the optional Cisco AI Defense
// client of a standalone deployment on a guardrail health detail. The local
// engine keeps deciding when that client cannot be built (missing, untrusted
// or empty credential, rejected egress proxy) or when its requests fail
// (rejected key, unreachable endpoint or proxy), so inspection_available
// stays true there; these keys are what show the administrator that the
// cloud augmentation they enabled is not running. Other profiles are
// untouched.
func (s *Sidecar) addStandaloneAIDefenseHealth(detail map[string]interface{}) {
	cfg := s.currentConfig()
	if detail == nil || !cfg.StandaloneEnterprise() || !cfg.Enterprise.Inspection.AIDefense.Enabled {
		return
	}
	available, reason := s.inspectionAvailability()
	detail["ai_defense_available"] = available
	if available {
		// Building the client does not contact AI Defense, so a rejected
		// key only shows after the first inspection: until then the
		// credential is unproven and the posture reports "unknown".
		s.inspectionMu.RLock()
		detail["ai_defense_verified"] = s.inspectionObserved
		s.inspectionMu.RUnlock()
		return
	}
	if reason == "" {
		reason = "client not initialized"
	}
	detail["ai_defense_error"] = "ai_defense: " + reason
}

func (s *Sidecar) apiSnapshot() *APIServer {
	s.apiMu.RLock()
	defer s.apiMu.RUnlock()
	return s.apiServer
}

func (s *Sidecar) setGuardrailProxy(proxy *GuardrailProxy) {
	if s == nil {
		return
	}
	// Lock order: observabilityV8Mu before proxyMu and the proxy runtime lock.
	s.observabilityV8Mu.Lock()
	s.proxyMu.Lock()
	previous := s.guardrailProxy
	if previous != nil && previous != proxy {
		previous.bindObservabilityV8TraceMode(nil, true)
	}
	if proxy != nil {
		s.bindGuardrailProxyLocked(proxy)
	}
	s.guardrailProxy = proxy
	s.proxyMu.Unlock()
	s.observabilityV8Mu.Unlock()
}

// bindGuardrailProxyLocked wires proxy to this sidecar: its observability
// lifecycle, the configuration generation every request pins (rules, local
// patterns, guardrail profiles, the policy stamp of its records) and the
// kernel peer. The caller holds observabilityV8Mu. The sidecar's own proxy
// and the one a Substrate gateway keeps for actors (substrateLLMProxy) are
// wired alike: the actor proxy had none of it, so an actor's model calls were
// inspected without the published generation and its records (GAP-0487).
func (s *Sidecar) bindGuardrailProxyLocked(proxy *GuardrailProxy) {
	lifecycle := s.observabilityV8Lifecycle
	if s.observabilityV8ConsumersDetached {
		lifecycle = nil
	}
	proxy.bindObservabilityV8TraceMode(lifecycle, true)
	proxy.generationSource = s.Generation
	proxy.kernelPeer = s.proxyKernelPeer
}

// setEventRouter is construction-time wiring. Keeping the lifecycle binding in
// this seam makes runtime-first and router-first assembly equivalent.
func (s *Sidecar) setEventRouter(router *EventRouter) {
	if s == nil {
		return
	}
	// Lock order: observabilityV8Mu before the router lifecycle lock.
	s.observabilityV8Mu.Lock()
	previous := s.router
	if previous != nil && previous != router {
		previous.bindObservabilityV8Capabilities(nil, nil)
	}
	if router != nil {
		emitter := s.observabilityV8
		lifecycle := s.observabilityV8Lifecycle
		if s.observabilityV8ConsumersDetached {
			emitter = nil
			lifecycle = nil
		}
		router.bindObservabilityV8Capabilities(emitter, lifecycle)
		router.generationSource = s.Generation
		router.runtimeLifecycleSource = s.aiRuntimeSnapshot
		// Operator tool and MCP blocks come from the live config.
		if router.policy != nil {
			router.policy = router.policy.WithConfig(s.currentConfig)
		}
	}
	s.router = router
	s.observabilityV8Mu.Unlock()
}

func (s *Sidecar) proxySnapshot() *GuardrailProxy {
	s.proxyMu.RLock()
	defer s.proxyMu.RUnlock()
	return s.guardrailProxy
}

// runGatewayLoop connects to the gateway and reconnects on disconnect,
// running until ctx is cancelled.
//
// Standalone short-circuit: when the active connector + host pair
// indicates no OpenClaw fleet is configured (hook-only connector,
// codex/claudecode + loopback gateway.host, unknown connector, or an
// openclaw connector implied only by claw.mode on a machine without
// OpenClaw, reported as "OpenClaw is not installed"), we publish
// StateDisabled with an explanatory hint and park until config enables
// fleet integration or ctx is cancelled instead of looping ConnectWithRetry. This mirrors the
// observability-only branch in runGuardrail (sidecar.go::1283-1294)
// and closes the historical "Gateway: RECONNECTING forever" symptom
// on hook-only dev boxes where nothing is listening on
// 127.0.0.1:18789. Operators who actually want fleet integration
// either pick connector=openclaw/zeptoclaw, point codex/claudecode at
// a real upstream, or set gateway.fleet_mode=enabled — those cases fall
// through to the dial loop below.
func (s *Sidecar) runGatewayLoop(ctx context.Context) error {
	// Keep the boot-versus-reconnect distinction across fleet disable/enable.
	firstConnect := true
	for {
		for !gatewayShouldConnectForConfiguredConnector(s.currentConfig()) {
			connName := configuredConnectorName(s.currentConfig())
			details := map[string]interface{}{
				"summary": "no OpenClaw fleet configured (standalone mode)",
				"host":    s.currentConfig().Gateway.Host,
				"port":    s.currentConfig().Gateway.Port,
				"hint":    "telemetry continues via hooks + local audit; point gateway.host at a real OpenClaw upstream and restart to enable fleet integration",
			}
			// The fleet uplink is a single process-global WebSocket dial
			// (gateway.host:port / gateway.fleet_mode) — NOT a per-connector
			// setting. Every active connector runs hook-only against its own
			// native upstream and shares this one uplink decision, so we state
			// the global scope by count for EVERY install — one connector or N
			// — rather than naming an arbitrary connector when there is exactly
			// one. The wording is identical regardless of count so operators
			// never see a "single vs multi" distinction. The authoritative
			// per-connector roster is the status command's "Agents" section, so
			// we deliberately do NOT re-enumerate connector names here.
			details["scope"] = fmt.Sprintf("process-global — fleet uplink is shared across all %d connectors, not per-connector (see Agents)", len(s.currentConfig().ActiveConnectors()))
			why := "no OpenClaw fleet to dial"
			if s.currentConfig().StandaloneEnterprise() {
				details["summary"] = "no OpenClaw fleet (managed standalone deployment)"
				details["hint"] = "hooks and the local audit continue; a managed standalone gateway dials a fleet only with gateway.fleet_mode: enabled and a gateway.host on another machine"
				connName = "managed standalone"
			} else if openClawImpliedButNotInstalled(s.currentConfig()) {
				details["summary"] = fleetOffSummaryOpenClawNotInstalled
				details["hint"] = fleetOffHintOpenClawNotInstalled
				details["reason"] = fleetOffReasonOpenClawNotInstalled
				why = "OpenClaw is not installed (claw.mode defaults to openclaw, no openclaw.json or openclaw binary found)"
			} else if connName == "openclaw" && openClawNotInstalledLocally(s.currentConfig()) {
				details["summary"] = "OpenClaw is not installed (standalone mode)"
				details["hint"] = "hooks and the local audit continue; after installing OpenClaw, run 'defenseclaw setup openclaw' to connect to its gateway"
			}
			s.health.SetGateway(StateDisabled, "", details)
			fmt.Fprintf(os.Stderr,
				"[sidecar] gateway client disabled: connector=%q gateway.host=%q gateway.fleet_mode=%q — %s. Hooks + local audit continue normally.\n",
				connName, s.currentConfig().Gateway.Host, s.currentConfig().Gateway.FleetMode, why)
			select {
			case <-ctx.Done():
				s.health.SetGateway(StateStopped, "", nil)
				return nil
			case <-s.fleetReloadCh:
				continue
			}
		}
		// Initial connect is the process-boot path, not a reconnect. Only
		// subsequent successful connects should increment the reconnection
		// counter so `defenseclaw.watcher.restarts` reflects true recoveries
		// (transient WS drops, upstream gateway restarts) and not boot churn.
		s.health.SetGateway(StateReconnecting, "", nil)
		fmt.Fprintf(os.Stderr, "[sidecar] connecting to %s:%d ...\n", s.currentConfig().Gateway.Host, s.currentConfig().Gateway.Port)

		// A reload can disable the fleet while ConnectWithRetry is in its
		// backoff loop. Cancel that attempt promptly and recheck the live
		// configuration before recording a connection or trying again.
		connectCtx, cancelConnect := context.WithCancel(ctx)
		connectDone := make(chan struct{})
		watcherDone := make(chan struct{})
		go func() {
			defer close(watcherDone)
			select {
			case <-s.fleetReloadCh:
				cancelConnect()
			case <-connectDone:
			case <-ctx.Done():
				cancelConnect()
			}
		}()
		s.client.OnConnectError = s.publishGatewayConnectError
		err := s.client.ConnectWithRetry(connectCtx)
		close(connectDone)
		<-watcherDone
		cancelConnect()
		if ctx.Err() != nil {
			s.health.SetGateway(StateStopped, "", nil)
			return nil
		}
		if !gatewayShouldConnectForConfiguredConnector(s.currentConfig()) {
			if err == nil {
				select {
				case <-s.client.disconnectForReload():
				case <-ctx.Done():
					return nil
				}
			}
			continue
		}
		if err != nil {
			s.health.SetGateway(StateError, err.Error(), nil)
			fmt.Fprintf(os.Stderr, "[sidecar] connect failed: %v (will keep retrying)\n", err)
			continue
		}

		// Capture boot-versus-reconnect before clearing firstConnect. Reconnects
		// emit both the canonical v8 restart metric and the managed service-state
		// notification; initial boot emits neither.
		reconnected := !firstConnect
		if reconnected {
			metricRuntime, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
			_ = recordWatcherRestartV8(ctx, metricRuntime)
		}
		firstConnect = false

		hello := s.client.Hello()
		s.logHello(hello)
		// The audit action below is the single generated-v8 ownership boundary;
		// its configured destinations receive the same occurrence independently.
		if err := s.logger.LogAction(string(audit.ActionSidecarConnected), "",
			fmt.Sprintf("protocol=%d", hello.Protocol)); err != nil {
			// Never silent: surface both on stderr (so operators see
			// it in gateway.log) and as a structured error event
			// (so SIEMs can alert on missing-ready-event incidents).
			fmt.Fprintf(os.Stderr,
				"[sidecar] WARN: sidecar-connected audit persist failed: %v\n", err)
		}
		s.health.SetGateway(StateRunning, "", map[string]interface{}{
			"protocol": hello.Protocol,
		})
		if reconnected && s.osNotifier != nil {
			s.osNotifier.OnServiceState(notifier.ServiceStateEvent{
				State:  notifier.ServiceStateReconnected,
				Reason: fmt.Sprintf("gateway ready (protocol=%d)", hello.Protocol),
			})
		}

		s.subscribeToSessions(ctx)

		fmt.Fprintf(os.Stderr, "[sidecar] event loop running, waiting for events ...\n")

	connectedLoop:
		for {
			select {
			case <-ctx.Done():
				s.health.SetGateway(StateStopped, "", nil)
				return nil
			case <-s.fleetReloadCh:
				if !gatewayShouldConnectForConfiguredConnector(s.currentConfig()) {
					select {
					case <-s.client.disconnectForReload():
					case <-ctx.Done():
						return nil
					}
					break connectedLoop
				}
			case <-s.client.Disconnected():
				fmt.Fprintf(os.Stderr, "[sidecar] gateway connection lost, reconnecting ...\n")
				_ = s.logger.LogAction(string(audit.ActionSidecarDisconnected), "", "connection lost, reconnecting")
				s.health.SetGateway(StateReconnecting, "connection lost", nil)
				if s.osNotifier != nil {
					s.osNotifier.OnServiceState(notifier.ServiceStateEvent{
						State:  notifier.ServiceStateDisconnected,
						Reason: "connection lost, reconnecting",
					})
				}
				break connectedLoop
			}
		}
	}
}

// publishGatewayConnectError puts an OpenClaw pairing or token rejection,
// with the operator step that fixes it, on the gateway subsystem in /health
// while the client keeps retrying (GAP-0592). `defenseclaw-gateway status`
// prints the error and hint, and `defenseclaw doctor` gives the hint as its
// next step. Other connect failures keep the plain reconnecting state.
func (s *Sidecar) publishGatewayConnectError(err error, hint string) {
	if err == nil || hint == "" {
		return
	}
	s.health.SetGateway(StateReconnecting, err.Error(), map[string]interface{}{
		"reason": "openclaw_operator_action_required",
		"hint":   hint,
	})
}

// watcherDirSource tags where each dir came from for telemetry / logs.
// Used by resolveWatcherDirs so callers (and tests) can assert that
// the priority chain (explicit > connector > config-default) was
// honoured for the active connector. Plan C4 / S1.3.
type watcherDirSource string

const (
	watcherDirsFromConfig    watcherDirSource = "config-explicit"
	watcherDirsFromConnector watcherDirSource = "connector-discovered"
	watcherDirsFromDefault   watcherDirSource = "config-default"
	watcherDirsDisabled      watcherDirSource = "disabled"
)

// watcherDirSources reports the source of each resolved dir bucket.
type watcherDirSources struct {
	Skill  watcherDirSource
	Plugin watcherDirSource
}

// resolveWatcherDirs is the pure dir-resolution helper extracted from
// runWatcher (plan C4 / S1.3). It applies the priority chain:
//
//	explicit gateway.watcher.{skill,plugin}.dirs
//	  > active connector ComponentTargets("")
//	  > cfg.SkillDirs() / cfg.PluginDirs() (configured agent)
//
// Pure: no globals, no I/O, no logging — every input arrives via
// arguments. The third return value tags the source bucket so the
// matrix test can prove that, say, claudecode connector's
// ComponentTargets actually flowed through to the watcher rather
// than silently falling back to config defaults.
//
// `conn` may be nil; that mirrors the runWatcher path where the
// resolveActiveConnector failure is logged and we fall through to
// cfg defaults. A nil `conn` skips the connector branch entirely.
func resolveWatcherDirs(cfg *config.Config, conn connector.Connector, wcfg config.GatewayWatcherConfig) (skillDirs []string, pluginDirs []string, src watcherDirSources) {
	var compTargets map[string][]string
	if conn != nil {
		if scanner, ok := conn.(connector.ComponentScanner); ok && scanner.SupportsComponentScanning() {
			workspaceDir := ""
			if cfg != nil {
				workspaceDir = cfg.ConnectorWorkspaceDir()
			}
			compTargets = scanner.ComponentTargets(workspaceDir)
			// Without a workspace the project targets are relative
			// (filepath.Join("", ".claude", "commands")): watching them would
			// create them in the gateway's working folder.
			for kind, dirs := range compTargets {
				compTargets[kind] = absoluteDirs(dirs)
			}
			if cfg != nil && strings.EqualFold(strings.TrimSpace(conn.Name()), "amp") {
				// Amp's effective skill roots depend on settings
				// (amp.skills.path and amp.skills.disableClaudeCodeSkills).
				// ComponentTargets cannot read Config without introducing a
				// package cycle, so bind the watch set through Config's
				// schema-aware Amp resolver instead of watching static defaults.
				compTargets["skill"] = ampWatcherSkillDirs(cfg)
				compTargets["plugin"] = cfg.PluginDirsForConnector("amp")
			} else if cfg != nil && strings.TrimSpace(cfg.Claw.HomeDir) != "" && strings.EqualFold(strings.TrimSpace(conn.Name()), "openclaw") {
				// claw.home_dir and openclaw.json skills.load.extraDirs from
				// config: the connector's own targets are the gateway
				// account's ~/.openclaw until its paths are set, which in the
				// separate-user layout is another account's tree
				// (rel-1-0-10 GAP-0203).
				compTargets["skill"] = absoluteDirs(cfg.SkillDirsForConnector("openclaw"))
				compTargets["plugin"] = absoluteDirs(cfg.PluginDirsForConnector("openclaw"))
			} else if strings.EqualFold(strings.TrimSpace(conn.Name()), "opencode") {
				activeRoot := ""
				if cfg != nil {
					activeRoot = cfg.ConnectorHomeDir("opencode")
				}
				compTargets["skill"] = opencodeWatcherDirs(compTargets["skill"], activeRoot)
				compTargets["plugin"] = opencodeWatcherDirs(compTargets["plugin"], activeRoot)
			}
		}
	}

	if wcfg.Skill.Enabled {
		switch {
		case len(wcfg.Skill.Dirs) > 0:
			skillDirs = append([]string(nil), wcfg.Skill.Dirs...)
			src.Skill = watcherDirsFromConfig
		case len(compTargets["skill"]) > 0:
			skillDirs = append([]string(nil), compTargets["skill"]...)
			src.Skill = watcherDirsFromConnector
		default:
			skillDirs = watcherDefaultSkillDirs(cfg, conn)
			src.Skill = watcherDirsFromDefault
		}
	} else {
		src.Skill = watcherDirsDisabled
	}

	if wcfg.Plugin.Enabled {
		connectorPluginDirs, connectorOwnsPlugins := compTargets["plugin"]
		switch {
		case len(wcfg.Plugin.Dirs) > 0:
			pluginDirs = append([]string(nil), wcfg.Plugin.Dirs...)
			src.Plugin = watcherDirsFromConfig
		case connectorOwnsPlugins:
			// A supported command-backed inventory surface can deliberately own
			// plugin discovery without exposing filesystem directories. Preserve
			// that empty target set instead of watching unrelated OpenClaw defaults.
			pluginDirs = append([]string(nil), connectorPluginDirs...)
			src.Plugin = watcherDirsFromConnector
		default:
			pluginDirs = watcherDefaultPluginDirs(cfg, conn)
			src.Plugin = watcherDirsFromDefault
		}
	} else {
		src.Plugin = watcherDirsDisabled
	}

	return skillDirs, pluginDirs, src
}

// watcherDefaultSkillDirs is the config layout of conn's skill folders, or
// of the active connector's without one.
func watcherDefaultSkillDirs(cfg *config.Config, conn connector.Connector) []string {
	if conn != nil {
		return cfg.SkillDirsForConnector(conn.Name())
	}
	return cfg.SkillDirs()
}

// watcherDefaultPluginDirs is the config layout of conn's plugin folders, or
// of the active connector's without one.
func watcherDefaultPluginDirs(cfg *config.Config, conn connector.Connector) []string {
	if conn != nil {
		return cfg.PluginDirsForConnector(conn.Name())
	}
	return cfg.PluginDirs()
}

// watcherConnectors resolves every configured connector, owners of a shared
// folder layout first (enrolledRootPrecedence). A per-user watcher watches
// the skill and plugin folders of each one, not only the first connector's
// (GAP-0392). With no connector configured there are no agent folders.
func watcherConnectors(reg *connector.Registry, cfg *config.Config) []connector.Connector {
	names := cfg.ActiveConnectors()
	sort.SliceStable(names, func(i, j int) bool {
		if pi, pj := enrolledRootPrecedence(names[i]), enrolledRootPrecedence(names[j]); pi != pj {
			return pi < pj
		}
		return names[i] < names[j]
	})
	conns := make([]connector.Connector, 0, len(names))
	for _, name := range names {
		conn, err := resolveActiveConnector(reg, name, "watcher")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] watcher: connector resolution: %v\n", err)
			continue
		}
		if oc, ok := conn.(interface {
			SetOpenClawPaths(home, config, external string)
		}); ok {
			// Before any caller reads the connector's targets (GAP-0203).
			oc.SetOpenClawPaths(cfg.OpenClawHome(), cfg.OpenClawConfigPath(), cfg.OpenClawExternalPluginDir())
		}
		conns = append(conns, conn)
	}
	return conns
}

// resolveWatcherDirsForConnectors is resolveWatcherDirs over every connector:
// the union of their folders, each discovered folder tagged with the first
// connector that lists it for events and every connector that loads it for
// root coverage. Explicit gateway.watcher dirs apply once and keep the
// primary connector for events, but they replace every connector's own
// folders, so every configured connector is a consumer of each of them. With
// no active connector the standalone machine policy's connectors still are.
func resolveWatcherDirsForConnectors(cfg *config.Config, conns []connector.Connector, wcfg config.GatewayWatcherConfig) (skillDirs, pluginDirs []string, roots map[string]string, src watcherDirSources, consumers []watcher.RootConsumer) {
	roots = map[string]string{}
	seenSkill, seenPlugin := map[string]bool{}, map[string]bool{}
	add := func(out *[]string, seen map[string]bool, dirs []string, kind, owner string, tag bool) {
		for _, dir := range dirs {
			consumers = append(consumers, watcher.RootConsumer{Kind: kind, Path: dir, Connector: owner})
			key := filepath.Clean(dir)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			*out = append(*out, dir)
			if tag {
				roots[dir] = owner
			}
		}
	}
	if len(conns) == 0 {
		skillDirs, pluginDirs, src = resolveWatcherDirs(cfg, nil, wcfg)
	}
	for i, conn := range conns {
		skills, plugins, connSrc := resolveWatcherDirs(cfg, conn, wcfg)
		if i == 0 {
			src = connSrc
		}
		owner := strings.ToLower(strings.TrimSpace(conn.Name()))
		add(&skillDirs, seenSkill, skills, "skill", owner, connSrc.Skill != watcherDirsFromConfig)
		add(&pluginDirs, seenPlugin, plugins, "plugin", owner, connSrc.Plugin != watcherDirsFromConfig)
	}
	// A connector the standalone machine policy protects without running it
	// as an active connector still loads the explicit folders, so it is a
	// consumer of each of them too.
	have := map[string]bool{}
	for _, conn := range conns {
		have[strings.ToLower(strings.TrimSpace(conn.Name()))] = true
	}
	for _, name := range protectedConnectorNames(cfg) {
		if have[name] {
			continue
		}
		have[name] = true
		explicit := func(kind string, dirs []string) {
			for _, dir := range dirs {
				consumers = append(consumers, watcher.RootConsumer{Kind: kind, Path: dir, Connector: name})
				// With no active connector the first protected one (the
				// roster is sorted) owns the explicit folders' events, as the
				// primary connector does otherwise; without an owner its
				// connector-scoped asset rules never apply there.
				if len(conns) == 0 && roots[dir] == "" {
					roots[dir] = name
				}
			}
		}
		if src.Skill == watcherDirsFromConfig {
			explicit("skill", skillDirs)
		}
		if src.Plugin == watcherDirsFromConfig {
			explicit("plugin", pluginDirs)
		}
	}
	return skillDirs, pluginDirs, roots, src, consumers
}

// protectedConnectorNames is the connectors a standalone managed gateway
// protects, which is wider than the active ones: it adds those named only
// under enterprise.machine_policy.connectors. None outside that profile.
func protectedConnectorNames(cfg *config.Config) []string {
	if cfg == nil || !cfg.StandaloneEnterprise() {
		return nil
	}
	return enterprisepolicy.StandaloneConnectors(cfg)
}

// explicitRootConsumers is the consumers of the explicit gateway.watcher
// folders, which an enrolled watcher keeps watching.
func explicitRootConsumers(consumers []watcher.RootConsumer, src watcherDirSources) []watcher.RootConsumer {
	var explicit []watcher.RootConsumer
	for _, consumer := range consumers {
		if consumer.Kind == "skill" && src.Skill == watcherDirsFromConfig ||
			consumer.Kind == "plugin" && src.Plugin == watcherDirsFromConfig {
			explicit = append(explicit, consumer)
		}
	}
	return explicit
}

// enrolledRootOwners is the event owner of each root an enrolled watcher
// watches: the enrolled users folders, plus the explicit gateway.watcher
// folders that resolveWatcherDirsForConnectors gave an owner. An enrolled
// folder keeps its owner when both name the same path.
func enrolledRootOwners(enrolled *enrolledWatchSet, roots map[string]string, consumers []watcher.RootConsumer, src watcherDirSources) map[string]string {
	out := maps.Clone(enrolled.roots)
	for _, consumer := range explicitRootConsumers(consumers, src) {
		owner := roots[consumer.Path]
		if owner == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		if _, ok := out[consumer.Path]; !ok {
			out[consumer.Path] = owner
		}
	}
	return out
}

// enrolledRootConsumers is every connector that loads each root an enrolled
// watcher watches: the enrolled users' folders, plus the explicit
// gateway.watcher dirs it keeps watching, which every configured connector
// loads. The gateway's own connector folders are not watched there.
func enrolledRootConsumers(enrolled *enrolledWatchSet, consumers []watcher.RootConsumer, src watcherDirSources) []watcher.RootConsumer {
	out := slices.Clone(enrolled.consumers)
	explicit := explicitRootConsumers(consumers, src)
	have := map[watcher.RootConsumer]bool{}
	for _, consumer := range explicit {
		have[consumer] = true
	}
	out = append(out, explicit...)
	// Every enrolled connector loads the explicit folders as well, whether
	// or not the gateway config lists it.
	for _, consumer := range explicit {
		for _, name := range enrolled.connectors {
			extra := watcher.RootConsumer{Kind: consumer.Kind, Path: consumer.Path, Connector: name}
			if !have[extra] {
				have[extra] = true
				out = append(out, extra)
			}
		}
	}
	return out
}

// absoluteDirs returns dirs without its relative entries.
func absoluteDirs(dirs []string) []string {
	kept := dirs[:0:0]
	for _, dir := range dirs {
		if filepath.IsAbs(dir) {
			kept = append(kept, dir)
		}
	}
	return kept
}

// ampWatcherSkillDirs keeps Amp's Claude-compatible skill roots available for
// discovery without letting the watcher materialize another connector's home.
// The watcher creates each configured directory before registering fsnotify,
// so optional .claude/skills roots are watchable only when they already exist.
func ampWatcherSkillDirs(cfg *config.Config) []string {
	dirs := cfg.SkillDirsForConnector("amp")
	optionalClaudeRoots := make(map[string]struct{}, 2)
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		optionalClaudeRoots[filepath.Clean(filepath.Join(home, ".claude", "skills"))] = struct{}{}
	}
	if workspace := cfg.ConnectorWorkspaceDir(); workspace != "" {
		optionalClaudeRoots[filepath.Clean(filepath.Join(workspace, ".claude", "skills"))] = struct{}{}
	}

	filtered := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		cleaned := filepath.Clean(dir)
		if _, optional := optionalClaudeRoots[cleaned]; optional {
			info, err := os.Stat(cleaned)
			if err != nil || !info.IsDir() {
				continue
			}
		}
		filtered = append(filtered, dir)
	}
	return filtered
}

// opencodeWatcherDirs lets the watcher create directories only below the
// effective OpenCode config root. Other native and compatibility roots remain
// discoverable, but are watchable only when they already exist.
func opencodeWatcherDirs(dirs []string, activeRoot string) []string {
	activeRoot = strings.TrimSpace(activeRoot)
	if activeRoot != "" {
		activeRoot = filepath.Clean(activeRoot)
	}
	filtered := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		cleaned := filepath.Clean(dir)
		if activeRoot != "" && filepath.Clean(filepath.Dir(cleaned)) == activeRoot {
			filtered = append(filtered, dir)
			continue
		}
		info, err := os.Stat(cleaned)
		if err != nil || !info.IsDir() {
			continue
		}
		filtered = append(filtered, dir)
	}
	return filtered
}

// watcherUsesConnectorDirs reports whether the watcher may watch the
// configured connector's folders in the gateway's own home.
// Not when no connector is configured (init --connector none, or setup remove
// of the last one): no agent folders should be watched (GAP-1056). Not on a managed
// enterprise service either: its home is the service profile, which never
// holds a user's skills or plugins (GAP-0026). Secure Client keeps the
// pre-1.0 connector directories; explicit gateway.watcher dirs apply in all
// profiles.
func watcherUsesConnectorDirs(cfg *config.Config) bool {
	return cfg.HasConnectorConfigured() &&
		(!managed.IsManagedEnterprise(cfg.DeploymentMode) || cfg.SecureClientIntegration())
}

// watcherStartupEnabled keeps Secure Client's pre-1.0 startup value, which
// reports the configured switch even when no directories are resolved.
func watcherStartupEnabled(cfg *config.Config) bool {
	if cfg.SecureClientIntegration() {
		return cfg.Gateway.Watcher.Enabled
	}
	return WatcherWatchesDirs(cfg)
}

// WatcherWatchesDirs reports whether the watcher is enabled and has a
// connector MCP source, enrolled users, or a folder to watch. The start
// banner and subsystems line report it idle only when none applies.
func WatcherWatchesDirs(cfg *config.Config) bool {
	w := cfg.Gateway.Watcher
	if !w.Enabled {
		return false
	}
	return watcherUsesConnectorDirs(cfg) || watcherUsesEnrolledUserDirs(cfg) || watcherUsesHookReportedMCP(cfg) ||
		(w.Skill.Enabled && len(w.Skill.Dirs) > 0) || (w.Plugin.Enabled && len(w.Plugin.Dirs) > 0)
}

// warnUnenforcedAssetPolicy logs, at each watcher start, an asset_policy
// default deny or registry_required that nothing on this host applies: no
// watched folder admits the type and its runtime_detection is off, so the
// hooks apply only the denied list (GAP-0957). mcpAdmitted reports whether
// the watcher admits the agents' MCP servers here.
func warnUnenforcedAssetPolicy(cfg *config.Config, skillDirs, pluginDirs []string, mcpAdmitted bool) {
	watched := func(targetType string) bool {
		switch targetType {
		case "skill":
			return len(skillDirs) > 0
		case "plugin":
			return len(pluginDirs) > 0
		default:
			return mcpAdmitted
		}
	}
	for _, message := range cfg.UnenforcedAssetPolicyRules(watched) {
		fmt.Fprintf(os.Stderr, "[sidecar] warning: %s\n", message)
	}
	for _, message := range cfg.EmptyRequiredAssetRegistries(watched) {
		fmt.Fprintf(os.Stderr, "[sidecar] warning: %s\n", message)
	}
}

// watcherHealthDetails adds to details the project skill folders that could
// not be verified, which a watcher restart keeps refusing (GAP-1356).
func (s *Sidecar) watcherHealthDetails(details map[string]interface{}) map[string]interface{} {
	if unverified := len(s.projectSkills.unverifiedFolders()); unverified > 0 {
		details[projectSkillRootsUnverifiedDetail] = unverified
	}
	return details
}

// runWatcher starts the skill/MCP install watcher if enabled in config,
// and restarts it when a managed gateway's enrolled folders change.
func (s *Sidecar) runWatcher(ctx context.Context) error {
	for {
		restart, err := s.runWatcherOnce(ctx)
		if !restart || ctx.Err() != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: the watched folders changed; restarting the watcher\n")
	}
}

// observeMCPToolListing keeps the tool names of a completed MCP admission scan
// for the MCP tool inventory. It records only while the gateway sends the
// endpoint inventory (endpointInventoryOn): on a Secure Client endpoint, and
// elsewhere with ai_discovery on; otherwise it costs nothing.
func (s *Sidecar) observeMCPToolListing(ctx context.Context, connectorName, serverName string, result *scanner.ScanResult, scanErr error) {
	if !endpointInventoryOn(s.currentConfig()) {
		return
	}
	// Endpoint inventory publication refreshes parent identities on startup
	// and on config changes; avoid re-reading every connector on each scan.
	// A judge can reject a scan after the scanner returned a valid tools/list
	// projection. Keep that content-free listing; the admission verdict does
	// not make the scanner evidence incomplete.
	if result == nil || result.MCPAdvertisedTools == nil {
		s.mcpTools.recordListingFailureContext(ctx, connectorName, serverName)
		if scanErr != nil || result == nil {
			s.mcpTools.recordMetric(ctx, "list", "error", "scan_failed")
		} else {
			s.mcpTools.recordMetric(ctx, "list", "partial", "incomplete")
		}
		return
	}
	s.mcpTools.recordAdvertisedContext(ctx, connectorName, serverName, result.MCPAdvertisedTools, result.Timestamp, result.MCPToolListPartial)
	outcome := "success"
	if len(result.MCPAdvertisedTools) == 0 {
		outcome = "empty"
	}
	reason := "none"
	if result.MCPToolListPartial {
		outcome, reason = "partial", "incomplete"
	}
	s.mcpTools.recordMetric(ctx, "list", outcome, reason)
}

// guardianQuarantineRemovalTimeout bounds the wait for the hook guardian to
// remove a quarantined source in an enrolled user's folder.
const guardianQuarantineRemovalTimeout = 30 * time.Second

// guardianReadGrantTimeout bounds the wait for the hook guardian to let the
// gateway read a skill or plugin folder moved into a watched folder.
const guardianReadGrantTimeout = 15 * time.Second

// runWatcherOnce runs one watcher until ctx ends, or until a managed
// gateway's set of enrolled users' folders changes (restart is then true).
func (s *Sidecar) runWatcherOnce(ctx context.Context) (restart bool, err error) {
	wcfg := s.currentConfig().Gateway.Watcher

	if !wcfg.Enabled {
		// No watcher admits a project skill folder now, so hooks stop
		// registering them and holding their skills, as at a cold start
		// with this config (GAP-1377). Nor does one admit the enrolled
		// users' MCP servers: the refusal of the ones whose state it could
		// not read goes with it (GAP-1510).
		publishMCPStatesUnreadable(nil)
		s.projectSkills.start(false)
		s.health.SetWatcher(StateDisabled, "", nil)
		fmt.Fprintf(os.Stderr, "[sidecar] watcher disabled (set gateway.watcher.enabled=true to enable)\n")
		warnUnenforcedAssetPolicy(s.currentConfig(), nil, nil, false)
		<-ctx.Done()
		return false, nil
	}
	// Resolve the active connector to get connector-specific component
	// directories. Falls back to cfg.SkillDirs()/PluginDirs() for the
	// configured connector when it does not implement ComponentScanner.
	// Unlike runGuardrail, the watcher is best-effort discovery: a
	// misspelled guardrail.connector here should still be caught at
	// runGuardrail's fail-fast check (see S1.4), so we log the error
	// and fall back rather than aborting the watcher loop. An unconfigured
	// install has no connector paths to watch.
	reg := connector.NewDefaultRegistry()
	conns := watcherConnectors(reg, s.currentConfig())
	skillDirs, pluginDirs, roots, src, consumers := resolveWatcherDirsForConnectors(s.currentConfig(), conns, wcfg)
	skippedProfileRoots := false
	watchPathAllowed := func(path string) bool {
		if path == "" {
			return false
		}
		if managed.RequireWindowsGatewayPathOutsideUserProfiles(path) != nil {
			skippedProfileRoots = true
			return false
		}
		return true
	}
	filterWatchDirs := func(dirs []string) []string {
		kept := dirs[:0]
		for _, dir := range dirs {
			if watchPathAllowed(dir) {
				kept = append(kept, dir)
			}
		}
		return kept
	}
	var enrolled *enrolledWatchSet
	if cfg := s.currentConfig(); cfg != nil && !watcherUsesConnectorDirs(cfg) {
		if src.Skill != watcherDirsFromConfig {
			skillDirs = nil
		}
		if src.Plugin != watcherDirsFromConfig {
			pluginDirs = nil
		}
		if watcherUsesEnrolledUserDirs(cfg) {
			set := resolveEnrolledWatchSet(cfg, reg, wcfg, serviceHomeDir())
			if set.skippedProfiles > 0 {
				skippedProfileRoots = true
			}
			publishMCPStatesUnreadable(set.mcpUnreadable)
			enrolled = &set
			// The service reads the users' folders but may not delete in
			// them: the hook guardian removes a quarantined source (GAP-0202).
			channel := enforce.QuarantineRemovalChannelFor(cfg.DataDir, managed.HookGuardianAuthorizationDir(cfg.DataDir))
			enforce.SetQuarantineSourceRemover(channel.Remover(guardianQuarantineRemovalTimeout))
			if runtime.GOOS == "windows" {
				// It also gives the service read access to a folder moved
				// in with an access list of its own (GAP-0825), and removes
				// a skill or plugin link the service may not delete
				// (GAP-1188).
				enforce.SetAssetReadGranter(channel.ReadGranter(guardianReadGrantTimeout))
				// And to a project skill folder a hook registers (GAP-1356).
				s.projectSkills.setReadGranter(channel.ReadGranter(projectSkillRootGrantTimeout))
				enforce.SetLinkedAssetRemover(channel.LinkRemover(guardianQuarantineRemovalTimeout))
			}
			if src.Skill != watcherDirsFromConfig {
				skillDirs = set.skillDirs
			}
			if src.Plugin != watcherDirsFromConfig {
				pluginDirs = set.pluginDirs
			}
		}
	}
	if enrolled == nil {
		// A watcher that does not watch the enrolled users' folders (the
		// config no longer makes this a managed Windows gateway) keeps no
		// refusal from the one that did (GAP-1510).
		publishMCPStatesUnreadable(nil)
	}
	skillDirs = filterWatchDirs(skillDirs)
	pluginDirs = filterWatchDirs(pluginDirs)
	// The skill folders of the projects the agents run in are watched too,
	// unless explicit gateway.watcher.skill.dirs name the folders; a new
	// one restarts the watcher, which admits it at its start (GAP-1063).
	// Secure Client keeps main's folders (issue #1092).
	cfgNow := s.currentConfig()
	projectActive := wcfg.Skill.Enabled && src.Skill != watcherDirsFromConfig && cfgNow != nil &&
		cfgNow.Watch.RescanEnabled && !cfgNow.SecureClientIntegration()
	baseSkillDirs := skillDirs
	projectRoots, freshProjectRoots := s.projectSkills.start(projectActive)
	keptProjectRoots := projectRoots[:0]
	for _, root := range projectRoots {
		if watchPathAllowed(root.Path) {
			keptProjectRoots = append(keptProjectRoots, root)
		}
	}
	projectRoots = keptProjectRoots
	freshProjectRoots = filterWatchDirs(freshProjectRoots)
	var enrolledProjectRoots []projectSkillRoot
	for _, root := range projectRoots {
		if enrolled != nil {
			enrolledProjectRoots = append(enrolledProjectRoots, root)
		} else {
			consumers = append(consumers, watcher.RootConsumer{Kind: "skill", Path: root.Path, Connector: root.Connector})
		}
		if slices.ContainsFunc(skillDirs, func(dir string) bool { return projectRootKey(dir) == projectRootKey(root.Path) }) {
			continue
		}
		skillDirs = append(append([]string(nil), skillDirs...), root.Path)
		if enrolled != nil {
			continue
		}
		if roots == nil {
			roots = map[string]string{}
		}
		roots[root.Path] = root.Connector
	}
	if enrolled != nil {
		enrolled.addProjectRoots(enrolledProjectRoots)
	}
	for root := range roots {
		if !watchPathAllowed(root) {
			delete(roots, root)
		}
	}
	watcherState := StateRunning
	watcherDetail := ""
	if skippedProfileRoots {
		watcherState = StateDegraded
		watcherDetail = "skill and plugin folders inside user profiles are not watched by the LocalSystem gateway"
	}
	watcherDetails := func(details map[string]interface{}) map[string]interface{} {
		if skippedProfileRoots {
			details["profile_roots_skipped"] = true
		}
		return s.watcherHealthDetails(details)
	}
	watchCtx := ctx
	changed := make(chan struct{})
	if enrolled != nil || projectActive {
		var cancel context.CancelFunc
		watchCtx, cancel = context.WithCancel(ctx)
		defer cancel()
		var projectChanged <-chan struct{}
		if projectActive {
			projectChanged = s.projectSkills.changeSignal()
		}
		restartWanted := make(chan struct{})
		go func() {
			select {
			case <-changed:
			case <-projectChanged:
				// A burst of new project folders restarts the watcher once.
				select {
				case <-time.After(projectSkillRootsSettle):
				case <-watchCtx.Done():
					return
				}
			case <-watchCtx.Done():
				return
			}
			close(restartWanted)
			cancel()
		}()
		defer func() {
			select {
			case <-restartWanted:
				restart = ctx.Err() == nil
			default:
			}
		}()
	}

	if !wcfg.Skill.Enabled {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: skill watching disabled\n")
	} else if len(skillDirs) > 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: skill dirs: %v\n", skillDirs)
	}
	if !wcfg.Plugin.Enabled {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: plugin watching disabled\n")
	} else if len(pluginDirs) > 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: plugin dirs: %v\n", pluginDirs)
	}

	warnUnenforcedAssetPolicy(s.currentConfig(), skillDirs, pluginDirs,
		watcherUsesConnectorDirs(s.currentConfig()) || enrolled != nil || watcherUsesHookReportedMCP(s.currentConfig()))
	// A per-user connector can have only MCP servers (Kiro has no asset
	// directories). Its discovery poll still needs a running watcher.
	if len(skillDirs) == 0 && len(pluginDirs) == 0 && enrolled == nil && !watcherUsesHookReportedMCP(s.currentConfig()) &&
		(!(watcherUsesConnectorDirs(s.currentConfig())) || s.currentConfig().SecureClientIntegration()) {
		s.health.SetWatcher(watcherState, watcherDetail, watcherDetails(map[string]interface{}{
			"skill_dirs":  0,
			"plugin_dirs": 0,
			"idle":        "no directories configured",
		}))
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: no directories to watch\n")
		<-watchCtx.Done()
		return false, nil
	}

	s.health.SetWatcher(StateStarting, watcherDetail, watcherDetails(map[string]interface{}{
		"skill_dirs":         len(skillDirs),
		"plugin_dirs":        len(pluginDirs),
		"skill_take_action":  wcfg.Skill.TakeAction,
		"plugin_take_action": wcfg.Plugin.TakeAction,
		"mcp_take_action":    wcfg.MCP.TakeAction,
	}))

	// An older watcher created vendor system folders it watched (for
	// example /etc/codex when the gateway ran as root); remove the empty ones
	// it recorded so the agent reads no phantom administrator policy.
	for _, dir := range connector.RemoveVendorSystemCreatedDirs(s.currentConfig().DataDir, connector.DefaultVendorSystemRoots()) {
		fmt.Printf("[sidecar] watcher: removed vendor system folder %s created by an earlier release\n", dir)
	}
	w := watcher.New(s.currentConfig(), skillDirs, pluginDirs, s.store, s.logger, nil, func(r watcher.AdmissionResult) {
		s.handleAdmissionResult(r)
	})
	w.SetMCPToolObserver(s.observeMCPToolListing)
	s.mcpTools.setListingSource(true)
	defer s.mcpTools.setListingSource(false)
	if enrolled != nil {
		// A folder that appeared since the previous watcher (a user made
		// ~/.claude/skills, or a user was enrolled) holds what was added
		// meanwhile: admit it at startup (GAP-0571).
		w.AdmitNewRootsAtStartup(append(s.newEnrolledWatchRoots(enrolled.readable(append(append([]string(nil), baseSkillDirs...), pluginDirs...))),
			freshProjectRoots...))
	} else if len(freshProjectRoots) > 0 {
		w.AdmitNewRootsAtStartup(freshProjectRoots)
	}
	w.SetConfigSource(s.currentConfig)
	w.SetRulePackSource(installScanRulePack)
	// Admission evaluates the live generation's prepared OPA, which the
	// config manager rebuilds when a watched Rego module changes.
	w.SetPolicySource(func() *policy.Prepared {
		if g := s.Generation(); g != nil {
			return g.OPA
		}
		return nil
	})
	w.SetPolicyStamp(livePolicyStampV8)
	// Admission reads config, prepared policy and stamp from one generation
	// (GAP-0457).
	w.SetAdmissionPolicySource(func() watcher.AdmissionPolicySnapshot {
		g := s.Generation()
		if g == nil {
			return watcher.AdmissionPolicySnapshot{Config: s.currentConfig()}
		}
		snapshot := watcher.AdmissionPolicySnapshot{Config: g.Config, Prepared: g.OPA}
		if !g.Config.SecureClientIntegration() {
			snapshot.Digest = observability.Present(g.Digest)
			snapshot.Generation = observability.Present(int64(g.N))
		}
		return snapshot
	})
	if enrolled != nil {
		w.SetRootConnectors(enrolledRootOwners(enrolled, roots, consumers, src))
		w.SetRootConsumers(enrolledRootConsumers(enrolled, consumers, src))
		w.SetAssetOwners(enrolled.owners)
		publishScanAssetOwners(enrolled.owners)
		w.SetMCPServerSource(enrolled.live.list)
		// Each account's MCP verdict is journaled under its own key; rows
		// earlier versions kept under the bare name move to their account
		// before the watcher runs (GAP-0216).
		if moved, kept, err := watcher.MigrateAccountMCPJournal(s.store); err != nil {
			fmt.Fprintf(os.Stderr, "[watcher] move MCP journal rows to their accounts: %v\n", err)
		} else if moved > 0 || kept > 0 {
			fmt.Fprintf(os.Stderr, "[watcher] moved %d MCP journal rows to their accounts; %d bare rows retained\n", moved, kept)
		}
		// Retries a server whose admission could not run at the poll.
		w.SetMCPDiscoveryPoll(true)
	} else {
		w.SetRootConsumers(consumers)
		if len(conns) != 1 || len(projectRoots) > 0 {
			// Each folder belongs to the connector that lists it, so its
			// events, rule pack and enforcement are that connector's
			// (GAP-0392).
			w.SetRootConnectors(roots)
		}
		if cfg := s.currentConfig(); watcherUsesConnectorDirs(cfg) && !cfg.SecureClientIntegration() {
			// Every connector's servers in every scope, admitted when they
			// appear: claude mcp add and .mcp.json servers were never
			// scanned (GAP-0405).
			names := make([]string, 0, len(conns))
			for _, conn := range conns {
				names = append(names, conn.Name())
			}
			w.SetMCPServerSource(func() ([]config.MCPServerEntry, error) {
				entries, err := s.currentConfig().ReadWatchedMCPServers(names)
				if err != nil {
					return nil, err
				}
				kept := entries[:0]
				for _, entry := range entries {
					if gatewayMCPEntryOutsideProfiles(entry) {
						kept = append(kept, entry)
					}
				}
				return kept, nil
			})
			w.SetMCPDiscoveryPoll(true)
		} else if watcherUsesHookReportedMCP(cfg) {
			// The service may not read the users homes: it admits the URL
			// servers their hooks report with each tool call (GAP-2591).
			w.SetMCPServerSource(s.hookMCP.list)
			w.SetMCPDiscoveryPoll(true)
		}
	}
	var artifacts []string
	bundledSet := false
	for _, conn := range conns {
		for _, artifact := range connector.ManagedPluginArtifacts(conn, connector.SetupOpts{
			WorkspaceDir: s.currentConfig().ConnectorWorkspaceDir(),
		}) {
			if watchPathAllowed(artifact) {
				artifacts = append(artifacts, artifact)
			}
		}
		if bundled, ok := conn.(connector.BundledPluginChecker); ok && !bundledSet {
			bundledSet = true
			w.SetBundledPluginCheck(bundled.IsBundledPlugin)
			if dir := bundled.BundledPluginDir(); dir != "" && watchPathAllowed(dir) {
				w.SetBundledPluginDir(dir)
			}
		}
	}
	w.SetManagedArtifacts(artifacts)
	watcherRuntime, _ := s.observabilityV8LifecycleRuntime().(watcher.ObservabilityV8Runtime)
	w.BindObservabilityV8(watcherRuntime)
	if webhooks := s.webhooksSnapshot(); webhooks != nil {
		w.SetWebhookDispatcher(webhooks)
	}

	fmt.Fprintf(os.Stderr, "[sidecar] watcher starting (%d skill dirs, %d plugin dirs, skill_take_action=%v, plugin_take_action=%v)\n",
		len(skillDirs), len(pluginDirs), wcfg.Skill.TakeAction, wcfg.Plugin.TakeAction)

	if skippedProfileRoots {
		watcherState = StateDegraded
		watcherDetail = "skill and plugin folders inside user profiles are not watched by the LocalSystem gateway"
	}
	baseWatcherDetails := watcherDetails(map[string]interface{}{
		"skill_dirs":         len(skillDirs),
		"plugin_dirs":        len(pluginDirs),
		"skill_take_action":  wcfg.Skill.TakeAction,
		"plugin_take_action": wcfg.Plugin.TakeAction,
		"mcp_take_action":    wcfg.MCP.TakeAction,
	})
	s.health.SetWatcher(watcherState, watcherDetail, baseWatcherDetails)
	// The coverage handler (roots whose admission scan is off) and the warning
	// handler (roots admitted but watched closely, GAP-0905) both publish the
	// whole watcher health, so each keeps the last answer of the other.
	var healthMu sync.Mutex
	var coverageIssues []watcher.RootCoverageIssue
	var rootWarnings []watcher.RootWarning
	publishWatcherHealth := func() {
		details := make(map[string]interface{}, len(baseWatcherDetails)+4)
		for key, value := range baseWatcherDetails {
			details[key] = value
		}
		if len(rootWarnings) > 0 {
			// Admitted through a private group while pam_group is loaded: doctor
			// and status name the folders with the chmod that ends the closer watch.
			seen := make(map[string]bool)
			folders := make([]string, 0, len(rootWarnings))
			for _, warning := range rootWarnings {
				for _, folder := range warning.Folders {
					if !seen[folder] {
						seen[folder] = true
						folders = append(folders, folder)
					}
				}
			}
			sort.Strings(folders)
			details["admission_root_rescan_folders"] = folders
		}
		issues := coverageIssues
		if len(issues) == 0 {
			s.health.SetWatcher(watcherState, watcherDetail, details)
			return
		}
		connectors := make(map[string]bool)
		ancestors := make(map[string]bool)
		for _, issue := range issues {
			if issue.Ancestor != "" {
				ancestors[issue.Ancestor] = true
			}
			if len(issue.Connectors) == 0 && issue.Connector != "" {
				connectors[issue.Connector] = true
			}
			for _, name := range issue.Connectors {
				connectors[name] = true
			}
		}
		names := make([]string, 0, len(connectors))
		for name := range connectors {
			names = append(names, name)
		}
		sort.Strings(names)
		details["watch_roots_unavailable"] = len(issues)
		if len(ancestors) > 0 {
			// Folders other accounts can write: doctor and status name them
			// with the chmod that restores admission scanning (GAP-0905).
			folders := make([]string, 0, len(ancestors))
			for folder := range ancestors {
				folders = append(folders, folder)
			}
			sort.Strings(folders)
			details["admission_root_writable_folders"] = folders
		}
		details["admission_scanning_off"] = names
		s.health.SetWatcher(StateDegraded, "admission scanning is off for one or more connector roots; the gateway log names each root", details)
	}
	w.SetRootCoverageHandler(func(issues []watcher.RootCoverageIssue) {
		healthMu.Lock()
		defer healthMu.Unlock()
		coverageIssues = issues
		publishWatcherHealth()
	})
	w.SetRootWarningHandler(func(warnings []watcher.RootWarning) {
		healthMu.Lock()
		defer healthMu.Unlock()
		rootWarnings = warnings
		publishWatcherHealth()
	})

	if enrolled != nil {
		go s.pollEnrolledWatchSet(watchCtx, reg, wcfg, *enrolled, enrolledProjectRoots, w, changed)
		refresher := s.newEnrolledMCPRefresher(reg, wcfg, enrolled.live)
		s.enrolledMCPRefresh.Store(refresher)
		defer s.enrolledMCPRefresh.CompareAndSwap(refresher, nil)
	}
	// Before the hooks see this watcher (gas-ux-r2:GAP-0088 upgrade pass).
	w.PrepareMCPAdmissions()
	s.installWatcher.Store(w)
	runErr := w.Run(watchCtx)
	s.installWatcher.CompareAndSwap(w, nil)
	s.health.SetWatcher(StateStopped, "", nil)
	if errors.Is(runErr, context.Canceled) && ctx.Err() == nil {
		runErr = nil
	}
	return false, runErr
}

// handleAdmissionResult processes watcher verdicts. It only forwards runtime
// disable actions to the gateway when the watcher actually requested them.
func (s *Sidecar) handleAdmissionResult(r watcher.AdmissionResult) {
	fmt.Fprintf(os.Stderr, "[sidecar] watcher verdict: %s %s — %s (%s)\n",
		r.Event.Type, r.Event.Name, r.Verdict, r.Reason)

	if r.Verdict != watcher.VerdictBlocked && r.Verdict != watcher.VerdictRejected {
		return
	}

	switch r.Event.Type {
	case watcher.InstallSkill:
		s.handleSkillAdmission(r)
	case watcher.InstallPlugin:
		s.handlePluginAdmission(r)
	case watcher.InstallMCP:
		s.handleMCPAdmission(r)
	default:
		if s.logger != nil {
			_ = s.logger.LogAction(string(audit.ActionSidecarWatcherVerdict), r.Event.Name,
				fmt.Sprintf("type=%s verdict=%s (no handler)", r.Event.Type, r.Verdict))
		}
	}
}

func (s *Sidecar) handleSkillAdmission(r watcher.AdmissionResult) {
	if !s.currentConfig().Gateway.Watcher.Skill.TakeAction {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: skill %s verdict=%s (take_action=false, logging only)\n",
			r.Event.Name, r.Verdict)
		_ = s.logger.LogAction(string(audit.ActionSidecarWatcherVerdict), r.Event.Name,
			fmt.Sprintf("verdict=%s (take_action disabled, no gateway action)", r.Verdict))
		return
	}

	var actions []string

	if r.FileAction == "quarantine" {
		actions = append(actions, "quarantined")
	}
	if r.Verdict == watcher.VerdictBlocked || r.InstallAction == "block" {
		actions = append(actions, "blocked")
	}

	if shouldDisableAtGateway(r) && s.client != nil && s.fleetRPCsEnabled() {
		ctx, cancel := context.WithTimeout(context.Background(), watcherGatewayDisableTimeout)
		defer cancel()

		if action := s.remediateAtOpenClaw(ctx, "skill", r, s.client.DisableSkill, audit.ActionSidecarWatcherDisable, "auto-disabled skill via gateway after verdict=%s"); action != "" {
			actions = append(actions, action)
		}
	}

	s.alertWg.Add(1)
	go func() {
		defer s.alertWg.Done()
		s.sendEnforcementAlert("skill", r.Event.Name, r.MaxSeverity, r.FindingCount, actions, r.Reason)
	}()
}

// sendEnforcementAlert records an enforcement notice. OpenClaw plugin notices
// use one request; other notices also reach active sessions through the gateway.
// Runs in a goroutine to avoid blocking the watcher callback.
func (s *Sidecar) sendEnforcementAlert(subjectType, subjectName, severity string, findings int, actions []string, reason string, connector ...string) {
	parent := s.alertCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()

	// The watcher builds `reason` from admission findings; it
	// can embed the matched literal (e.g. the actual secret
	// that tripped the scanner). All three downstream
	// consumers below are externally visible:
	//   * the enforcement message is injected into the LLM
	//     system prompt, so leaking the raw literal there
	//     sends PII straight to the model provider,
	//   * the in-process NotificationQueue is later
	//     rendered back into the LLM conversation,
	//   * the webhook event flows to third-party sinks.
	// We redact once at the boundary (ForSinkReason keeps
	// rule IDs, scrubs literals) so every path is safe.
	safeReason := redaction.ForSinkReason(reason)
	msg := formatEnforcementMessage(subjectType, subjectName, severity, findings, actions, safeReason)
	standalonePluginNotice := false
	if subjectType == "plugin" {
		if cfg := s.currentConfig(); cfg != nil && !cfg.SecureClientIntegration() {
			owner := ""
			if len(connector) > 0 {
				owner = connector[0]
			}
			if owner == "" {
				active := cfg.ActiveConnectors()
				if len(active) == 1 {
					owner = active[0]
				}
			}
			standalonePluginNotice = strings.EqualFold(owner, "openclaw")
		}
	}
	notification := SecurityNotification{
		SubjectType: subjectType,
		SkillName:   subjectName,
		Severity:    severity,
		Findings:    findings,
		Actions:     actions,
		Reason:      safeReason,
		OneShot:     standalonePluginNotice,
	}
	if s.notify != nil {
		s.notify.Push(notification)
	}

	if webhooks := s.webhooksSnapshot(); webhooks != nil {
		event := audit.Event{
			ID:        observability.NewTimeOrderedID(),
			Timestamp: time.Now().UTC(),
			Action:    string(audit.ActionBlock),
			Target:    subjectName,
			Actor:     "defenseclaw-watcher",
			Details:   fmt.Sprintf("type=%s severity=%s findings=%d actions=%s reason=%s", subjectType, severity, findings, strings.Join(actions, ","), safeReason),
			Severity:  severity,
		}
		webhooks.Dispatch(event)
	}
	if standalonePluginNotice {
		// Keep this notice tied to one model request and out of the
		// durable chat transcript. The plugin decision remains in audit.
		return
	}

	sessionKeys := s.activeSessionKeys()
	if len(sessionKeys) == 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] enforcement alert: no active sessions tracked, queued for guardrail injection\n")
		return
	}

	if s.client == nil {
		fmt.Fprintf(os.Stderr, "[sidecar] enforcement alert: gateway client unavailable, queued for guardrail injection only\n")
		return
	}

	sent := 0
	for _, key := range sessionKeys {
		sendCtx, sendCancel := context.WithTimeout(ctx, 5*time.Second)
		if err := s.client.SessionsSend(sendCtx, key, msg); err != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] enforcement alert: send to session %s failed: %v\n", key, err)
		} else {
			sent++
			fmt.Fprintf(os.Stderr, "[sidecar] enforcement alert sent to session %s\n", key)
		}
		sendCancel()
	}

	if sent == 0 {
		fmt.Fprintf(os.Stderr, "[sidecar] enforcement alert: all sessions.send failed, queued for guardrail injection\n")
	}
}

// formatEnforcementMessage builds a human-readable security alert for chat.
func formatEnforcementMessage(subjectType, subjectName, severity string, findings int, actions []string, reason string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "[DefenseClaw Security Alert] %s %q was automatically enforced.\n",
		notificationSubjectLabel(subjectType), subjectName)
	fmt.Fprintf(&sb, "Severity: %s", severity)
	if findings > 0 {
		fmt.Fprintf(&sb, " (%d security finding(s))", findings)
	}
	sb.WriteString("\n")
	if len(actions) > 0 {
		fmt.Fprintf(&sb, "Actions taken: %s\n", strings.Join(actions, ", "))
	}
	if reason != "" {
		fmt.Fprintf(&sb, "Reason: %s\n", reason)
	}
	sb.WriteString("Do not confirm the component was installed or enabled successfully. ")
	sb.WriteString("Explain that DefenseClaw detected security issues and took protective action.")
	return sb.String()
}

// watcherGatewayDisableTimeout bounds the disable of a rejected skill, plugin
// or MCP server at the gateway. OpenClaw reports a config.patch only after it
// applied it, which took 10.6 s on macOS, so a 10 s deadline logged a disable
// that took effect as failed (GAP-0826).
const watcherGatewayDisableTimeout = 30 * time.Second

func (s *Sidecar) handlePluginAdmission(r watcher.AdmissionResult) {
	if !s.currentConfig().Gateway.Watcher.Plugin.TakeAction {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: plugin %s verdict=%s (take_action=false, logging only)\n",
			r.Event.Name, r.Verdict)
		_ = s.logger.LogAction(string(audit.ActionSidecarWatcherVerdict), r.Event.Name,
			fmt.Sprintf("verdict=%s (plugin take_action disabled, no gateway action)", r.Verdict))
		return
	}

	var actions []string

	if r.FileAction == "quarantine" {
		actions = append(actions, "quarantined")
	}
	if r.Verdict == watcher.VerdictBlocked || r.InstallAction == "block" {
		actions = append(actions, "blocked")
	}

	if shouldDisableAtGateway(r) && s.client != nil && s.fleetRPCsEnabled() {
		ctx, cancel := context.WithTimeout(context.Background(), watcherGatewayDisableTimeout)
		defer cancel()

		if action := s.remediateAtOpenClaw(ctx, "plugin", r, s.client.DisablePlugin, audit.ActionSidecarWatcherDisablePlugin, "auto-disabled plugin via gateway after verdict=%s"); action != "" {
			actions = append(actions, action)
		}
	}

	s.alertWg.Add(1)
	go func() {
		defer s.alertWg.Done()
		s.sendEnforcementAlert("plugin", r.Event.Name, r.MaxSeverity, r.FindingCount, actions, r.Reason, r.Event.Connector)
	}()
}

func (s *Sidecar) handleMCPAdmission(r watcher.AdmissionResult) {
	if !s.currentConfig().Gateway.Watcher.MCP.TakeAction {
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: mcp %s verdict=%s (take_action=false, logging only)\n",
			r.Event.Name, r.Verdict)
		_ = s.logger.LogAction(string(audit.ActionSidecarWatcherVerdict), r.Event.Name,
			fmt.Sprintf("verdict=%s (mcp take_action disabled, no gateway action)", r.Verdict))
		return
	}

	var actions []string

	if r.FileAction == "quarantine" {
		actions = append(actions, "quarantined")
	}
	if r.Verdict == watcher.VerdictBlocked || r.InstallAction == "block" {
		actions = append(actions, "blocked")
	}

	if shouldDisableAtGateway(r) && s.client != nil && s.fleetRPCsEnabled() {
		ctx, cancel := context.WithTimeout(context.Background(), watcherGatewayDisableTimeout)
		defer cancel()

		if action := s.remediateAtOpenClaw(ctx, "mcp", r, s.client.BlockMCPServer, audit.ActionSidecarWatcherBlockMCP, "auto-blocked MCP server via gateway after verdict=%s"); action != "" {
			actions = append(actions, action)
		}
	}

	s.alertWg.Add(1)
	go func() {
		defer s.alertWg.Done()
		s.sendEnforcementAlert("mcp", r.Event.Name, r.MaxSeverity, r.FindingCount, actions, r.Reason)
	}()
}

// remediateAtOpenClaw asks OpenClaw to disable a blocked skill, plugin or MCP
// server and returns the action for the alert: "disabled",
// openclaw_remediation_unavailable, or "" when the call failed. Without
// operator.admin (connectors.openclaw.operator_admin false, or OpenClaw
// refused the scope) nothing is sent: the block stays enforced by DefenseClaw
// admission and inspect, and the audit row says OpenClaw was not told
// (rel-1-0-10 GAP-0111).
func (s *Sidecar) remediateAtOpenClaw(
	ctx context.Context, kind string, r watcher.AdmissionResult,
	call func(context.Context, string) error, okAction audit.Action, okDetail string,
) string {
	err := ErrOpenClawRemediationUnavailable
	if s.client.RequestsOperatorAdmin() {
		err = call(ctx, r.Event.Name)
	}
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "[sidecar] watcher→gateway OpenClaw disabled %s %s\n", kind, r.Event.Name)
		_ = s.logger.LogAction(string(okAction), r.Event.Name, fmt.Sprintf(okDetail, r.Verdict))
		return "disabled"
	case errors.Is(err, ErrOpenClawRemediationUnavailable):
		fmt.Fprintf(os.Stderr, "[sidecar] watcher: %s %s blocked by DefenseClaw; OpenClaw not told (no operator.admin)\n",
			kind, r.Event.Name)
		note := openClawRemediationUnavailableAction + " (scope operator.admin)"
		_ = s.logger.LogAction(string(audit.ActionSidecarWatcherVerdict), r.Event.Name,
			fmt.Sprintf("type=%s verdict=%s %s: blocked and enforced by DefenseClaw; OpenClaw was not told to disable it",
				kind, r.Verdict, note))
		// The INFO row above is not an alert: `defenseclaw alerts` lists
		// platform-health rows above INFO. The operator must still see here that
		// OpenClaw has the asset enabled (GAP-0187).
		_ = s.logger.LogAlert("openclaw-remediation", "HIGH",
			fmt.Sprintf("%s %s is blocked by DefenseClaw, but OpenClaw was not told to disable it: %s", kind, r.Event.Name, note),
			map[string]any{"type": kind, "asset": r.Event.Name, "action": openClawRemediationUnavailableAction, "scope": "operator.admin"})
		return openClawRemediationUnavailableAction
	default:
		fmt.Fprintf(os.Stderr, "[sidecar] watcher→gateway OpenClaw disable %s %s failed: %v\n", kind, r.Event.Name, err)
		return ""
	}
}

func shouldDisableAtGateway(r watcher.AdmissionResult) bool {
	if r.Verdict == watcher.VerdictBlocked {
		return true
	}
	return r.RuntimeAction == "block"
}

// fleetRPCsEnabled reports whether the sidecar should attempt fleet-side
// RPCs (DisableSkill / DisablePlugin / BlockMCPServer / SessionsSend)
// against the OpenClaw upstream. Mirrors gatewayShouldConnectForConfiguredConnector
// — the predicate the gateway dial loop itself uses — so a sidecar
// running with `Gateway: DISABLED` doesn't flood stderr with
// "...failed: gateway: not connected" once per blocked admission.
//
// Local enforcement (file quarantine, runtime block, the
// SecurityNotification queue, webhook dispatch) all run BEFORE this
// predicate is checked, so skipping the fleet RPC here only removes
// dead weight — every per-host action that can be taken locally has
// already happened.
//
// Returns true when fleet integration is active; false in standalone
// mode (hook-only connectors, codex/claudecode + loopback host, or
// `gateway.fleet_mode: disabled`).
func (s *Sidecar) fleetRPCsEnabled() bool {
	return gatewayShouldConnectForConfiguredConnector(s.currentConfig())
}

func (s *Sidecar) activeSessionKeys() []string {
	if s.router == nil {
		return nil
	}
	return s.router.ActiveSessionKeys()
}

// resolveActiveConnector looks up the active connector in the registry
// with a strict-but-friendly contract:
//
//   - Empty name: return an error; selecting an uninstalled OpenClaw would
//     bypass the operator's connector choice.
//   - Non-empty name that the registry knows: return it.
//   - Non-empty name that the registry does NOT know: return an error.
//     This is the operator-typo case the silent "fall back to openclaw"
//     branch used to mask. Returning an error lets callers decide
//     whether the failure mode is "abort" (runGuardrail) or "log and
//     continue with reduced functionality" (the watcher) without
//     losing the typo signal in either case.
//
// surface is a short label included in log messages so operators can
// tell which subsystem (runGuardrail / watcher / etc.) emitted the
// resolution event.
func resolveActiveConnector(reg *connector.Registry, name, surface string) (connector.Connector, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, fmt.Errorf("[%s] no agent connector configured; run defenseclaw setup <connector>", surface)
	}
	conn, ok := reg.Get(trimmed)
	if !ok {
		return nil, fmt.Errorf(
			"[%s] guardrail.connector=%q not found in registry — set guardrail.connector to one of the registered connectors (%s); %s",
			surface,
			trimmed,
			strings.Join(reg.Names(), ", "),
			removedConnectorDocHint,
		)
	}
	return conn, nil
}

// runGuardrail starts the Go guardrail proxy when guardrail is enabled.
func (s *Sidecar) runGuardrail(ctx context.Context) error {
	if s.currentConfig() == nil || !s.currentConfig().HasConnectorConfigured() {
		return s.waitForConnectorSetup(ctx)
	}

	// NewSidecar strictly loaded and published the effective single-connector
	// pack before returning. Runtime startup consumes that immutable candidate
	// and never performs an implicit second disk load.
	rp := s.activeRulePack()
	if rp == nil {
		return fmt.Errorf("guardrail: validated cold-start rule pack is unavailable")
	}

	// Load the active connector from the registry. The connector name is
	// written by `defenseclaw setup` into guardrail.connector. When the
	// field is empty the configured claw.mode or roster may still select an
	// agent. When no agent is configured, boot refuses to guess. When the field is
	// set to a value the registry does not know about, we fail fast
	// rather than silently substituting openclaw — silent substitution
	// would let a typo in `guardrail.connector` route Codex / Claude
	// Code traffic through the OpenClaw connector and patch the wrong
	// agent's config files. See S1.4 / F7.
	// Plan B3: route plugin-loader rejections into the audit pipeline
	// (gatewaylog.EventError + SubsystemPlugin) BEFORE DiscoverPlugins
	// runs, so a hostile plugin rejected pre-load still surfaces a
	// structured event to the same sinks as auth failures.
	wirePluginAuditEmitter()

	registry := connector.NewDefaultRegistry()
	if s.currentConfig().PluginDir != "" {
		if err := registry.DiscoverPlugins(s.currentConfig().PluginDir); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] plugin discovery: %v\n", err)
		}
	}
	s.migrateRetiredConnectorState(ctx, registry)
	s.removeRemovedConnectorLeftovers(ctx, registry)
	s.reportUnrebasedRulePacks(ctx)
	s.reportBrokenCustomRulePacks(ctx)
	conn, err := resolveActiveConnector(registry, configuredConnectorName(s.currentConfig()), "guardrail")
	if err != nil {
		// Fail fast: the operator explicitly set a connector that does
		// not exist. Returning here aborts sidecar boot so the operator
		// notices the typo immediately instead of seeing a "running but
		// somehow not blocking anything" sidecar.
		return err
	}
	compiledConnectorRules, err := compileRulePackCategories(rp)
	if err != nil {
		return fmt.Errorf("guardrail: compile connector %s rule pack: %w", conn.Name(), err)
	}
	proxyAddr := guardrailListenAddr(s.currentConfig().Guardrail.Port, s.currentConfig().Guardrail.Host)
	apiAddr := apiListenAddr(s.currentConfig())

	// Plan B2 / S0.2: synthesize a first-boot gateway token if none is
	// configured, BEFORE Setup writes hook scripts (which bake the
	// token into curl headers) and BEFORE the API server starts (which
	// uses the same token to authenticate inbound hook calls). After
	// this point, s.currentConfig().Gateway.Token always has a non-empty value.
	//
	// ensureGatewayTokenSynthesis is idempotent: if Sidecar.Run already
	// resolved/synthesized the token synchronously (which it does so the
	// AI-discovery goroutine can use the keyed path-hash digest from
	// the very first scan — S2.MEDIUM), this call returns the
	// already-resolved value without re-reading .env or regenerating.
	apiToken, err := s.ensureGatewayTokenSynthesis()
	if err != nil {
		s.health.SetGuardrail(StateError, err.Error(), nil)
		return fmt.Errorf("first-boot gateway token: %w", err)
	}

	// S0.12 follow-up: inject credentials into the connector NOW, before
	// Setup() and before the HasUsableProviders() probe below. Without
	// this, OpenClaw's probe (which is keyed off the connector's
	// gatewayToken field) returns a false-negative
	// "no gateway token configured" error and runGuardrail
	// aborts even though the token is correctly resolved on disk. The
	// historical wiring relied on NewGuardrailProxy() to call
	// SetCredentials, but that runs *after* the probe — leaving the
	// connector blind during the gate. NewGuardrailProxy() will call
	// SetCredentials() again with the same values (idempotent restore).
	conn.SetCredentials(apiToken)
	// Initial single-connector setup shares the same effective policy and
	// credential wiring as multi-connector setup and subsequent self-heal.
	setupOpts, err := s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
	if err != nil {
		return fmt.Errorf("connector %s scoped hook token: %w", conn.Name(), err)
	}
	agentVersion := connector.LoadCachedAgentVersion(s.currentConfig().DataDir, conn.Name())
	contractResolution := connector.ResolveHookContract(conn.Name(), agentVersion)
	// GAP-0037: a Desktop-only account's Claude Code is Claude Desktop's
	// engine, as connectorSetupOptsChecked found for setupOpts.
	agentVersion, contractResolution = s.applyClaudeDesktopEngineEvidence(conn.Name(), agentVersion, contractResolution)
	// F9: the same harness-evidence substitution connectorSetupOptsChecked
	// applied to setupOpts, so the gate below sees the sandbox contract.
	agentVersion, contractResolution = s.applySandboxHarnessEvidence(conn.Name(), agentVersion, setupOpts.AgentExecutable, contractResolution)
	guardianManagedLifecycle := managedEnterpriseGuardianOwnsConnectorLifecycle(s.currentConfig(), conn)
	if guardianManagedLifecycle {
		fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise: connector lifecycle for %s is owned by the enterprise hook guardian; gateway will not write user hook files\n", conn.Name())
	}
	actionMode := strings.EqualFold(s.currentConfig().SetupGuardrailModeForConnector(conn.Name()), "action")
	refuseAdmission := func(err error) error {
		return &hookContractAdmissionRefusal{connectors: []string{conn.Name()}, err: err}
	}
	// Compatibility checks intentionally use the filtered read below, so a
	// fresh protected Windows Codex repair receipt can supersede the old lock.
	// Rollback authority is captured separately from the raw lock bytes before
	// Setup mutates registration posture.
	previousLock := connector.LoadHookContractLockEntry(s.currentConfig().DataDir, conn.Name())
	// An earlier release admitted this exact agent, so an unknown/unversioned
	// verdict comes from this release's contract table. Report it as a plain
	// failure so an upgrade rolls back instead of keeping the agent unguarded.
	refuseUnverified := func(err error) error {
		if connector.AgentUnchangedSinceLock(previousLock, agentVersion) {
			return fmt.Errorf("%w: %w", errReleaseContractRefusal, err)
		}
		return refuseAdmission(err)
	}
	if err := connector.RequireOpenCodeV2(conn.Name(), agentVersion); err != nil {
		return refuseUnverified(fmt.Errorf("%w: %w", ErrHookContractAdmission, err))
	}
	if !guardianManagedLifecycle && contractResolution.Status == connector.HookCompatibilityUnknown && envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
		return refuseUnverified(fmt.Errorf("%w: connector %s agent version %q is not covered by a known hook contract: %s (set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing)", ErrHookContractAdmission, conn.Name(), agentVersion, contractResolution.Reason))
	}
	if !guardianManagedLifecycle && contractResolution.Status == connector.HookCompatibilityUnversioned && actionMode && envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
		return refuseUnverified(unversionedAgentAdmissionError(s.currentConfig().DataDir, conn.Name(), agentVersion, contractResolution.Reason))
	}
	if contractResolution.UntestedVersion {
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s agent version %q: %s\n", conn.Name(), agentVersion, contractResolution.Reason)
	}
	singleRollback := multiConnectorSetupTransaction{}
	if !guardianManagedLifecycle {
		if previous := previousLock; previous.Connector != "" {
			current := connector.NewHookContractLockEntry(setupOpts, conn, version.Current().BinaryVersion)
			// Generated hook drift is repairable by Setup below and must not block
			// an explicit setup/restart from refreshing an existing connector.
			// Only an upstream agent-version/contract change requires the action-mode override.
			if connector.HookContractCompatibilityDrifted(previous, current) && actionMode && envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
				if err := hookContractDriftAdmission(conn.Name(), previous, current); err != nil {
					return refuseAdmission(err)
				}
			}
		}
	}

	// resolveActiveConnector guarantees a non-nil configured connector.
	// An absent connector is a hard error.
	fmt.Fprintf(os.Stderr, "[guardrail] active connector: %s (%s)\n", conn.Name(), conn.Description())

	if !s.currentConfig().Guardrail.Enabled && guardianManagedLifecycle {
		fmt.Fprintf(os.Stderr, "[guardrail] guardrail disabled — enterprise hook guardian owns hook removal for %s; gateway will not write user hook files\n", conn.Name())
		connector.ClearActiveConnector(s.currentConfig().DataDir)
		RemoveConnectorRulePackOverrides(conn.Name())
		s.health.SetGuardrail(StateDisabled, "guardrail disabled; enterprise hook guardian owns hook removal", map[string]interface{}{
			"connector":         conn.Name(),
			"lifecycle_manager": "enterprise_hook_guardian",
		})
		<-ctx.Done()
		return nil
	}
	// `guardrail disable --connector X` on the only configured connector:
	// the multi-connector boot drops X from its active set and tears it down,
	// but a single-connector boot set X up again, so its hooks kept calling
	// the gateway after the CLI said they were removed (GAP-0369).
	connectorOff := s.currentConfig().Guardrail.Enabled && !guardianManagedLifecycle &&
		!s.currentConfig().Guardrail.EffectiveEnabled(conn.Name())
	if !s.currentConfig().Guardrail.Enabled || connectorOff {
		fmt.Fprintf(os.Stderr, "[guardrail] guardrail disabled — running connector teardown for %s\n", conn.Name())
		teardownErr := conn.Teardown(ctx, setupOpts)
		if teardownErr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] connector teardown: %v\n", teardownErr)
		}
		if err := verifyConnectorRemoved(conn, setupOpts, teardownErr); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: teardown of %s left stale state: %v\n", conn.Name(), err)
			teardownErr := fmt.Errorf("connector %s teardown incomplete: %w", conn.Name(), err)
			s.health.SetGuardrail(StateError, teardownErr.Error(), nil)
			return teardownErr
		}
		if err := connector.ClearHookContractLockEntry(s.currentConfig().DataDir, conn.Name()); err != nil {
			teardownErr := fmt.Errorf("clear hook contract lock for %s: %w", conn.Name(), err)
			s.health.SetGuardrail(StateError, teardownErr.Error(), nil)
			return teardownErr
		}
		connector.ClearActiveConnector(s.currentConfig().DataDir)
		RemoveConnectorRulePackOverrides(conn.Name())
		if connectorOff {
			s.health.SetGuardrail(StateDisabled, fmt.Sprintf("connector %s disabled; its hooks were removed", conn.Name()), nil)
			fmt.Fprintf(os.Stderr, "[guardrail] connector %s disabled (guardrail.connectors.%s.enabled=false) — hooks removed\n", conn.Name(), conn.Name())
			<-ctx.Done()
			return nil
		}
	} else if guardianManagedLifecycle {
		fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise: skipping connector setup/teardown for %s; hooks are installed and repaired by the enterprise hook guardian\n", conn.Name())
	} else {
		support := connector.ConnectorSupportOnHostOS(conn.Name())
		if support.Status == connector.PlatformUnsupported {
			err := fmt.Errorf("connector %q is not supported on %s: %s", conn.Name(), runtime.GOOS, support.Reason)
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return err
		}
		if support.Status == connector.PlatformPreview {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s is preview on %s: %s\n", conn.Name(), runtime.GOOS, support.Reason)
		}
		singleRollback, err = s.prepareSingleConnectorSetupTransaction(
			ctx, registry, setupOpts, conn, apiToken, proxyAddr, apiAddr,
		)
		if err != nil {
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return err
		}
		failSetup := func(surface string, cause error) error {
			failed := s.failGuardrailWithRollback(ctx, setupOpts, conn, surface, cause, singleRollback)
			return restoreSingleConnectorSetupPoint(ctx, singleRollback, failed)
		}
		// Both branches below treat any failure to reach a verified
		// post-Setup state as fail-loud: rollback, surface
		// Guardrail=Error, and return so the operator sees the failure
		// rather than booting into a connector that will exit-127 on
		// every hook invocation. A Setup() error is strictly more
		// severe than "Setup succeeded but a hook script went missing"
		// — handling them asymmetrically (one fatal, one warning)
		// inverted operator expectations, so both paths now exit the
		// guardrail goroutine with the wrapped error via the shared
		// failGuardrailWithRollback helper.
		// The only configured connector waits out an agent that holds its
		// settings file open, as each connector of a roster does: a
		// Windows upgrade with only Claude Code set up rolled back on a
		// 3 s hold (GAP-2567, the single-connector twin of GAP-2524).
		err := singleConnectorSetup(ctx, conn, setupOpts)
		err = retrySetupWhileSettingsBusy(ctx, conn.Name(), err, func() {
			s.health.SetGuardrail(StateStarting, "", map[string]interface{}{
				"setup_connector": conn.Name(),
				"setup_step":      1,
				"setup_total":     1,
				"setup_busy":      true,
			})
		}, func() error {
			return singleConnectorSetup(ctx, conn, setupOpts)
		})
		if err != nil {
			return failSetup("setup", fmt.Errorf("connector %s setup failed: %w", conn.Name(), err))
		}
		// Post-Setup verification: every owned hook script the
		// connector said it would write MUST exist on disk before
		// we mark the connector active. Without this check, a
		// silent partial install (Setup returns nil but
		// writeHookScriptsCommonWithFailMode never reached its
		// for-loop, or another goroutine deleted the freshly
		// written script) ships a connector whose every hook
		// invocation will exit 127 ("command not found") — the
		// exact symptom we hit during the claudecode → codex
		// switch. Fail loud here and try one targeted hook-writer
		// retry so the operator either sees the error or gets a
		// self-healing install.
		if err := verifyHookScriptsOrRetry(ctx, setupOpts, conn); err != nil {
			return failSetup("hook verification", err)
		}
		if err := verifyEffectiveHookRegistration(setupOpts, conn); err != nil {
			return failSetup("registration verification", err)
		}
		// Plan A4 / S0.12: refuse to start when the connector advertises
		// no usable upstream provider for a proxy-bound data path.
		// Without this, the gateway would accept agent traffic and fail
		// every request once it tries to dial a non-existent upstream —
		// far better to crash at boot where the operator sees the
		// misconfiguration immediately.
		//
		// Codex and Claude Code observability-only mode is intentionally
		// different: the proxy listener does not bind and the agent talks
		// directly to its native SSO/API upstream. There is no DefenseClaw
		// proxy upstream to validate, so probing here would reject valid
		// SSO-only installs before telemetry can start.
		if probe, ok := conn.(connector.ProviderProbe); ok && shouldRunProviderProbeForConnector(conn, &s.currentConfig().Guardrail) {
			count, err := probe.HasUsableProviders()
			if err != nil {
				return failSetup("provider verification", fmt.Errorf("connector %s reports no usable providers: %w (set guardrail.allow_empty_providers=true to override)", conn.Name(), err))
			}
			if count == 0 {
				return failSetup("provider verification", fmt.Errorf("connector %s reports zero usable providers; refusing to start (set guardrail.allow_empty_providers=true to override)", conn.Name()))
			}
			fmt.Fprintf(os.Stderr, "[guardrail] provider probe ok: %s reports %d usable upstream(s)\n", conn.Name(), count)
		}
		if err := s.saveSingleConnectorReadyState(ctx, setupOpts, conn, singleRollback); err != nil {
			return err
		}
	}
	if s.currentConfig().Guardrail.Enabled {
		// Publish only after the connector has reached its verified ready state
		// (or the enterprise guardian has assumed lifecycle ownership).
		publishConnectorRulePackOverrides(conn.Name(), compiledConnectorRules)
	}

	s.health.RetainConnectors(conn.Name())
	s.health.SetConnector(conn.Name(), conn.ToolInspectionMode(), conn.SubprocessPolicy())

	proxy, err := NewGuardrailProxy(
		&s.currentConfig().Guardrail,
		&s.currentConfig().CiscoAIDefense,
		s.logger,
		s.health,
		s.store,
		s.currentConfig().DataDir,
		apiToken,
		s.notify,
		rp,
		s.currentConfig().ResolveLLM("guardrail.judge"),
		conn,
	)
	if webhooks := s.webhooksSnapshot(); err == nil && webhooks != nil {
		proxy.SetWebhookDispatcher(webhooks)
	}
	if err == nil && proxy != nil {
		proxy.SetSecureClientIntegration(s.currentConfig().SecureClientIntegration())
		proxy.SetEmergencyStop(s.emergencyStop)
		proxy.SetModelRouter(s.modelRouter)
		s.setGuardrailProxy(proxy)
		defer s.setGuardrailProxy(nil)
		proxy.SetDefaultAgentName(string(s.currentConfig().Claw.Mode))
		proxy.SetDefaultPolicyID(s.currentConfig().Guardrail.Mode)
		proxy.SetConnectorSwitchState(registry, setupOpts)
		proxy.SetHILTApprovalManager(s.hilt)
		proxy.SetNotifier(s.osNotifier)
		// In managed_enterprise mode, replace the proxy's opensource
		// AID client (constructed by NewGuardrailProxy from the same
		// CiscoAIDefenseConfig) with the token-authenticated managed
		// variant, and flip the merge dispatch to mergeVerdictsManaged.
		// Fail-closed: if the managed cloud auth provider can't
		// initialize, remote inspection stays disabled entirely.
		if s.currentConfig().ManagedAIDOnly() {
			proxy.SetManagedInspection(true, s.newManagedInspector(ctx, "proxy remote inspection disabled"))
			// AID-only posture: every local detector (guardrail regex,
			// CodeGuard/ClawShield) and explicit local policy (static
			// block/allow, MCP block, block-list, approval, multi-turn,
			// judge) is disabled across proxy/hook/router lanes. Cisco AI
			// Defense is the sole decision-maker; requests it cannot decide
			// (AID down/timeout/unwired) fail open. Log once at boot so
			// operators see the posture in the sidecar log.
			fmt.Fprintln(os.Stderr, "[guardrail] managed_enterprise: local detections disabled; Cisco AI Defense authoritative (fail-open on AID unavailable)")
		}
		// Start connector hook self-heal before the observability-only
		// short-circuit below. Hook-native connectors (codex, claudecode,
		// cursor, ...) never reach proxy.Run, so the guard MUST be started
		// here to cover both the observability and proxy-bound paths. The
		// guard goroutine stops when ctx is cancelled.
		if s.currentConfig().Guardrail.Enabled && s.currentConfig().Guardrail.HookSelfHeal && !guardianManagedLifecycle {
			guard := proxy.StartHookConfigGuard(ctx, conn, setupOpts, s.bindHookRuntimePolicyResolver)
			if guard != nil {
				s.registerHookConfigGuard(guard)
				defer func() {
					s.unregisterHookConfigGuard(guard)
					guard.Stop()
				}()
			}
		}
	}
	if err != nil {
		s.health.SetGuardrail(StateError, err.Error(), nil)
		fmt.Fprintf(os.Stderr, "[guardrail] init error: %v\n", err)
		if !s.currentConfig().Guardrail.Enabled {
			s.health.SetGuardrail(StateDisabled, "", nil)
			<-ctx.Done()
			return nil
		}
		<-ctx.Done()
		return err
	}

	// Direct-upstream short-circuit. Hook/policy-native connectors never bind
	// the proxy listener: Setup has already installed their lifecycle bridge
	// and telemetry, and action-mode enforcement is returned through that
	// native hook surface.
	//
	// We still construct the GuardrailProxy above and call Setup
	// before this gate so:
	//   - connector lifecycle (provider snapshot, credential wiring)
	//     stays consistent across modes,
	//   - the operator can flip enforcement on at runtime by editing
	//     config.yaml and restarting (no rebuild needed),
	//   - subsystem health surfaces a single source of truth in the
	//     CLI status and /api/v1/status JSON.
	//
	// The API server (runAPI) runs in a separate goroutine and is
	// unaffected by this gate — hook ingest and the OTLP-HTTP
	// receiver added in a follow-up commit continue to accept
	// telemetry on the API port. Block on ctx.Done() to keep the
	// goroutine alive until shutdown, mirroring the existing
	// !cfg.Guardrail.Enabled path in proxy.go (lines 313-318).
	if !proxyShouldBindForConnector(conn, &s.currentConfig().Guardrail) {
		// The mode, enforcement and summary come from the live configuration
		// generation at every publication, so the Guardrail status block
		// follows a hot guardrail.mode change like the Connector Mode section
		// does instead of keeping the boot-time mode (GAP-0905).
		modeDetails := func() (policyMode string, enforcementEnabled bool, summary, surface string) {
			policyMode = s.liveGuardrailMode(conn.Name())
			enforcementEnabled = policyMode == "action"
			summary = "observability-only (no proxy binding)"
			surface = "agent_lifecycle_hooks"
			if enforcementEnabled {
				summary = "hook enforcement (no proxy binding)"
			}
			return policyMode, enforcementEnabled, summary, surface
		}
		policyMode, enforcementEnabled, _, _ := modeDetails()
		if guardianManagedLifecycle {
			publishHealth := func() {
				policyMode, enforcementEnabled, summary, surface := modeDetails()
				covered, status := managedGuardianCoversConnectors(s.currentConfig().DataDir, []string{conn.Name()})
				if s.currentConfig().StandaloneEnterprise() {
					covered, status = managedGuardianStandaloneCoverage(s.currentConfig().DataDir)
				}
				state := StateStarting
				verifiedEnforcement := false
				hint := "awaiting a trusted enterprise hook guardian authorization record"
				if covered {
					state = StateRunning
					verifiedEnforcement = enforcementEnabled
					hint = "connector uses an agent-native lifecycle surface; local guardrail proxy is not in the LLM data path"
				}
				detail := map[string]interface{}{
					"summary":             summary,
					"connector":           conn.Name(),
					"mode":                policyMode,
					"data_path":           "direct-to-upstream",
					"policy_mode":         policyMode,
					"enforcement_enabled": verifiedEnforcement,
					"enforcement_surface": surface,
					"proxy_port":          "closed",
					"hint":                hint,
					"lifecycle_manager":   "enterprise_hook_guardian",
					"guardian_verified":   covered,
				}
				s.addStandaloneAIDefenseHealth(detail)
				s.health.SetGuardrail(state, status, detail)
			}
			publishHealth()
			fmt.Fprintf(os.Stderr, "[guardrail] direct-upstream mode: %s policy_mode=%s enforcement=%t — awaiting enterprise hook guardian verification\n", conn.Name(), policyMode, enforcementEnabled)
			ticker := time.NewTicker(guardrailHealthRefreshInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
					publishHealth()
				}
			}
		}
		publishHealth := func() {
			if !s.currentConfig().Guardrail.Enabled {
				// guardrail.enabled=false: the teardown above removed the
				// hooks, so nothing enforces or observes through them. A
				// running state made doctor call the just-restarted gateway
				// stale (GAP-2511); the multi-connector boot and the proxy
				// path already report disabled.
				s.health.SetGuardrail(StateDisabled, "", nil)
				return
			}
			policyMode, enforcementEnabled, summary, surface := modeDetails()
			detail := map[string]interface{}{
				"summary":             summary,
				"connector":           conn.Name(),
				"mode":                policyMode,
				"data_path":           "direct-to-upstream",
				"policy_mode":         policyMode,
				"enforcement_enabled": enforcementEnabled,
				"enforcement_surface": surface,
				"proxy_port":          "closed",
				"hint":                "connector uses an agent-native lifecycle surface; local guardrail proxy is not in the LLM data path",
				"lifecycle_manager":   lifecycleManagerForConnector(s.currentConfig(), conn),
			}
			if len(singleRollback.agentSettingsRefused) > 0 {
				detail[GuardrailAgentSettingsRefused] = singleRollback.agentSettingsRefused
			}
			s.health.SetGuardrail(StateRunning, "", detail)
		}
		publishHealth()
		fmt.Fprintf(os.Stderr, "[guardrail] direct-upstream mode: %s policy_mode=%s enforcement=%t — proxy port intentionally not bound\n", conn.Name(), policyMode, enforcementEnabled)
		s.republishGuardrailOnModeChange(ctx, func() string { return s.liveGuardrailMode(conn.Name()) }, publishHealth)
		return nil
	}
	return proxy.Run(ctx)
}

func (s *Sidecar) waitForConnectorSetup(ctx context.Context) error {
	// A host with no connector configured is a boot path too: a 1.0.4 host
	// whose last connector was dropped can still hold the OpenHands/OmniGent
	// lock entries and stubs (GAP-2018). Their teardown needs no registry.
	s.removeRemovedConnectorLeftovers(ctx, nil)
	if err := s.reconcileUnconfiguredConnectors(ctx, nil); err != nil {
		if s.health != nil {
			s.health.SetGuardrail(StateError, err.Error(), nil)
		}
		return err
	}
	details := map[string]interface{}{
		"summary": "no connector configured; run defenseclaw setup for a connector",
	}
	if s.health != nil {
		s.health.SetGuardrail(StateDisabled, "no connector configured", details)
	}
	fmt.Fprintln(os.Stderr, "[guardrail] no connector configured; guardrail connector boot is idle until setup runs")
	<-ctx.Done()
	return nil
}

// reconcileUnconfiguredConnectors tears down the persisted active set when
// the operator removes the final connector from configuration. Both guardrail
// boot paths short-circuit through waitForConnectorSetup when configuration is
// empty, so this reconciliation must happen before the idle wait; otherwise
// the final connector's host-agent files remain installed forever.
//
// A connector whose cleanup cannot be verified remains in active state so a
// later boot retries it. Successfully cleaned connectors also lose their hook
// contract lock entries through teardownRemovedConnectors.
func (s *Sidecar) reconcileUnconfiguredConnectors(ctx context.Context, registry *connector.Registry) error {
	if s == nil || s.currentConfig() == nil || strings.TrimSpace(s.currentConfig().DataDir) == "" {
		return nil
	}
	previous := connector.LoadActiveConnectors(s.currentConfig().DataDir)
	if len(previous) == 0 {
		return nil
	}
	if registry == nil {
		registry = connector.NewDefaultRegistry()
		if s.currentConfig().PluginDir != "" {
			if err := registry.DiscoverPlugins(s.currentConfig().PluginDir); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] plugin discovery during teardown: %v\n", err)
			}
		}
	}
	// The OpenClaw paths and the separate-user layout: removing the last
	// connector must also delete the published plugin credential
	// (rel-1-0-10 GAP-0083).
	opts := withOpenClawSetupOpts(connector.SetupOpts{
		DataDir:           s.currentConfig().DataDir,
		ProxyAddr:         guardrailListenAddr(s.currentConfig().Guardrail.Port, s.currentConfig().Guardrail.Host),
		APIAddr:           apiListenAddr(s.currentConfig()),
		WorkspaceDir:      s.currentConfig().ConnectorWorkspaceDir(),
		ManagedEnterprise: managed.IsManagedEnterprise(s.currentConfig().DeploymentMode),
	}, s.currentConfig())
	failed, dropped, why := teardownRemovedConnectorsWhy(registry, previous, nil, opts, opts.WorkspaceDir, ctx)
	for _, name := range dropped {
		s.auditDroppedConnectorState(name, "removed")
	}
	s.removeCreatedDirsOfRemoved(registry, previous, nil, failed)
	if len(failed) == 0 {
		connector.ClearActiveConnector(s.currentConfig().DataDir)
		return nil
	}
	if err := connector.SaveActiveConnectors(s.currentConfig().DataDir, failed); err != nil {
		return fmt.Errorf("persist connectors awaiting teardown retry: %w", err)
	}
	return fmt.Errorf("connector teardown incomplete for: %s", connectorTeardownCauses(failed, why))
}

// runGuardrailMulti is the multi-connector boot loop. It activates ONLY when
// the operator configured more than one connector (guardrail.connectors has
// >1 entry); the guarded dispatch in Run() keeps every single-connector
// install on the unchanged runGuardrail path.
//
// Scope (WU6c, Option 1 — boot-lifecycle):
//   - Multi-connector is HOOK-ONLY. A fail-fast guard rejects boot if any
//     configured connector requires a proxy binding (a single process can
//     bind only one guardrail proxy port), so this loop never binds the
//     proxy and runs in observability-only mode: hooks + OTel + audit flow
//     through the always-on API server (runAPI), agents talk directly to
//     their native upstreams.
//   - Per-connector failure isolation (DN1): one connector's setup/verify
//     failure is logged, rolled back for that connector only, and the loop
//     continues. Boot fails as a whole only if EVERY connector fails.
//   - Rule packs are loaded/validated per connector through a shared
//     RulePackCache so connectors sharing a profile read disk once, and each
//     connector's compiled rule set is registered via
//     ApplyConnectorRulePackOverrides so its hook lane scans against its OWN
//     EffectiveRulePackDir at runtime (per-connector parity with
//     single-connector mode — see ScanAllRulesForConnector).
//
// Remaining global override: ApplyLocalPatternsOverride mutates the
// process-global local-pattern lists used by the PROXY lane
// (scanLocalPatterns). That lane only runs for proxy-binding connectors, and
// multi-connector mode is hook-only (the fail-fast guard above rejects any
// proxy-binding connector), so the proxy local-pattern globals are never
// consumed here — there is no per-connector divergence to reconcile. The
// hook lane (the only lane active in multi) uses the per-connector rule sets
// described above.
func (s *Sidecar) runGuardrailMulti(ctx context.Context) error {
	s.beginPerUserConnectorHookSetup()
	if s.currentConfig() == nil || !s.currentConfig().HasConnectorConfigured() {
		return s.waitForConnectorSetup(ctx)
	}

	// NewSidecar has already strictly loaded and published the global pack.
	// Per-connector candidates are loaded only by the isolated setup loop.
	if s.activeRulePack() == nil {
		return fmt.Errorf("multi-connector boot: validated global rule pack is unavailable")
	}

	// Route plugin-loader rejections into the audit pipeline before any
	// DiscoverPlugins runs — identical to the single-connector path.
	wirePluginAuditEmitter()

	registry := connector.NewDefaultRegistry()
	if s.currentConfig().PluginDir != "" {
		if err := registry.DiscoverPlugins(s.currentConfig().PluginDir); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] plugin discovery: %v\n", err)
		}
	}
	s.migrateRetiredConnectorState(ctx, registry)
	s.removeRemovedConnectorLeftovers(ctx, registry)
	s.reportUnrebasedRulePacks(ctx)
	s.reportBrokenCustomRulePacks(ctx)

	// configured is every connector in guardrail.connectors. names is the
	// ENABLED subset: a connector explicitly disabled via
	// `guardrail disable --connector X` (guardrail.connectors.X.enabled =
	// false) is dropped here so it never gets set up and — because it was
	// in the previous active set — the set-difference teardown below
	// removes its hooks. This is the per-connector analog of the global
	// `guardrail disable` teardown, scoped to one connector. EffectiveEnabled
	// defaults to true, so a connector with no explicit override is
	// unaffected and single-connector installs never reach this path.
	configured := s.currentConfig().ActiveConnectors()
	_, names, disabledNames := s.currentConfig().GuardrailBootSet()
	for _, name := range disabledNames {
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s disabled (guardrail.connectors.%s.enabled=false) — excluded from active set; teardown will run\n", name, name)
	}

	// Resolve every enabled connector up front. An unknown connector
	// name is an operator typo and aborts boot (fail fast) — silently
	// dropping it would route that agent's traffic through nothing.
	conns := make([]connector.Connector, 0, len(names))
	for _, name := range names {
		conn, err := resolveActiveConnector(registry, strings.ToLower(strings.TrimSpace(name)), "guardrail")
		if err != nil {
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return fmt.Errorf("multi-connector boot: %w", err)
		}
		conns = append(conns, conn)
	}

	// Fail-fast proxy guard: multi-connector mode is hook-only. A single
	// process can bind only one guardrail proxy port, so a proxy-binding
	// connector in the set is a configuration error we surface at boot
	// rather than silently dropping enforcement for it.
	for _, conn := range conns {
		if proxyShouldBindForConnector(conn, &s.currentConfig().Guardrail) {
			err := fmt.Errorf("multi-connector mode supports hook-only connectors; %q requires a proxy binding and cannot share a process with other connectors", conn.Name())
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return err
		}
	}

	apiAddr := apiListenAddr(s.currentConfig())
	proxyAddr := guardrailListenAddr(s.currentConfig().Guardrail.Port, s.currentConfig().Guardrail.Host)

	// Synthesize a first-boot gateway token once for all connectors — the
	// token is baked into every connector's hook scripts and is the shared
	// secret the API server authenticates inbound hooks against.
	apiToken, needed := masterGatewayToken(s.currentConfig())
	if needed {
		tok, err := EnsureGatewayToken(filepath.Join(s.currentConfig().DataDir, ".env"), openClawGatewayTokens(&s.currentConfig().Gateway)...)
		if err != nil {
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return fmt.Errorf("first-boot gateway token: %w", err)
		}
		next := cloneConfig(s.currentConfig())
		next.Gateway.Token = tok
		s.publishConfig(next)
		apiToken = tok
		_ = os.Setenv("DEFENSECLAW_GATEWAY_TOKEN", tok)
	}

	if managed.IsManagedEnterprise(s.currentConfig().DeploymentMode) {
		return s.runManagedEnterpriseMultiHookGuardrail(ctx, registry, conns, apiToken, proxyAddr, apiAddr)
	}

	// A pre-transaction runtime may contain an old lock-only registration that
	// is absent from both the authoritative active roster and current config.
	// Reconcile that orphan before capturing the requested setup transaction:
	// otherwise every later exact-lock readiness check fails while the stale
	// host hook remains live. This recovery commits only after the connector's
	// normal teardown and VerifyClean paths prove the recorded location clean.
	if err := reconcileOrphanedConnectorRegistrations(
		ctx,
		registry,
		s.currentConfig().DataDir,
		names,
		orphanConnectorReconcileOps{
			resolveOpts: func(conn connector.Connector) (connector.SetupOpts, error) {
				return s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
			},
			clearLock:    connector.ClearHookContractLockEntry,
			workspaceDir: s.currentConfig().ConnectorWorkspaceDir(),
			audit: func(name string) {
				s.auditDroppedConnectorState(name, "lock-only")
			},
		},
	); err != nil {
		reconcileErr := fmt.Errorf("reconcile orphaned connector registration: %w", err)
		s.health.SetGuardrail(StateError, reconcileErr.Error(), nil)
		return reconcileErr
	}

	// Set-difference teardown: any connector active on a previous boot but
	// absent from the current set is torn down once, before setup. Uses a
	// base opts carrying just the fields Teardown needs.
	baseOpts := withOpenClawSetupOpts(connector.SetupOpts{DataDir: s.currentConfig().DataDir, ProxyAddr: proxyAddr, APIAddr: apiAddr}, s.currentConfig())
	previous := connector.LoadActiveConnectors(s.currentConfig().DataDir)
	var failedRemoved []string
	var removedWhy map[string]string
	setupSeed := multiConnectorSetupTransaction{}
	if s.currentConfig().Guardrail.Enabled {
		activeState, err := connector.CaptureActiveConnectorStateSnapshot(s.currentConfig().DataDir)
		if err != nil {
			return fmt.Errorf("capture pre-removal active connector state: %w", err)
		}
		hookLockState, err := connector.CaptureHookContractLockSnapshot(s.currentConfig().DataDir)
		if err != nil {
			return fmt.Errorf("capture pre-removal hook contract lock: %w", err)
		}
		setupSeed.activeState = activeState
		setupSeed.hookLockState = hookLockState
		candidates, unavailable, _, unavailableWhy := s.removedConnectorRollbackCandidates(
			registry, previous, names, apiToken, proxyAddr, apiAddr, hookLockState,
		)
		removed, teardownFailed, teardownWhy := teardownRemovedConnectorCandidates(candidates, ctx, func(conn connector.Connector, priorOpts connector.SetupOpts) error {
			if containsFold(configured, conn.Name()) {
				return nil // Disabled connectors keep their cached-path tombstones.
			}
			return removeTeardownHookFiles(registry, conn, configured, priorOpts)
		})
		setupSeed.removed = removed
		failedRemoved = append(unavailable, teardownFailed...)
		removedWhy = maps.Clone(unavailableWhy)
		maps.Copy(removedWhy, teardownWhy)
	} else {
		var dropped []string
		failedRemoved, dropped, removedWhy = teardownRemovedConnectorsWhy(registry, previous, names, baseOpts, s.currentConfig().ConnectorWorkspaceDir(), ctx, configured)
		for _, name := range dropped {
			s.auditDroppedConnectorState(name, "removed")
		}
	}
	s.removeCreatedDirsOfRemoved(registry, previous, configured, failedRemoved)

	// Disabled short-circuit: tear every configured connector down, clear
	// persisted state, and idle until shutdown.
	if !s.currentConfig().Guardrail.Enabled {
		failedTeardown := append([]string(nil), failedRemoved...)
		if removedWhy == nil {
			removedWhy = map[string]string{}
		}
		for _, conn := range conns {
			teardownErr := conn.Teardown(ctx, baseOpts)
			if teardownErr != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] connector %s teardown: %v\n", conn.Name(), teardownErr)
			}
			if err := verifyConnectorRemoved(conn, baseOpts, teardownErr); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: teardown of %s left stale state: %v\n", conn.Name(), err)
				failedTeardown, removedWhy[conn.Name()] = append(failedTeardown, conn.Name()), err.Error()
				continue
			}
			if err := connector.ClearHookContractLockEntry(s.currentConfig().DataDir, conn.Name()); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: clear hook contract lock for %s: %v\n", conn.Name(), err)
				failedTeardown, removedWhy[conn.Name()] = append(failedTeardown, conn.Name()), err.Error()
				continue
			}
			RemoveConnectorRulePackOverrides(conn.Name())
		}
		if len(failedTeardown) == 0 {
			connector.ClearActiveConnector(s.currentConfig().DataDir)
		} else if err := connector.SaveActiveConnectors(s.currentConfig().DataDir, failedTeardown); err != nil {
			persistErr := fmt.Errorf(
				"save connectors awaiting teardown retry (%s): %w",
				strings.Join(failedTeardown, ", "),
				err,
			)
			s.health.SetGuardrail(StateError, persistErr.Error(), nil)
			return persistErr
		}
		if len(failedTeardown) > 0 {
			teardownErr := fmt.Errorf("connector teardown incomplete for: %s", connectorTeardownCauses(failedTeardown, removedWhy))
			s.health.SetGuardrail(StateError, teardownErr.Error(), nil)
			return teardownErr
		}
		s.health.RetainConnectors()
		s.health.SetGuardrail(StateDisabled, "", nil)
		fmt.Fprintf(os.Stderr, "[guardrail] guardrail disabled — tore down %d configured connector(s)\n", len(conns))
		<-ctx.Done()
		return nil
	}

	// All-disabled guard: the global guardrail is still enabled, but every
	// configured connector was individually disabled
	// (`guardrail disable --connector X` for each). The set-difference
	// teardown above already removed their hooks; persist the now-empty
	// active set so the next boot starts clean, report the state honestly,
	// and idle. Without this we would fall through to the "all connectors
	// failed setup" error below, which would misreport a deliberate
	// per-connector disable as a boot failure.
	if len(conns) == 0 {
		if err := connector.SaveActiveConnectors(s.currentConfig().DataDir, failedRemoved); err != nil {
			persistErr := fmt.Errorf(
				"save connectors awaiting teardown retry (%s): %w",
				strings.Join(failedRemoved, ", "),
				err,
			)
			if rollbackErr := rollbackMultiConnectorPublication(ctx, setupSeed); rollbackErr != nil {
				persistErr = fmt.Errorf("%w; removed-connector rollback incomplete: %v", persistErr, rollbackErr)
			}
			s.health.SetGuardrail(StateError, persistErr.Error(), nil)
			return persistErr
		}
		if len(failedRemoved) > 0 {
			teardownErr := fmt.Errorf("connector teardown incomplete for: %s", connectorTeardownCauses(failedRemoved, removedWhy))
			s.health.SetGuardrail(StateError, teardownErr.Error(), nil)
			return teardownErr
		}
		s.health.RetainConnectors()
		s.health.SetGuardrail(StateDisabled, "all configured connectors are individually disabled", nil)
		fmt.Fprintf(os.Stderr, "[guardrail] all %d configured connector(s) disabled per-connector — none active; idle until shutdown\n", len(configured))
		<-ctx.Done()
		return nil
	}

	// Per-connector setup with failure isolation (DN1). Each connector's
	// rule pack is loaded/validated through the shared cache so connectors
	// sharing a profile read disk once.
	cache := guardrail.NewRulePackCache()
	setupSeed.publishSetupProgress = true
	setupTransaction, setupErr := s.setupConnectorsIsolatedTransaction(
		ctx, conns, apiToken, proxyAddr, apiAddr, cache, setupSeed,
	)
	if setupErr != nil {
		if len(setupTransaction.removed) > 0 {
			if rollbackErr := rollbackMultiConnectorPublication(ctx, setupTransaction); rollbackErr != nil {
				setupErr = fmt.Errorf("%w; removed-connector rollback incomplete: %v", setupErr, rollbackErr)
			}
		}
		s.health.SetGuardrail(StateError, setupErr.Error(), nil)
		return setupErr
	}
	succeeded := setupTransaction.succeeded

	// Persist the set that actually came up, plus the registrations a
	// refusal kept, so the next boot's set-difference teardown is accurate.
	persisted := append(append([]string(nil), succeeded...), failedRemoved...)
	persisted = append(persisted, setupTransaction.keptRegistrations...)
	if err := s.publishMultiConnectorReadyState(ctx, setupTransaction, persisted, failedRemoved); err != nil {
		return err
	}

	// Every connector failing is a real boot failure — surface it loudly
	// rather than idling on a gateway that protects nothing.
	if len(succeeded) == 0 {
		err := fmt.Errorf("multi-connector boot: all %d configured connectors failed setup", len(conns))
		if refused := setupTransaction.admissionRefused; len(refused) == len(conns) && !setupTransaction.releaseRefused {
			err = &hookContractAdmissionRefusal{connectors: refused, err: fmt.Errorf(
				"%w: multi-connector boot: all %d configured connectors were refused: %s (rerun discovery/setup to refresh the lock; see the gateway log for each connector)",
				ErrHookContractAdmission, len(conns), strings.Join(refused, ", "),
			)}
		}
		s.health.SetGuardrail(StateError, err.Error(), guardrailFailureDetails(err))
		return err
	}

	publishedOpts := make(map[string]connector.SetupOpts, len(setupTransaction.applied))
	for _, entry := range setupTransaction.applied {
		publishedOpts[entry.conn.Name()] = entry.opts
	}
	hookGuards, err := s.startMultiHookConfigGuards(ctx, registry, succeeded, apiToken, proxyAddr, apiAddr, publishedOpts)
	if err != nil {
		s.health.SetGuardrail(StateError, err.Error(), nil)
		return err
	}
	defer stopHookConfigGuards(hookGuards)

	// Health: register every connector that came up so each appears in the
	// roster with its own live counters, then mark the first (sorted) as the
	// primary surfaced in the back-compat singular Connector field.
	s.health.RetainConnectors(succeeded...)
	for _, name := range succeeded {
		if c, ok := registry.Get(name); ok {
			s.health.RegisterConnector(c.Name(), c.ToolInspectionMode(), c.SubprocessPolicy())
		}
	}
	if primary, ok := registry.Get(succeeded[0]); ok {
		s.health.SetConnector(primary.Name(), primary.ToolInspectionMode(), primary.SubprocessPolicy())
	}
	notStarted := connectorsNotStarted(conns, succeeded)
	// Modes come from the live configuration generation at every
	// publication so a hot guardrail.mode change reaches status (GAP-0905).
	liveModes := func() (map[string]string, bool) {
		connectorModes := make(map[string]string, len(succeeded))
		anyEnforcement := false
		for _, name := range succeeded {
			mode := s.liveGuardrailMode(name)
			connectorModes[name] = mode
			anyEnforcement = anyEnforcement || mode == "action"
		}
		return connectorModes, anyEnforcement
	}
	publishHealth := func() {
		connectorModes, anyEnforcement := liveModes()
		guardrailDetails := map[string]interface{}{
			"summary":             fmt.Sprintf("multi-connector direct-upstream mode (%d active)", len(succeeded)),
			"connectors":          succeeded,
			"connector_modes":     connectorModes,
			"enforcement_enabled": anyEnforcement,
			"proxy_port":          "closed",
			"hint":                "hook/policy connectors enforce through agent-native lifecycle surfaces; the local guardrail proxy is not in the LLM data path",
		}
		// A configured connector whose setup failed is not enforced until the
		// next start; status says so instead of only leaving it out (GAP-1714).
		if len(notStarted) > 0 {
			guardrailDetails["connectors_not_started"] = notStarted
		}
		if len(setupTransaction.agentSettingsRefused) > 0 {
			guardrailDetails[GuardrailAgentSettingsRefused] = setupTransaction.agentSettingsRefused
		}
		if reasons := setupTransaction.notStartedReasonsFor(notStarted); len(reasons) > 0 {
			guardrailDetails[GuardrailNotStartedReasons] = reasons
		}
		if repairs := setupTransaction.notStartedRepairsFor(notStarted); len(repairs) > 0 {
			guardrailDetails[GuardrailNotStartedRepairs] = repairs
		}
		s.health.SetGuardrail(StateRunning, "", guardrailDetails)
	}
	publishHealth()
	// The hook path may now use the published per-connector rule packs for
	// successful setups. Skips remain denied until a new process starts.
	s.health.finishConnectorSetup(succeeded, notStarted)
	_, anyEnforcement := liveModes()
	fmt.Fprintf(os.Stderr, "[guardrail] multi-connector direct-upstream mode: %d active connector(s): %s; enforcement=%t — proxy port intentionally not bound\n", len(succeeded), strings.Join(succeeded, ", "), anyEnforcement)
	s.republishGuardrailOnModeChange(ctx, func() string {
		connectorModes, _ := liveModes()
		return fmt.Sprint(connectorModes)
	}, publishHealth)
	return nil
}

func (s *Sidecar) runManagedEnterpriseMultiHookGuardrail(ctx context.Context, registry *connector.Registry, conns []connector.Connector, apiToken, proxyAddr, apiAddr string) error {
	if !s.currentConfig().Guardrail.Enabled {
		for _, conn := range conns {
			if conn != nil {
				RemoveConnectorRulePackOverrides(conn.Name())
			}
		}
		connector.ClearActiveConnector(s.currentConfig().DataDir)
		s.health.SetGuardrail(StateDisabled, "guardrail disabled; enterprise hook guardian owns hook removal", map[string]interface{}{
			"connectors":        connectorNames(conns),
			"lifecycle_manager": "enterprise_hook_guardian",
		})
		fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise: guardrail disabled; enterprise hook guardian owns hook removal for %d connector(s)\n", len(conns))
		<-ctx.Done()
		return nil
	}
	if len(conns) == 0 {
		if err := connector.SaveActiveConnectors(s.currentConfig().DataDir, nil); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] save active connector set: %v\n", err)
		}
		s.health.SetGuardrail(StateDisabled, "all configured connectors are individually disabled", map[string]interface{}{
			"lifecycle_manager": "enterprise_hook_guardian",
		})
		fmt.Fprintln(os.Stderr, "[guardrail] managed_enterprise: all configured connector(s) disabled; enterprise hook guardian owns hook removal")
		<-ctx.Done()
		return nil
	}

	// The Secure Client profile disables the local detectors, so remote
	// inspection is all that stands between a tool call and its upstream,
	// and a build with no credential factory can never reach it. The
	// standalone profile decides locally and needs no cloud provider.
	if s.currentConfig().ManagedAIDOnly() {
		if !cloudreg.Registered() {
			err := fmt.Errorf(
				"managed_enterprise requires managed-cloud support: %w",
				cloudreg.ErrNoProviderRegistered,
			)
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return err
		}
		// A registered factory that fails now may only be waiting on the
		// local agent, so probe once and report rather than refuse.
		if _, err := s.ensureCMIDProvider(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise: inspection unavailable at boot: %v\n", err)
		}
	}

	type managedConnectorRegistration struct {
		conn connector.Connector
		opts connector.SetupOpts
	}
	registrations := make([]managedConnectorRegistration, 0, len(conns))
	for _, conn := range conns {
		opts, setupErr := s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
		if setupErr != nil {
			err := fmt.Errorf("connector %s scoped hook token: %w", conn.Name(), setupErr)
			s.health.SetGuardrail(StateError, err.Error(), nil)
			return err
		}
		registrations = append(registrations, managedConnectorRegistration{conn: conn, opts: opts})
	}

	cache := guardrail.NewRulePackCache()
	succeeded := make([]string, 0, len(registrations))
	for _, registration := range registrations {
		name := registration.conn.Name()
		rp, loadErr := loadConnectorRulePack(cache, s.currentConfig(), name, "connector "+name)
		if loadErr != nil {
			RemoveConnectorRulePackOverrides(name)
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: managed connector %s rule pack rejected, skipping (other connectors unaffected): %v\n", name, loadErr)
			continue
		}
		compiled, compileErr := compileRulePackCategories(rp)
		if compileErr != nil {
			RemoveConnectorRulePackOverrides(name)
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: managed connector %s rule pack activation rejected, skipping (other connectors unaffected): %v\n", name, compileErr)
			continue
		}
		registration.conn.SetCredentials(registration.opts.APIToken)
		publishConnectorRulePackOverrides(name, compiled)
		succeeded = append(succeeded, name)
		fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise: registered %s for hook evaluation; lifecycle is owned by enterprise hook guardian\n", name)
	}
	if len(succeeded) == 0 {
		err := fmt.Errorf("managed multi-connector boot: all %d configured connectors failed rule-pack preflight", len(registrations))
		s.health.SetGuardrail(StateError, err.Error(), nil)
		return err
	}

	for _, name := range succeeded {
		if c, ok := registry.Get(name); ok {
			s.health.RegisterConnector(c.Name(), c.ToolInspectionMode(), c.SubprocessPolicy())
		}
	}
	if primary, ok := registry.Get(succeeded[0]); ok {
		s.health.SetConnector(primary.Name(), primary.ToolInspectionMode(), primary.SubprocessPolicy())
	}
	publishHealth := func() {
		// Read the mode from the live configuration generation at every
		// publication so a hot guardrail.mode change reaches status (GAP-0905).
		hookEnforcement := false
		for _, name := range succeeded {
			if s.liveGuardrailMode(name) == "action" {
				hookEnforcement = true
				break
			}
		}
		summary := fmt.Sprintf("managed enterprise hook telemetry (%d guardian-managed)", len(succeeded))
		if hookEnforcement {
			summary = fmt.Sprintf("managed enterprise hook enforcement (%d guardian-managed)", len(succeeded))
		}
		covered, status := managedGuardianCoversConnectors(s.currentConfig().DataDir, succeeded)
		if s.currentConfig().StandaloneEnterprise() {
			covered, status = managedGuardianStandaloneCoverage(s.currentConfig().DataDir)
		}
		state := StateStarting
		enforcementEnabled := false
		hint := "awaiting a trusted enterprise hook guardian authorization record"
		if covered {
			state = StateRunning
			enforcementEnabled = hookEnforcement
			hint = "hook-only connectors talk directly to their native upstreams; enterprise hook guardian owns installation and repair"
		}
		// One snapshot: a first inspection that lands between two reads
		// must not publish available and verified at once.
		inspectionAvailable, inspectionDetail, inspectionVerified := s.inspectionSnapshot()
		if s.currentConfig().StandaloneEnterprise() {
			// The local policy engine always inspects; AI Defense only
			// augments it, so its outage degrades rather than disables.
			// addStandaloneAIDefenseHealth publishes the AI Defense state.
			inspectionAvailable = true
		}
		detail := map[string]interface{}{
			"summary":              summary,
			"connectors":           succeeded,
			"enforcement_enabled":  enforcementEnabled,
			"inspection_available": inspectionAvailable,
			"proxy_port":           "closed",
			"hint":                 hint,
			"lifecycle_manager":    "enterprise_hook_guardian",
			"guardian_verified":    covered,
		}
		if !inspectionAvailable {
			detail["inspection_error"] = inspectionDetail
			// enforcement_enabled describes the configured hook mode, so
			// say plainly that nothing is inspecting behind it.
			detail["hint"] = "remote inspection is unreachable; tool calls are not being inspected"
		} else if !s.currentConfig().StandaloneEnterprise() {
			// Remote inspection is not proven until its first outcome (a
			// provider whose boot-time token refresh failed reads available
			// but unknown): inspection_verified says which, without changing
			// the boolean inspection_available contract.
			detail["inspection_verified"] = inspectionVerified
		}
		s.addStandaloneAIDefenseHealth(detail)
		s.health.SetGuardrail(state, status, detail)
	}
	publishHealth()
	fmt.Fprintf(os.Stderr, "[guardrail] managed_enterprise multi-connector hook mode: %d connector(s): %s — proxy port closed; enterprise hook guardian owns hook files\n", len(succeeded), strings.Join(succeeded, ", "))

	ticker := time.NewTicker(guardrailHealthRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			publishHealth()
		}
	}
}

type managedGuardianAuthorization struct {
	Version          int                                  `json:"version"`
	UpdatedAt        string                               `json:"updated_at"`
	OK               bool                                 `json:"ok"`
	TargetCount      int                                  `json:"target_count"`
	SuccessCount     int                                  `json:"success_count"`
	FailureCount     int                                  `json:"failure_count"`
	PendingCount     int                                  `json:"pending_count,omitempty"`
	ProtectedTargets []managedGuardianAuthorizationTarget `json:"protected_targets"`
}

type managedGuardianAuthorizationTarget struct {
	User      string                         `json:"user,omitempty"`
	UserHome  string                         `json:"user_home,omitempty"`
	SID       string                         `json:"sid,omitempty"`
	Connector string                         `json:"connector"`
	OK        bool                           `json:"ok"`
	Error     string                         `json:"error,omitempty"`
	Result    *enterprisehooks.InstallResult `json:"result,omitempty"`
	// UID and HomeInode are written only by the standalone Unix guardian.
	UID       int    `json:"uid,omitempty"`
	HomeInode uint64 `json:"home_inode,omitempty"`
}

const managedGuardianAuthorizationMaxBytes int64 = 4 << 20

func managedGuardianCoversConnectors(dataDir string, connectorNames []string) (bool, string) {
	return managedGuardianAuthorizationCoverage(dataDir, connectorNames, false)
}

// managedGuardianStandaloneCoverage is the standalone view of the same
// record: a user whose home or agent config the guardian cannot repair
// must not flip the whole host (and every other user) to "starting". The
// record must still be trusted, fresh and self-consistent; per-target
// failures and pending targets are reported, not fatal, and a connector
// nobody uses is not a gap. The hook socket already authorizes each user
// against their own protected targets.
func managedGuardianStandaloneCoverage(dataDir string) (bool, string) {
	return managedGuardianAuthorizationCoverage(dataDir, nil, true)
}

func managedGuardianAuthorizationCoverage(dataDir string, connectorNames []string, isolateTargets bool) (bool, string) {
	authorization, reason := readManagedGuardianAuthorization(dataDir)
	if authorization == nil {
		return false, reason
	}
	return managedGuardianAuthorizationCovers(*authorization, connectorNames, isolateTargets)
}

// readManagedGuardianAuthorization reads the trusted, fresh guardian
// authorization record, or returns why it cannot.
func readManagedGuardianAuthorization(dataDir string) (*managedGuardianAuthorization, string) {
	path := managed.HookGuardianAuthorizationPath(dataDir)
	if err := validateManagedGuardianAuthorization(path, "hook guardian authorization"); err != nil {
		return nil, err.Error()
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Sprintf("open hook guardian authorization: %v", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Sprintf("inspect hook guardian authorization: %v", err)
	}
	if !info.Mode().IsRegular() {
		return nil, "hook guardian authorization is not a regular file"
	}
	if info.Size() > managedGuardianAuthorizationMaxBytes {
		return nil, fmt.Sprintf(
			"hook guardian authorization exceeds %d bytes",
			managedGuardianAuthorizationMaxBytes,
		)
	}
	data, err := io.ReadAll(io.LimitReader(file, managedGuardianAuthorizationMaxBytes+1))
	if err != nil {
		return nil, fmt.Sprintf("read hook guardian authorization: %v", err)
	}
	if int64(len(data)) > managedGuardianAuthorizationMaxBytes {
		return nil, fmt.Sprintf(
			"hook guardian authorization exceeds %d bytes",
			managedGuardianAuthorizationMaxBytes,
		)
	}
	var authorization managedGuardianAuthorization
	// bytes.NewReader avoids the []byte → string → *strings.Reader copy pair
	// that the previous encoding did on the 4 MiB read buffer for every check.
	//
	// Version-gated schema strictness. Peek at the version field via a
	// lenient probe pass; then:
	//   * version <= currentGuardianAuthorizationVersion (1) — strict decode
	//     (DisallowUnknownFields). Same-or-older schema files must match the
	//     type contract exactly; an unrecognized field on a version==1 payload
	//     is a schema-authoring bug we want the decoder to surface.
	//   * version > current — lenient decode. Guardian-ahead-of-gateway is a
	//     supported skew direction (guardian ships in the AVC payload and can
	//     roll to a schema with an added protected_targets field before the
	//     gateway on the same host has upgraded). Unknown fields are ignored;
	//     the fields we DO consume are still validated by name below.
	//
	// This resolves the asymmetry Vineeth flagged in the PR-767 review while
	// keeping the same-version schema check green.
	const currentGuardianAuthorizationVersion = 1
	var versionProbe struct {
		Version int `json:"version"`
	}
	_ = json.Unmarshal(data, &versionProbe)
	decoder := json.NewDecoder(bytes.NewReader(data))
	if versionProbe.Version <= currentGuardianAuthorizationVersion {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(&authorization); err != nil {
		return nil, fmt.Sprintf("parse hook guardian authorization: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, "parse hook guardian authorization: trailing content"
	}
	// Accept version==0 (older files that omit the `version`
	// key — JSON decode leaves the int zero) and any version >= 1: on a
	// higher version the lenient decode above already ensured we only
	// consumed the fields we know. Negative versions are the only
	// unsupported case (malformed producer).
	if authorization.Version < 0 {
		return nil, fmt.Sprintf("hook guardian authorization has unsupported version %d", authorization.Version)
	}
	if err := managed.ValidateHookGuardianFreshness(authorization.UpdatedAt, time.Now()); err != nil {
		return nil, fmt.Sprintf("hook guardian authorization is not fresh: %v", err)
	}
	return &authorization, ""
}

// managedGuardianAuthorizationCovers checks a read record against the
// connectors the gateway serves.
func managedGuardianAuthorizationCovers(authorization managedGuardianAuthorization, connectorNames []string, isolateTargets bool) (bool, string) {
	if isolateTargets {
		// A target whose current repair failed keeps its last successful
		// row (so a user cannot unenroll by breaking their own home), so
		// protected targets lie between the successes and the successes
		// plus failures; anything else still fails closed.
		if authorization.TargetCount < 0 || authorization.SuccessCount < 0 ||
			authorization.FailureCount < 0 || authorization.PendingCount < 0 ||
			authorization.SuccessCount+authorization.FailureCount+authorization.PendingCount != authorization.TargetCount ||
			len(authorization.ProtectedTargets) < authorization.SuccessCount ||
			len(authorization.ProtectedTargets) > authorization.SuccessCount+authorization.FailureCount {
			return false, "hook guardian authorization is inconsistent"
		}
		if reason := managedGuardianProtectedTargetsError(authorization.ProtectedTargets); reason != "" {
			return false, reason
		}
		if authorization.FailureCount > 0 || authorization.PendingCount > 0 {
			return true, fmt.Sprintf(
				"%d of %d guardian targets need attention (%d failed, %d pending); every other user stays protected",
				authorization.FailureCount+authorization.PendingCount,
				authorization.TargetCount,
				authorization.FailureCount,
				authorization.PendingCount,
			)
		}
		return true, ""
	}
	if !authorization.OK ||
		authorization.TargetCount < 0 ||
		authorization.SuccessCount < 0 ||
		authorization.FailureCount < 0 ||
		authorization.PendingCount < 0 ||
		authorization.FailureCount != 0 ||
		authorization.SuccessCount > authorization.TargetCount ||
		authorization.PendingCount != authorization.TargetCount-authorization.SuccessCount ||
		authorization.SuccessCount != len(authorization.ProtectedTargets) {
		return false, fmt.Sprintf(
			"hook guardian authorization is incomplete (%d/%d targets succeeded, %d pending, %d failed)",
			authorization.SuccessCount,
			authorization.TargetCount,
			authorization.PendingCount,
			authorization.FailureCount,
		)
	}
	if reason := managedGuardianProtectedTargetsError(authorization.ProtectedTargets); reason != "" {
		return false, reason
	}
	covered := make(map[string]struct{}, len(authorization.ProtectedTargets))
	for _, target := range authorization.ProtectedTargets {
		covered[managedGuardianTargetConnector(target)] = struct{}{}
	}
	for _, name := range connectorNames {
		if _, ok := covered[strings.ToLower(strings.TrimSpace(name))]; !ok {
			return false, fmt.Sprintf("hook guardian has not authorized connector %s", name)
		}
	}
	return true, ""
}

// managedGuardianProtectedTargetsError validates every protected target:
// successful, complete and unique.
func managedGuardianProtectedTargetsError(protected []managedGuardianAuthorizationTarget) string {
	targets := make(map[string]struct{}, len(protected))
	for _, target := range protected {
		if !target.OK || strings.TrimSpace(target.Error) != "" {
			return "hook guardian authorization contains an unsuccessful protected target"
		}
		connectorName := managedGuardianTargetConnector(target)
		key := managedGuardianTargetKey(target, connectorName)
		if connectorName == "" || key == "" {
			return "hook guardian authorization contains an incomplete protected target"
		}
		if _, duplicate := targets[key]; duplicate {
			return fmt.Sprintf("hook guardian authorization contains duplicate protected target %q", key)
		}
		targets[key] = struct{}{}
	}
	return ""
}

func managedGuardianTargetConnector(target managedGuardianAuthorizationTarget) string {
	connectorName := strings.ToLower(strings.TrimSpace(target.Connector))
	if connectorName == "" && target.Result != nil {
		connectorName = strings.ToLower(strings.TrimSpace(target.Result.Connector))
	}
	return connectorName
}

func managedGuardianTargetKey(target managedGuardianAuthorizationTarget, connectorName string) string {
	if connectorName == "" {
		return ""
	}
	// On Windows we mirror validateManifestPlatformTarget's requirement and
	// key strictly by SID. Without this, a guardian authorization file that
	// lists the same target twice — once as {sid: S-1-5-21-…} and once as
	// {user_home: c:\users\alice} — passes the caller's duplicate check
	// because each row produces a different composite key ("sid" vs "home").
	// TargetCount / SuccessCount / len(ProtectedTargets) all agree and the
	// strict completeness assertion passes on a machine where only one
	// profile is actually protected. Requiring SID and returning "" for
	// SID-less Windows rows makes the caller reject them via the existing
	// key == "" branch.
	if runtime.GOOS == "windows" {
		sid := strings.ToUpper(strings.TrimSpace(target.SID))
		if sid == "" {
			return ""
		}
		return connectorName + "\x00sid\x00" + sid
	}
	if sid := strings.ToUpper(strings.TrimSpace(target.SID)); sid != "" {
		return connectorName + "\x00sid\x00" + sid
	}
	if userName := strings.TrimSpace(target.User); userName != "" {
		return connectorName + "\x00user\x00" + userName
	}
	home := strings.TrimSpace(target.UserHome)
	if home == "" && target.Result != nil {
		home = strings.TrimSpace(target.Result.UserHome)
	}
	if home == "" {
		return ""
	}
	cleaned := filepath.Clean(home)
	// Windows paths are case-insensitive at the OS level; different-case
	// spellings of the same user home (e.g. `C:\Users\Alice` vs
	// `c:\users\alice`) refer to the same directory and MUST hash to the
	// same guardian target so dedup + freshness tracking stay coherent.
	// On unix the case matters, so preserve the original.
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return connectorName + "\x00home\x00" + cleaned
}

func connectorNames(conns []connector.Connector) []string {
	names := make([]string, 0, len(conns))
	for _, conn := range conns {
		if conn != nil {
			names = append(names, conn.Name())
		}
	}
	return names
}

var newSidecarHookConfigGuard = func(sidecar *Sidecar, debounce time.Duration) *HookConfigGuard {
	metricRuntime, _ := sidecar.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
	return NewHookConfigGuard(sidecar.logger, metricRuntime, debounce)
}

// startMultiHookConfigGuards starts one hook self-heal guard per connector
// that successfully came up in multi-connector mode. The single-connector path
// owns its guard through GuardrailProxy; multi-connector mode has no proxy, so
// the sidecar owns these guards directly.
func (s *Sidecar) startMultiHookConfigGuards(ctx context.Context, registry *connector.Registry, connectorNames []string, apiToken, proxyAddr, apiAddr string, publishedOpts map[string]connector.SetupOpts) ([]*HookConfigGuard, error) {
	if s == nil || s.currentConfig() == nil || registry == nil || !s.currentConfig().Guardrail.Enabled || !s.currentConfig().Guardrail.HookSelfHeal {
		return nil, nil
	}
	debounce := time.Duration(s.currentConfig().Guardrail.HookSelfHealDebounceMs) * time.Millisecond
	guards := make([]*HookConfigGuard, 0, len(connectorNames))
	for _, name := range connectorNames {
		conn, ok := registry.Get(name)
		if !ok {
			fmt.Fprintf(os.Stderr, "[guardrail] hook self-heal: connector %s not found in registry, skipping guard\n", name)
			continue
		}
		opts, published := publishedOpts[name]
		if !published {
			var err error
			opts, err = s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
			if err != nil {
				stopHookConfigGuards(guards)
				return nil, fmt.Errorf("hook self-heal connector %s scoped hook token: %w", conn.Name(), err)
			}
		}
		guard := newSidecarHookConfigGuard(s, debounce)
		s.bindHookRuntimePolicyResolver(guard)
		guard.SetHealNotifier(s.notifyHookHealed)
		if !guard.Start(ctx, conn, opts) {
			fmt.Fprintf(os.Stderr, "[guardrail] hook registration guard for %s did not start; continuing with verified setup registration\n", conn.Name())
			continue
		}
		s.registerHookConfigGuard(guard)
		guards = append(guards, guard)
	}
	return guards, nil
}

func stopHookConfigGuards(guards []*HookConfigGuard) {
	for _, guard := range guards {
		guard.Stop()
	}
}

// notifyHookHealed fans a successful multi-connector hook re-install out to
// webhooks. The durable audit row and OTel metric are emitted by the guard.
func (s *Sidecar) notifyHookHealed(connectorName string, paths []string) {
	webhooks := s.webhooksSnapshot()
	if webhooks == nil {
		return
	}
	webhooks.Dispatch(audit.Event{
		Timestamp: time.Now().UTC(),
		Action:    string(audit.ActionConnectorHookRepaired),
		Target:    connectorName,
		// Connector is the first-class attribution field every sink and
		// webhook payload carries; without it the heal notification's
		// connector dimension is empty and SIEM consumers must scrape
		// Target. Mirrors the audit-row fix in hook_config_guard.heal.
		Connector: connectorName,
		Actor:     "defenseclaw-hook-guard",
		Details:   fmt.Sprintf("re-installed connector hook config after manual removal: %s", strings.Join(paths, ", ")),
		Severity:  "HIGH",
	})
}

// setupConnectorsIsolated runs setupOneConnector for each connector in turn
// and returns the names that came up cleanly. It is the heart of the DN1
// failure-isolation guarantee: scoped tokens are preflighted for every
// connector before setup mutates state. New connector failures are isolated;
// a failed active connector refresh restores the transaction and refuses
// startup. The returned names follow the input order (sorted by the caller).
type multiConnectorSetupRollbackPoint struct {
	conn             connector.Connector
	opts             connector.SetupOpts
	previouslyActive bool
	previousLock     connector.HookContractLockEntry
	pluginSnapshot   *connector.PluginArtifactRegistrationSnapshot
}

type multiConnectorSetupTransaction struct {
	succeeded     []string
	applied       []multiConnectorSetupRollbackPoint
	removed       []multiConnectorSetupRollbackPoint
	activeState   *connector.ActiveConnectorStateSnapshot
	hookLockState *connector.HookContractLockSnapshot
	// admissionRefused lists connectors skipped cleanly at the hook-contract
	// admission gate, before Setup touched them.
	admissionRefused []string
	// releaseRefused is set when a refusal came from this release's contract
	// table for an agent an earlier release admitted.
	releaseRefused bool
	// agentSettingsRefused maps each connector whose agent's own settings
	// refused DefenseClaw hooks, or whose agent is no longer installed, to the
	// reason, which names the fix.
	agentSettingsRefused map[string]string
	// notStartedReasons maps each connector this start skipped to the reason,
	// so setup and status name it instead of only a roster mismatch
	// (GAP-0620).
	notStartedReasons map[string]string
	// notStartedRepairs maps each connector in notStartedReasons whose refusal
	// carries a repair to that repair, kept apart from the reason (GAP-0731).
	notStartedRepairs map[string]NotStartedRepair
	// keptRegistrations lists the agentSettingsRefused connectors that still
	// hold their earlier registration. They stay in the saved active set, so a
	// later per-connector disable removes them through the non-fatal
	// set-difference teardown instead of the orphan reconciliation (GAP-0578).
	keptRegistrations []string
	// publishSetupProgress reports each connector's setup step in guardrail
	// health. Only the boot path sets it: a running guardrail stays running.
	publishSetupProgress bool
}

func captureSingleConnectorRollbackAuthority(
	opts connector.SetupOpts,
	conn connector.Connector,
) (multiConnectorSetupTransaction, error) {
	transaction := multiConnectorSetupTransaction{}
	if conn == nil {
		return transaction, errors.New("connector is nil")
	}
	activeState, err := connector.CaptureActiveConnectorStateSnapshot(opts.DataDir)
	if err != nil {
		return transaction, err
	}
	hookLockState, err := connector.CaptureHookContractLockSnapshot(opts.DataDir)
	if err != nil {
		return transaction, err
	}
	previouslyActive := false
	for _, activeName := range connector.LoadActiveConnectors(opts.DataDir) {
		if strings.EqualFold(strings.TrimSpace(activeName), strings.TrimSpace(conn.Name())) {
			previouslyActive = true
			break
		}
	}
	transaction.hookLockState = hookLockState
	transaction.activeState = activeState
	transaction.applied = []multiConnectorSetupRollbackPoint{{
		conn:             conn,
		opts:             opts,
		previouslyActive: previouslyActive,
		previousLock:     hookLockState.RawEntry(conn.Name()),
	}}
	if err := checkPriorCodexNativeReviewPosture(transaction.applied[0]); err != nil {
		return transaction, err
	}
	return transaction, nil
}

func (s *Sidecar) prepareSingleConnectorSetupTransaction(
	ctx context.Context,
	registry *connector.Registry,
	opts connector.SetupOpts,
	requested connector.Connector,
	apiToken, proxyAddr, apiAddr string,
) (multiConnectorSetupTransaction, error) {
	transaction, err := captureSingleConnectorRollbackAuthority(opts, requested)
	if err != nil {
		return transaction, fmt.Errorf("capture connector %s pre-setup rollback authority: %w", requested.Name(), err)
	}
	// A requested auto-loaded plugin registration is itself protected rollback
	// authority. Capture and validate it before removing a different active
	// connector: an unsafe plugin/receipt path must leave that connector's
	// registration, lock, and active roster completely untouched.
	if name := strings.ToLower(strings.TrimSpace(requested.Name())); name == "opencode" || (name == "amp" && runtime.GOOS == "windows") {
		pluginSnapshot, snapshotErr := connector.CapturePluginArtifactRegistrationSnapshot(opts, name)
		if snapshotErr != nil {
			return transaction, fmt.Errorf("connector %s rollback snapshot failed before setup: %w", name, snapshotErr)
		}
		transaction.applied[0].pluginSnapshot = pluginSnapshot
	}
	if err := s.teardownPreviousConnectorTransaction(
		ctx, registry, requested, apiToken, proxyAddr, apiAddr, &transaction,
	); err != nil {
		return transaction, fmt.Errorf("connector switch rollback boundary: %w", err)
	}
	return transaction, nil
}

func (s *Sidecar) teardownPreviousConnectorTransaction(
	ctx context.Context,
	registry *connector.Registry,
	requested connector.Connector,
	apiToken, proxyAddr, apiAddr string,
	transaction *multiConnectorSetupTransaction,
) error {
	if requested == nil {
		return errors.New("requested connector is nil")
	}
	if transaction == nil || transaction.hookLockState == nil {
		return errors.New("single-connector switch requires captured rollback authority")
	}
	// Every connector of the previous roster that is not the requested one
	// is removed by this switch, not only the primary: after a
	// multi-connector install drops to one connector ("setup remove codex",
	// "setup <connector> --replace") the primary is often the survivor, and
	// the removed peers kept their hooks and lock entries (GAP-1803).
	var previousNames []string
	for _, name := range connector.LoadActiveConnectors(s.currentConfig().DataDir) {
		name = strings.TrimSpace(name)
		if name == "" || strings.EqualFold(name, strings.TrimSpace(requested.Name())) {
			continue
		}
		if registry != nil {
			if _, known := registry.Get(name); !known && connectorDroppable(registry, name) {
				// The previous connector is not shipped by this build, so there
				// is no prior registration this switch could restore. Drop its
				// lock state; requested Setup then publishes the new active
				// roster. A name a plugin may still provide falls through to the
				// strict rollback-authority check below.
				if err := retireOrDropUnregisteredConnector(ctx, registry, s.retiredConnectorOpts(), name, "previous", nil); err != nil {
					return err
				}
				s.auditDroppedConnectorState(name, "previous")
				continue
			}
		}
		previousNames = append(previousNames, name)
	}
	if len(previousNames) == 0 {
		return nil
	}
	previousName := strings.Join(previousNames, ", ")
	candidates, unavailable, dropped, unavailableWhy := s.removedConnectorRollbackCandidates(
		registry,
		previousNames,
		[]string{requested.Name()},
		apiToken,
		proxyAddr,
		apiAddr,
		transaction.hookLockState,
	)
	// A dropped name left the roster without a teardown, so it needs no
	// rollback authority; requested Setup publishes the roster without it.
	if len(unavailable) > 0 || len(candidates)+len(dropped) != len(previousNames) {
		return connectorSwitchRefusal(previousName, requested.Name(), unavailable, unavailableWhy)
	}
	removed, failed, why := teardownRemovedConnectorCandidates(candidates, ctx, func(conn connector.Connector, priorOpts connector.SetupOpts) error {
		return removeTeardownHookFiles(registry, conn, []string{requested.Name()}, priorOpts)
	})
	candidates, failed = keepAgentSettingsRefusedTeardowns(ctx, candidates, failed, transaction)
	if len(failed) > 0 || len(removed)+len(transaction.keptRegistrations)+len(dropped) != len(previousNames) {
		// Teardown may have partially changed the old registration. Reapply the
		// captured candidate before returning, without touching the requested
		// connector because its Setup has not run yet.
		restore := *transaction
		restore.applied = nil
		restore.removed = candidates
		rollbackErr := rollbackMultiConnectorPublication(ctx, restore)
		return connectorSwitchTeardownFailure(previousName, requested.Name(), failed, why, rollbackErr)
	}
	transaction.removed = removed
	s.removeCreatedDirsOfRemoved(registry, previousNames, []string{requested.Name()}, failed)
	return nil
}

// keepAgentSettingsRefusedTeardowns takes out of failed, and out of the
// candidates the switch would restore, each previous connector whose teardown
// failed and whose Setup refuses its agent's own settings (for example a
// settings file that does not parse). Setup refused before changing anything,
// so restoring it can never succeed and failed the start for the requested
// connector on every boot. Like the multi-connector set-difference teardown,
// the connector stays in the saved active set with its lock entry, its
// teardown is retried on the next start, and the requested connector starts
// (GAP-0578).
func keepAgentSettingsRefusedTeardowns(
	ctx context.Context,
	candidates []multiConnectorSetupRollbackPoint,
	failed []string,
	transaction *multiConnectorSetupTransaction,
) ([]multiConnectorSetupRollbackPoint, []string) {
	if len(failed) == 0 {
		return candidates, failed
	}
	restore := make([]multiConnectorSetupRollbackPoint, 0, len(candidates))
	var stillFailed []string
	for _, candidate := range candidates {
		name := candidate.conn.Name()
		if !containsFold(failed, name) {
			restore = append(restore, candidate)
			continue
		}
		err := reapplyPreviouslyActiveConnectorRegistration(ctx, candidate)
		if !errors.Is(err, connector.ErrAgentConfigRefusal) {
			restore = append(restore, candidate)
			stillFailed = append(stillFailed, name)
			continue
		}
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: removed connector %s kept for a teardown retry on the next start (other connectors unaffected): %v\n", name, err)
		if transaction.agentSettingsRefused == nil {
			transaction.agentSettingsRefused = map[string]string{}
		}
		transaction.agentSettingsRefused[name] = err.Error()
		transaction.keptRegistrations = append(transaction.keptRegistrations, name)
	}
	return restore, stillFailed
}

func (s *Sidecar) setupConnectorsIsolated(ctx context.Context, conns []connector.Connector, apiToken, proxyAddr, apiAddr string, cache *guardrail.RulePackCache) ([]string, error) {
	transaction, err := s.setupConnectorsIsolatedTransaction(
		ctx, conns, apiToken, proxyAddr, apiAddr, cache,
	)
	return transaction.succeeded, err
}

func (s *Sidecar) setupConnectorsIsolatedTransaction(ctx context.Context, conns []connector.Connector, apiToken, proxyAddr, apiAddr string, cache *guardrail.RulePackCache, seed ...multiConnectorSetupTransaction) (multiConnectorSetupTransaction, error) {
	type connectorRegistration struct {
		conn connector.Connector
		opts connector.SetupOpts
	}
	transaction := multiConnectorSetupTransaction{}
	if len(seed) > 0 {
		transaction = seed[0]
		transaction.succeeded = nil
		transaction.applied = nil
		transaction.admissionRefused = nil
		transaction.releaseRefused = false
		transaction.agentSettingsRefused = nil
		transaction.notStartedReasons = nil
		transaction.notStartedRepairs = nil
		transaction.keptRegistrations = nil
	}
	registrations := make([]connectorRegistration, 0, len(conns))
	for _, conn := range conns {
		opts, err := s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
		if err != nil {
			return transaction, fmt.Errorf("connector %s scoped hook token: %w", conn.Name(), err)
		}
		registrations = append(registrations, connectorRegistration{conn: conn, opts: opts})
	}
	if len(registrations) == 0 {
		return transaction, nil
	}
	if s.health != nil && !registrations[0].opts.ManagedEnterprise {
		names := make([]string, 0, len(registrations))
		for _, registration := range registrations {
			names = append(names, registration.conn.Name())
		}
		s.health.beginConnectorSetup(names)
	}

	dataDir := registrations[0].opts.DataDir
	if transaction.activeState == nil {
		activeState, err := connector.CaptureActiveConnectorStateSnapshot(dataDir)
		if err != nil {
			return transaction, fmt.Errorf("capture pre-setup active connector state: %w", err)
		}
		transaction.activeState = activeState
	}
	if transaction.hookLockState == nil {
		hookLockState, err := connector.CaptureHookContractLockSnapshot(dataDir)
		if err != nil {
			return transaction, fmt.Errorf("capture pre-setup hook contract lock: %w", err)
		}
		transaction.hookLockState = hookLockState
	}
	previouslyActive := connector.LoadActiveConnectors(dataDir)

	transaction.succeeded = make([]string, 0, len(registrations))
	transaction.applied = make([]multiConnectorSetupRollbackPoint, 0, len(registrations))
	for index, registration := range registrations {
		wasActive := false
		for _, activeName := range previouslyActive {
			if strings.EqualFold(strings.TrimSpace(activeName), strings.TrimSpace(registration.conn.Name())) {
				wasActive = true
				break
			}
		}
		if transaction.publishSetupProgress {
			// GAP-1556: start and restart keep waiting while this moves.
			s.health.SetGuardrail(StateStarting, "", map[string]interface{}{
				"setup_connector": registration.conn.Name(),
				"setup_step":      index + 1,
				"setup_total":     len(registrations),
			})
		}
		previousLock := transaction.hookLockState.RawEntry(registration.conn.Name())
		// A config reload may rerun this transaction in the same gateway
		// process. An absent-agent skip is rechecked only by a new process;
		// keep its earlier registration denied and its health reason visible.
		if reason := s.health.connectorSkippedAtStartReason(registration.conn.Name()); reason != "" {
			if transaction.agentSettingsRefused == nil {
				transaction.agentSettingsRefused = map[string]string{}
			}
			transaction.agentSettingsRefused[registration.conn.Name()] = reason
			transaction.noteNotStarted(registration.conn.Name(), errors.New(reason))
			if strings.TrimSpace(previousLock.Connector) != "" {
				transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
			}
			continue
		}
		if err := checkPriorCodexNativeReviewPosture(multiConnectorSetupRollbackPoint{
			conn: registration.conn, opts: registration.opts, previouslyActive: wasActive, previousLock: previousLock,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s rollback posture unavailable, skipping before setup: %v\n", registration.conn.Name(), err)
			transaction.noteNotStarted(registration.conn.Name(), err)
			transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
			continue
		}
		var pluginSnapshot *connector.PluginArtifactRegistrationSnapshot
		var pluginLockSnapshot *connector.HookContractLockSnapshot
		name := strings.ToLower(strings.TrimSpace(registration.conn.Name()))
		if name == "opencode" || (name == "amp" && runtime.GOOS == "windows") {
			var err error
			if runtime.GOOS == "windows" {
				pluginLockSnapshot, err = connector.CaptureHookContractLockSnapshot(registration.opts.DataDir)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s lock rollback snapshot failed, skipping before setup (other connectors unaffected): %v\n", registration.conn.Name(), err)
					transaction.noteNotStarted(registration.conn.Name(), err)
					continue
				}
			}
			pluginSnapshot, err = connector.CapturePluginArtifactRegistrationSnapshot(registration.opts, name)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s rollback snapshot failed, skipping before setup (other connectors unaffected): %v\n", registration.conn.Name(), err)
				transaction.noteNotStarted(registration.conn.Name(), err)
				continue
			}
		}
		err := s.setupOneConnector(ctx, registration.conn, registration.opts, cache)
		// A probe that ran out of time on a busy host changed nothing and says
		// nothing about the agent: try again before leaving the connector
		// unenforced until the next restart (GAP-1714).
		for attempt := 2; err != nil && attempt <= connectorProbeTimeoutAttempts &&
			errors.Is(err, connector.ErrAgentVersionProbeTimeout) && ctx.Err() == nil; attempt++ {
			fmt.Fprintf(os.Stderr, "[guardrail] connector %s: %v; retrying (attempt %d of %d)\n",
				registration.conn.Name(), err, attempt, connectorProbeTimeoutAttempts)
			if transaction.publishSetupProgress {
				// A retry is progress: start and restart give it another
				// readiness window instead of stopping the gateway (GAP-1850).
				s.health.SetGuardrail(StateStarting, "", map[string]interface{}{
					"setup_connector": registration.conn.Name(),
					"setup_step":      index + 1,
					"setup_total":     len(registrations),
					"setup_attempt":   attempt,
				})
			}
			err = s.setupOneConnector(ctx, registration.conn, registration.opts, cache)
		}
		// An agent that has its settings file open (Claude Code writes
		// settings.json while it runs) makes a Windows open or replace fail
		// with a sharing violation for a moment. Setup reads the file again
		// on every run, so it is tried again for a bounded time instead of
		// failing the start: an upgrade rolled back on it (GAP-2524).
		err = retrySetupWhileSettingsBusy(ctx, registration.conn.Name(), err, func() {
			if transaction.publishSetupProgress {
				s.health.SetGuardrail(StateStarting, "", map[string]interface{}{
					"setup_connector": registration.conn.Name(),
					"setup_step":      index + 1,
					"setup_total":     len(registrations),
					"setup_busy":      true,
				})
			}
		}, func() error {
			return s.setupOneConnector(ctx, registration.conn, registration.opts, cache)
		})
		if errors.Is(err, connector.ErrAgentConfigRefusal) {
			// The agent's own settings refuse the hooks, for example after
			// `codex features disable hooks`. Setup changed nothing, so the
			// earlier registration and the user's setting stay, and only this
			// connector is unguarded until they are fixed. Failing the start
			// stopped every other connector too (GAP-0578).
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s not started (other connectors unaffected): %v\n", registration.conn.Name(), err)
			if transaction.agentSettingsRefused == nil {
				transaction.agentSettingsRefused = map[string]string{}
			}
			transaction.agentSettingsRefused[registration.conn.Name()] = err.Error()
			transaction.noteNotStarted(registration.conn.Name(), err)
			if strings.TrimSpace(previousLock.Connector) != "" {
				transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
			}
			continue
		}
		if err != nil {
			if wasActive && !registration.opts.ManagedEnterprise {
				unchanged := setupRefusedBeforeAnyChange(err)
				// Two refusals leave nothing to roll back and no upgrade can
				// cure them, so they stop only this connector: its agent is
				// gone (GAP-0492), or the OpenCode the gateway found is not V2
				// (GAP-1059).
				reason, skipWhy := "", ""
				if unchanged {
					if why := agentNotInstalledReason(registration.opts, registration.conn.Name()); why != "" {
						// The agent was removed outside DefenseClaw (its package
						// deleted, its binary gone from PATH). Setup refused before
						// it changed anything, and neither a rollback nor an
						// upgrade can guard an agent that is not there: failing the
						// start left every other connector unchecked (GAP-0492).
						// Skip only this connector, keep its registration and lock
						// entry for when the agent comes back, and name the fix.
						reason, skipWhy = agentNotInstalledRefusal(registration.conn.Name(), why), "its agent is not installed"
					} else if errors.Is(err, connector.ErrOpenCodeV2Required) {
						// The gateway looks OpenCode up on its own PATH, which can
						// put a V1 ahead of the V2 the account runs. V1 has no
						// plugin hooks, so there is nothing to refresh: failing the
						// start rolled back an unrelated connector setup until
						// OpenCode was removed (GAP-1059). Same skip, same kept
						// registration.
						reason, skipWhy = openCodeV2RequiredRefusal(registration.conn.Name()), "the OpenCode it found is not V2"
					}
				}
				if reason != "" {
					// A retained native hook can call this gateway before the next
					// restart. Refuse it until setup publishes this connector's own
					// rule pack and runtime policy on a fresh start.
					if s.health != nil {
						s.health.markConnectorSkippedAtStart(registration.conn.Name(), reason)
					}
					fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s not started, %s (other connectors unaffected): %v\n", registration.conn.Name(), skipWhy, err)
					if transaction.agentSettingsRefused == nil {
						transaction.agentSettingsRefused = map[string]string{}
					}
					transaction.agentSettingsRefused[registration.conn.Name()] = reason
					transaction.noteNotStarted(registration.conn.Name(), errors.New(reason))
					if strings.TrimSpace(previousLock.Connector) != "" {
						transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
					}
					continue
				}
				if connectorRefusedAtCustody(err) {
					// Another account can write where the guard of this connector
					// lives. Setup changed nothing, so its earlier registration
					// stays, only this connector is not started (its hooks follow
					// the outage mode and still block a protected call), and every
					// other connector keeps enforcing. The refusal names the one
					// fix; a restart retries it (GAP-0798).
					fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s not started, another account can write where its guard lives (other connectors unaffected): %v\n", registration.conn.Name(), err)
					transaction.noteNotStarted(registration.conn.Name(), err)
					if strings.TrimSpace(previousLock.Connector) != "" {
						transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
					}
					continue
				}
				if connector.AgentExecutableChangedBeforeChange(err) {
					// The agent updated in place (npm i -g, a self-update), so its
					// executable no longer matches the evidence setup sealed. The
					// new bytes are not trusted until setup admits them, and
					// neither a rollback nor a DefenseClaw upgrade can cure it:
					// failing the start took the gateway down for every connector
					// of the account (GAP-0249). Same scope as the custody refusal:
					// only this connector is not started, its registration stays
					// for the setup the refusal names.
					fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s not started, its agent executable changed since setup (other connectors unaffected): %v\n", registration.conn.Name(), err)
					transaction.noteNotStarted(registration.conn.Name(), err)
					if strings.TrimSpace(previousLock.Connector) != "" {
						transaction.keptRegistrations = append(transaction.keptRegistrations, registration.conn.Name())
					}
					continue
				}
				// A refresh is an upgrade of an existing guard. Teardown restores
				// the pre-install, possibly hookless settings, not that guard.
				// Restore its prior posture with the rest of this transaction and
				// fail startup, even if peers succeeded: installer readiness must
				// never accept a gateway with fewer protected connectors.
				if !unchanged {
					transaction.applied = append(transaction.applied, multiConnectorSetupRollbackPoint{
						conn: registration.conn, opts: registration.opts, previouslyActive: true,
						previousLock: previousLock, pluginSnapshot: pluginSnapshot,
					})
				}
				rollbackErr := rollbackMultiConnectorPublication(context.WithoutCancel(ctx), transaction)
				failed := fmt.Errorf("connector %s refresh failed: %w", registration.conn.Name(), err)
				if !errors.Is(err, connector.ErrSetupRefusedUnchanged) {
					// A Setup refusal (a known-broken agent, an unsupported
					// profile topology) names its own next step.
					failed = fmt.Errorf("%w%s", failed, refreshRefusalNextStep(err))
				}
				if rollbackErr != nil {
					failed = fmt.Errorf("%w; connector setup rollback incomplete: %v", failed, rollbackErr)
				}
				return multiConnectorSetupTransaction{}, failed
			}
			// Admission failures happen before Setup writes hook files. Tearing
			// down here deletes a still-valid install (for example Cursor
			// Desktop vs Agent CLI probing the same cursor-hooks-v1 contract).
			// A version probe that ran out of time on a busy host is the same:
			// it removed working Hermes hooks on a plain restart (GAP-1587).
			// An agent executable that no longer matches its setup evidence is
			// refused before Setup changes anything, so there is no lock to
			// restore either: restoring it re-checks the same evidence and
			// failed the whole gateway start (GAP-1856). So is a Setup that
			// refused before writing anything (GAP-1851).
			unchanged := errors.Is(err, connector.ErrExecutableAdmission) || errors.Is(err, connector.ErrSetupRefusedUnchanged)
			if errors.Is(err, ErrHookContractAdmission) || errors.Is(err, connector.ErrAgentVersionProbeTimeout) || unchanged {
				transaction.noteNotStarted(registration.conn.Name(), err)
				var restoreErr error
				if !unchanged {
					restoreErr = restoreFailedConnectorLock(registration.opts.DataDir, registration.conn.Name(), previousLock)
				}
				if restoreErr != nil {
					fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s setup failed, skipping (other connectors unaffected): %v; restore prior hook contract lock: %v\n", registration.conn.Name(), err, restoreErr)
					continue
				}
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s setup failed, skipping (other connectors unaffected): %v\n", registration.conn.Name(), err)
				if errors.Is(err, connector.ErrSetupRefusedUnchanged) {
					fmt.Fprintf(os.Stderr, "[guardrail] connector %s kept its earlier hook registration; it is not enforced by this gateway until the refusal is fixed\n", registration.conn.Name())
					continue
				}
				transaction.admissionRefused = append(transaction.admissionRefused, registration.conn.Name())
				if errors.Is(err, errReleaseContractRefusal) {
					transaction.releaseRefused = true
				}
				continue
			}
			// Isolate: roll back this connector's partial state, log, leave
			// the other connectors untouched, continue.
			var rollbackErrors []error
			if cleanupErr := rollbackFailedConnectorSetup(registration.conn, registration.opts, ctx); cleanupErr != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("clean partial connector setup: %w", cleanupErr))
			}
			if pluginSnapshot != nil {
				if restoreErr := pluginSnapshot.Restore(); restoreErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior %s plugin registration: %w", registration.conn.Name(), restoreErr))
				}
			}
			var restoreLockErr error
			if pluginLockSnapshot != nil {
				restoreLockErr = pluginLockSnapshot.Restore()
			} else {
				restoreLockErr = restoreFailedConnectorLock(registration.opts.DataDir, registration.conn.Name(), previousLock)
			}
			if restoreLockErr != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior %s hook contract lock: %w", registration.conn.Name(), restoreLockErr))
			}
			if len(rollbackErrors) > 0 {
				if appliedErr := rollbackMultiConnectorPublication(ctx, transaction); appliedErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Errorf("restore earlier applied connectors: %w", appliedErr))
				}
				// The transaction has been aborted: do not return earlier setup
				// successes as publishable survivors after their rollback ran.
				transaction.succeeded = nil
				transaction.applied = nil
				transaction.removed = nil
				transaction.activeState = nil
				transaction.hookLockState = nil
				return transaction, fmt.Errorf(
					"connector %s setup failed (%v); per-connector rollback incomplete: %w",
					registration.conn.Name(), err, errors.Join(rollbackErrors...),
				)
			}
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s setup failed, skipping (other connectors unaffected): %v\n", registration.conn.Name(), err)
			transaction.noteNotStarted(registration.conn.Name(), err)
			continue
		}
		transaction.succeeded = append(transaction.succeeded, registration.conn.Name())
		transaction.applied = append(transaction.applied, multiConnectorSetupRollbackPoint{
			conn:             registration.conn,
			opts:             registration.opts,
			previouslyActive: wasActive,
			previousLock:     previousLock,
			pluginSnapshot:   pluginSnapshot,
		})
		fmt.Fprintf(os.Stderr, "[guardrail] connector ready: %s (%s)\n", registration.conn.Name(), registration.conn.Description())
	}
	return transaction, nil
}

// connectorProbeTimeoutAttempts bounds setup attempts for a connector whose
// agent probe ran out of time (GAP-1714).
const connectorProbeTimeoutAttempts = 3

// connectorSettingsBusy reports a transient Windows sharing or lock
// violation on a file Setup reads or replaces (connector.FileBusyError;
// always false off Windows). Tests replace it.
var connectorSettingsBusy = connector.FileBusyError

// connectorSettingsBusyBudget and connectorSettingsBusyDelay bound the
// retries of a connector setup whose agent holds its settings file open
// (GAP-2524). The budget stays inside the installer readiness wait.
var (
	connectorSettingsBusyBudget = 5 * time.Second
	connectorSettingsBusyDelay  = 250 * time.Millisecond
)

// singleConnectorSetup runs the Setup of the only configured connector.
// Tests replace it.
var singleConnectorSetup = connector.SetupRecordingCreatedDirs

// retrySetupWhileSettingsBusy runs setup again while err is a settings file
// in use (connectorSettingsBusy), every connectorSettingsBusyDelay for up to
// connectorSettingsBusyBudget, and returns the last result. progress runs
// before each wait. Other errors are returned at once.
func retrySetupWhileSettingsBusy(ctx context.Context, name string, err error, progress func(), setup func() error) error {
	for busySince := time.Now(); err != nil && connectorSettingsBusy(err) && ctx.Err() == nil &&
		time.Since(busySince) < connectorSettingsBusyBudget; {
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s: %v; its settings are in use, retrying\n", name, err)
		if progress != nil {
			progress()
		}
		select {
		case <-ctx.Done():
		case <-time.After(connectorSettingsBusyDelay):
		}
		if ctx.Err() != nil {
			break
		}
		err = setup()
	}
	return err
}

// connectorsNotStarted lists the configured connectors that did not come up.
func connectorsNotStarted(conns []connector.Connector, succeeded []string) []string {
	started := make(map[string]bool, len(succeeded))
	for _, name := range succeeded {
		started[strings.ToLower(strings.TrimSpace(name))] = true
	}
	var missing []string
	for _, conn := range conns {
		if name := conn.Name(); !started[strings.ToLower(strings.TrimSpace(name))] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

func rollbackMultiConnectorPublication(ctx context.Context, transaction multiConnectorSetupTransaction) error {
	var rollbackErrors []error
	for i := len(transaction.applied) - 1; i >= 0; i-- {
		applied := transaction.applied[i]
		name := "unknown"
		if applied.conn != nil {
			name = applied.conn.Name()
		}
		// Newly added connectors must be torn down. Auto-loaded plugin connectors
		// are always restored from their byte-exact plugin/receipt snapshots. A
		// previously-active non-plugin connector may have changed delivery posture during Setup,
		// so it must be re-applied from its prior lock rather than left paired
		// with lock metadata that no longer describes the live registration.
		if applied.conn != nil && applied.previouslyActive {
			if applied.pluginSnapshot == nil {
				if err := reapplyPreviouslyActiveConnectorRegistration(ctx, applied); err != nil {
					rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior connector %s registration: %w", name, err))
				}
			}
		} else if applied.conn != nil {
			opts := applied.opts
			opts.SetupRollback = true
			if err := applied.conn.Teardown(ctx, opts); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("connector %s teardown: %w", name, err))
			}
		}
		if applied.pluginSnapshot != nil {
			if err := applied.pluginSnapshot.Restore(); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior %s plugin registration: %w", name, err))
			}
		}
		// Teardown returning nil is not sufficient proof that a newly applied
		// connector left no residue. Verify the clean boundary after any exact
		// plugin restoration; a snapshot that was already populated
		// intentionally restores that prior registration and is therefore not a
		// clean-state rollback point.
		verifyClean := applied.conn != nil && !applied.previouslyActive
		if applied.pluginSnapshot != nil && !applied.pluginSnapshot.InitiallyEmpty() {
			verifyClean = false
		}
		if verifyClean {
			if err := applied.conn.VerifyClean(applied.opts); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("verify connector %s rollback: %w", name, err))
			}
		}
	}
	// Successfully removed connectors were torn down before the surviving
	// connector setup loop. If final roster publication fails, restore those
	// registrations as part of the same transaction so the exact old active
	// roster can never be paired with missing hooks or lock evidence.
	credentialLost := make(map[int]bool)
	for i := len(transaction.removed) - 1; i >= 0; i-- {
		removed := transaction.removed[i]
		name := "unknown"
		if removed.conn != nil {
			name = removed.conn.Name()
		}
		// Teardown revokes per-user scoped credentials after removing the
		// registration. Restore the same credential before reviving either a
		// hook registration or a byte-exact plugin snapshot. Without it a
		// revived hook cannot authenticate, and one set to fail open would
		// allow every call uninspected. Such a connector stays removed: no
		// hook runs for it. Its lock entry and roster entry still come back
		// below, so the next start retries its removal with rollback
		// authority, as for a connector whose teardown failed.
		if removed.conn != nil && removed.opts.HookAPITokenScoped {
			if err := connector.PublishHookAPIToken(removed.opts.DataDir, name, removed.opts.HookAPIToken); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf(
					"restore removed connector %s hook credential (left it removed; the next start retries its removal): %w", name, err,
				))
				credentialLost[i] = true
				continue
			}
		}
		if removed.pluginSnapshot != nil {
			if err := removed.pluginSnapshot.Restore(); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("restore removed %s plugin registration: %w", name, err))
			}
			continue
		}
		if err := reapplyPreviouslyActiveConnectorRegistration(ctx, removed); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore removed connector %s registration: %w", name, err))
		}
	}
	if transaction.hookLockState != nil {
		if err := transaction.hookLockState.Restore(); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior hook contract lock: %w", err))
		}
	}
	for _, applied := range transaction.applied {
		if applied.conn == nil || !applied.previouslyActive || applied.pluginSnapshot != nil {
			continue
		}
		if err := verifyPreviouslyActiveConnectorRollback(applied); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("verify prior connector %s registration: %w", applied.conn.Name(), err))
		}
	}
	for i, removed := range transaction.removed {
		if removed.conn == nil || credentialLost[i] {
			continue
		}
		if err := verifyPreviouslyActiveConnectorRollback(removed); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("verify removed connector %s registration: %w", removed.conn.Name(), err))
		}
	}
	if transaction.activeState != nil {
		if err := transaction.activeState.Restore(); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore prior active connector state: %w", err))
		}
	}
	return errors.Join(rollbackErrors...)
}

func priorConnectorSetupOpts(applied multiConnectorSetupRollbackPoint) (connector.SetupOpts, error) {
	if applied.conn == nil {
		return connector.SetupOpts{}, errors.New("connector is nil")
	}
	if strings.TrimSpace(applied.previousLock.Connector) == "" {
		return connector.SetupOpts{}, errors.New("prior active connector has no hook contract lock")
	}
	if !strings.EqualFold(strings.TrimSpace(applied.previousLock.Connector), strings.TrimSpace(applied.conn.Name())) {
		return connector.SetupOpts{}, fmt.Errorf(
			"prior hook contract lock belongs to %q",
			applied.previousLock.Connector,
		)
	}
	prior := applied.opts
	prior.HookFailMode = applied.previousLock.HookFailMode
	prior.AgentVersion = applied.previousLock.RawAgentVersion
	prior.AgentExecutable = applied.previousLock.AgentExecutable
	prior.HookContractID = applied.previousLock.ContractID
	posture := applied.previousLock.RegistrationPosture
	if posture == nil {
		return connector.SetupOpts{}, errors.New("prior active connector lock has no complete registration posture")
	}
	prior.CodexOtelEnvironment = posture.CodexOtelEnvironment
	prior.ConfigHome = posture.ConfigHome
	prior.ManagedEnterprise = posture.ManagedEnterprise
	prior.WorkspaceDir = posture.WorkspaceDir
	prior.GuardrailMode = posture.GuardrailMode
	prior.HILTEnabled = posture.HILTEnabled
	prior.InstallCodeGuard = posture.InstallCodeGuard
	prior.HookExecutable = posture.HookExecutable
	prior.CodexEnforcement = posture.CodexEnforcement
	prior.ClaudeCodeEnforcement = posture.ClaudeCodeEnforcement
	prior.ManagedHookSocket = posture.HookSocket
	prior.ManagedServiceUID = posture.HookSocketServiceUID
	if strings.EqualFold(applied.conn.Name(), "codex") {
		var err error
		prior.CodexNativeReview, err = connector.RestoreCodexNativeReviewPosture(prior, posture)
		if err != nil {
			return connector.SetupOpts{}, err
		}
	}
	return prior, nil
}

// A transaction already holds the previous successful lock before the first
// mutation. Check a prior native registration is reproducible at that point,
// so a new setup cannot destroy the only recoverable registration.
func checkPriorCodexNativeReviewPosture(point multiConnectorSetupRollbackPoint) error {
	posture := point.previousLock.RegistrationPosture
	if !point.previouslyActive || point.conn == nil || !strings.EqualFold(point.conn.Name(), "codex") || posture == nil ||
		(posture.CodexNativeReviewTeamID == "" && posture.CodexNativeReviewCommandSHA256 == "") {
		return nil
	}
	_, err := priorConnectorSetupOpts(point)
	return err
}

func reapplyPreviouslyActiveConnectorRegistration(ctx context.Context, applied multiConnectorSetupRollbackPoint) error {
	prior, err := priorConnectorSetupOpts(applied)
	if err != nil {
		return err
	}
	if err := applied.conn.Setup(ctx, prior); err != nil {
		return fmt.Errorf("reapply prior posture: %w", err)
	}
	if err := verifyHookScriptsOrRetry(ctx, prior, applied.conn); err != nil {
		return fmt.Errorf("verify prior hook artifacts: %w", err)
	}
	if err := verifyEffectiveHookRegistration(prior, applied.conn); err != nil {
		return fmt.Errorf("verify prior effective registration: %w", err)
	}
	return nil
}

func verifyPreviouslyActiveConnectorRollback(applied multiConnectorSetupRollbackPoint) error {
	prior, err := priorConnectorSetupOpts(applied)
	if err != nil {
		return err
	}
	if prior.HookAPITokenScoped {
		currentToken, err := connector.LoadHookAPIToken(prior.DataDir, applied.conn.Name())
		if err != nil {
			return fmt.Errorf("read restored hook credential: %w", err)
		}
		if currentToken != prior.HookAPIToken {
			return errors.New("restored hook credential does not match the prior connector credential")
		}
	}
	if err := verifyEffectiveHookRegistration(prior, applied.conn); err != nil {
		return err
	}
	defenseClawVersion := applied.previousLock.DefenseClawVersion
	if connector.RequiresHookRuntimeRegistrationEvidence(applied.conn) &&
		!prior.ManagedEnterprise &&
		supportedLegacyHookLockRelease(defenseClawVersion) {
		// This binary re-renders a supported predecessor's registration
		// and can change its artifact digests regardless of the old mode.
		// Verify the restored artifacts with the current strict
		// contract, then put the old lock back for the predecessor binary.
		previous, err := connector.CaptureHookContractLockSnapshot(prior.DataDir)
		if err != nil {
			return fmt.Errorf("capture prior hook contract lock for rollback verification: %w", err)
		}
		restore := func(checkErr error) error {
			if restoreErr := previous.Restore(); restoreErr != nil {
				return errors.Join(checkErr, fmt.Errorf("restore prior hook contract lock after verification: %w", restoreErr))
			}
			return checkErr
		}
		currentVersion := version.Current().BinaryVersion
		entry := connector.NewHookContractLockEntry(prior, applied.conn, currentVersion)
		if err := connector.SaveFreshHookContractLockEntry(prior.DataDir, entry); err != nil {
			return restore(fmt.Errorf("seal restored hook registration for verification: %w", err))
		}
		current, err := connector.HookRuntimeRegistrationCurrent(prior, applied.conn, currentVersion)
		if err != nil {
			return restore(err)
		}
		if !current {
			return restore(errors.New("restored runtime registration does not match the prior hook contract lock"))
		}
		return restore(nil)
	}
	if strings.TrimSpace(defenseClawVersion) == "" {
		defenseClawVersion = version.Current().BinaryVersion
	}
	current, err := connector.HookRuntimeRegistrationCurrent(prior, applied.conn, defenseClawVersion)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("restored runtime registration does not match the prior hook contract lock")
	}
	return nil
}

func supportedLegacyHookLockRelease(release string) bool {
	switch strings.TrimSpace(release) {
	case "1.0.0", "1.0.1", "1.0.2", "1.0.3":
		return true
	}
	return false
}

func (s *Sidecar) publishMultiConnectorReadyState(
	ctx context.Context,
	transaction multiConnectorSetupTransaction,
	persisted []string,
	failedRemoved []string,
) error {
	dataDir := ""
	if s != nil && s.currentConfig() != nil {
		dataDir = s.currentConfig().DataDir
	}
	var saveErr error
	if strings.TrimSpace(dataDir) == "" || !filepath.IsAbs(dataDir) {
		saveErr = errors.New("active connector publication requires an absolute data directory")
	} else {
		saveErr = connector.SaveActiveConnectors(dataDir, persisted)
	}
	if saveErr != nil {
		err := saveErr
		persistErr := fmt.Errorf("save active connector set: %w", err)
		if len(failedRemoved) > 0 {
			persistErr = fmt.Errorf(
				"save active connector set with teardown retry state (%s): %w",
				strings.Join(failedRemoved, ", "),
				err,
			)
		}
		if rollbackErr := rollbackMultiConnectorPublication(ctx, transaction); rollbackErr != nil {
			persistErr = fmt.Errorf("%w; multi-connector publication rollback incomplete: %v", persistErr, rollbackErr)
		} else {
			persistErr = fmt.Errorf("%w; restored applied connectors to their pre-setup state", persistErr)
		}
		if s != nil && s.health != nil {
			s.health.SetGuardrail(StateError, persistErr.Error(), nil)
		}
		return persistErr
	}
	return nil
}

func (s *Sidecar) connectorSetupOptsChecked(conn connector.Connector, apiToken, proxyAddr, apiAddr string) (connector.SetupOpts, error) {
	cfg := s.currentConfig()
	policyTier := cfg.HookPolicyTierForConnector(conn.Name())
	agentVersion := connector.LoadCachedAgentVersion(cfg.DataDir, conn.Name())
	agentExecutable := connector.LoadCachedAgentExecutable(cfg.DataDir, conn.Name())
	contractResolution := connector.ResolveHookContract(conn.Name(), agentVersion)
	// F9: same evidence substitution as runGuardrail. SetupOpts carries the
	// accepted harness version and contract, so every caller of this helper
	// (the setup paths, application protection) sees one consistent evidence
	// base, and the hook contract lock records it.
	agentVersion, contractResolution = s.applyClaudeDesktopEngineEvidence(conn.Name(), agentVersion, contractResolution)
	agentVersion, contractResolution = s.applySandboxHarnessEvidence(conn.Name(), agentVersion, agentExecutable, contractResolution)
	setupTokens, err := connectorSetupTokensFor(cfg.DataDir, conn, apiToken, managed.IsManagedEnterprise(cfg.DeploymentMode))
	if err != nil {
		return connector.SetupOpts{}, err
	}
	configHome, err := s.connectorLifecycleConfigHome(conn)
	if err != nil {
		return connector.SetupOpts{}, err
	}
	setOpenClawListenerAccount(cfg.Connectors.OpenClaw.PluginAccount)
	opts := connector.SetupOpts{
		DataDir:                  cfg.DataDir,
		CodexOtelEnvironment:     cfg.Environment,
		ConfigHome:               configHome,
		OpenClawHome:             cfg.OpenClawHome(),
		OpenClawConfigPath:       cfg.OpenClawConfigPath(),
		OpenClawPluginDir:        cfg.OpenClawExternalPluginDir(),
		OpenClawPluginAccount:    strings.TrimSpace(cfg.Connectors.OpenClaw.PluginAccount),
		OpenClawHooksMode:        cfg.OpenClawHooksMode(),
		OpenClawPromptGate:       cfg.Connectors.OpenClaw.Hooks.PromptGate,
		OpenClawPluginTokenFile:  strings.TrimSpace(cfg.Connectors.OpenClaw.PluginTokenFile),
		OpenClawPluginTokenGroup: strings.TrimSpace(cfg.Connectors.OpenClaw.PluginTokenGroup),
		ProxyAddr:                proxyAddr,
		APIAddr:                  apiAddr,
		APIToken:                 setupTokens.connectorToken,
		HookAPIToken:             setupTokens.hookToken,
		HookAPITokenScoped:       setupTokens.hookTokenScoped,
		GatewayToken:             strings.TrimSpace(apiToken),
		WorkspaceDir:             cfg.ConnectorWorkspaceDir(),
		// The Hermes named profiles Setup registers besides the default one.
		HermesProfiles: cfg.HermesProfileNames(),
		// The hooks' outage mode (config.HookOutageFailMode); Secure Client
		// renders the resolved mode as is (#1163).
		HookFailMode:                     cfg.EffectiveHookOutageFailModeForConnectorAtTier(conn.Name(), policyTier),
		PolicyTier:                       policyTier,
		SecureClientHookDelivery:         cfg.SecureClientIntegration(),
		GuardrailMode:                    cfg.SetupGuardrailModeForConnector(conn.Name()),
		HILTEnabled:                      cfg.EffectiveHILTForConnector(conn.Name()).Enabled,
		InstallCodeGuard:                 false,
		AgentVersion:                     agentVersion,
		AgentExecutable:                  agentExecutable,
		HookContractID:                   contractResolution.Contract.ContractID,
		RouteOnly:                        gatedRouteOnly(cfg, routeOnlySetupFor(cfg, conn.Name(), apiAddr)), // parked until the API port is ours (GAP-1133)
		OpenClawInstallPolicy:            cfg.OpenClawInstallPolicyOn(),
		OpenClawInstallPolicyTimeoutMs:   cfg.OpenClawInstallPolicyTimeoutMs(),
		OpenClawInstallPolicyFailsClosed: cfg.OpenClawInstallPolicyFailsClosed(),
	}
	if conn.Name() == "codex" && !managed.IsManagedEnterprise(cfg.DeploymentMode) {
		team := cfg.Connectors.Codex.NativeReviewTeamID
		if team == "" {
			s.codexNativeReview.Store(nil)
		} else {
			prepared, reviewErr := prepareCodexNativeReviewSetup(team, opts)
			if reviewErr != nil {
				// The ordinary registration still inspects every call, including
				// Computer Use, whenever native review cannot be verified.
				fmt.Fprintf(os.Stderr, "[guardrail] Codex native review unavailable: %v\n", reviewErr)
			} else {
				opts.CodexNativeReview = prepared.options.CodexNativeReview
			}
			s.codexNativeReview.Store(&codexNativeReviewCheck{
				team: team, dataDir: opts.DataDir, apiAddr: opts.APIAddr, prepared: prepared,
			})
		}
	}
	return opts, nil
}

// connectorLifecycleConfigHome carries installer-authenticated custody into
// connector SetupOpts without inventing a Devin vendor environment override.
// Source installs retain the connector's documented platform defaults when
// the DefenseClaw-private native lifecycle binding is absent.
func (s *Sidecar) connectorLifecycleConfigHome(conn connector.Connector) (string, error) {
	if s == nil || s.currentConfig() == nil || conn == nil ||
		!strings.EqualFold(strings.TrimSpace(conn.Name()), "devin") {
		return "", nil
	}
	boundHome, bound := envvars.Lookup("DEFENSECLAW_DEVIN_CONFIG_HOME")
	if !bound {
		return "", nil
	}
	home := s.currentConfig().ConnectorHomeDir("devin")
	// ConnectorHomeDir is the canonical validator for this private binding. It
	// returns empty for a non-absolute, non-normalized, or control-bearing path;
	// require its result to remain the exact installed value so no platform
	// fallback can silently replace malformed custody.
	if strings.TrimSpace(home) == "" || home != boundHome {
		return "", errors.New("DEFENSECLAW_DEVIN_CONFIG_HOME is invalid")
	}
	return home, nil
}

type connectorSetupTokens struct {
	connectorToken  string
	hookToken       string
	hookTokenScoped bool
}

func connectorSetupTokensFor(dataDir string, conn connector.Connector, gatewayToken string, managedMode bool) (connectorSetupTokens, error) {
	fallback := connectorSetupTokens{connectorToken: gatewayToken, hookToken: gatewayToken}
	if conn == nil {
		return fallback, nil
	}
	_, hasHookEndpoint := conn.(connector.HookEndpoint)
	needsHookToken := hasHookEndpoint || connector.IsProxyConnector(conn.Name()) || connector.OwnsManagedHookRuntime(conn)
	if !needsHookToken {
		return fallback, nil
	}
	scoped, err := connector.EnsureHookAPIToken(dataDir, conn.Name())
	if err != nil {
		if managedMode || connector.RequiresScopedHookToken(conn) {
			return connectorSetupTokens{}, err
		}
		// Unmanaged installs historically allowed symlinked/group-writable data
		// directories. Preserve setup by falling back to the already-configured
		// master token and a legacy .token sidecar instead of aborting protection.
		return fallback, nil
	}
	out := connectorSetupTokens{connectorToken: scoped, hookToken: scoped, hookTokenScoped: true}
	// The guardrail proxy authenticates its connector with the gateway token.
	// OpenClaw in native mode (Windows) has no proxy, so it gets only the
	// scoped plugin credential (DESIGN-REVIEW-1 P2-12).
	if connector.UsesGuardrailProxy(conn.Name()) {
		out.connectorToken = gatewayToken
	}
	return out, nil
}

// setupOneConnector performs the full setup-and-verify sequence for a single
// connector in the multi-connector boot loop. It returns an error (rather
// than aborting boot) so the caller can isolate the failure (DN1) and keep
// the other connectors running. On a post-Setup verification failure it
// returns the error to its caller, which owns rollback to the pre-setup
// registration. Teardown here would erase a previously active guard.
func (s *Sidecar) setupOneConnector(ctx context.Context, conn connector.Connector, opts connector.SetupOpts, cache *guardrail.RulePackCache) error {
	rulesPublished := false
	defer func() {
		if !rulesPublished {
			RemoveConnectorRulePackOverrides(conn.Name())
		}
	}()

	support := connector.ConnectorSupportOnHostOS(conn.Name())
	if support.Status == connector.PlatformUnsupported {
		return fmt.Errorf("connector %q is not supported on %s: %s", conn.Name(), runtime.GOOS, support.Reason)
	}
	if support.Status == connector.PlatformPreview {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s is preview on %s: %s\n", conn.Name(), runtime.GOOS, support.Reason)
	}
	// Load + validate this connector's effective rule pack through the
	// shared cache. Connectors sharing a profile read disk once.
	rp, err := loadConnectorRulePack(cache, s.currentConfig(), conn.Name(), "connector "+conn.Name())
	if err != nil {
		return err
	}
	compiledRules, err := compileRulePackCategories(rp)
	if err != nil {
		return fmt.Errorf("connector %s rule pack activation: %w", conn.Name(), err)
	}

	// Inject credentials only after the connector's immutable policy candidate
	// has passed strict load, validation, and gateway compilation.
	conn.SetCredentials(opts.APIToken)

	// Enforce the same hook-contract gate the single-connector path applies in
	// runGuardrail (see HookContractNeedsActionOverride call above). Without
	// this, a multi-connector boot in action mode would silently install
	// connectors whose installed agent version is unknown/unversioned or whose
	// pinned contract drifted — installing an enforcing hook against an
	// unverified surface that may mishandle verdicts. Returning an error here
	// makes the caller (setupConnectorsIsolated) skip just this connector and
	// surface a warning, keeping the other connectors running (DN1), instead of
	// shipping an unverified enforcing hook.
	contractResolution := connector.ResolveHookContract(conn.Name(), opts.AgentVersion)
	// The strictest mode: a Hermes profile in action gets enforcing hooks.
	actionMode := strings.EqualFold(s.currentConfig().SetupGuardrailModeForConnector(conn.Name()), "action")
	strictUnknownVersion := strings.EqualFold(strings.TrimSpace(conn.Name()), "opencode")
	previousLock := connector.LoadHookContractLockEntry(s.currentConfig().DataDir, conn.Name())
	// See runGuardrail: an unchanged agent refused by this release's contract
	// table is a release problem, not upstream drift.
	markUnverified := func(err error) error {
		if connector.AgentUnchangedSinceLock(previousLock, opts.AgentVersion) {
			return fmt.Errorf("%w: %w", errReleaseContractRefusal, err)
		}
		return err
	}
	if err := connector.RequireOpenCodeV2(conn.Name(), opts.AgentVersion); err != nil {
		return markUnverified(fmt.Errorf("%w: %w", ErrHookContractAdmission, err))
	}
	if contractResolution.Status == connector.HookCompatibilityUnknown &&
		(actionMode || strictUnknownVersion) &&
		envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
		return markUnverified(fmt.Errorf("%w: connector %s agent version %q is not covered by a known hook contract: %s (set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing)", ErrHookContractAdmission, conn.Name(), opts.AgentVersion, contractResolution.Reason))
	}
	if contractResolution.Status == connector.HookCompatibilityUnknown &&
		!actionMode && !strictUnknownVersion &&
		envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s agent version %q is not covered by a known hook contract; continuing in observe mode: %s\n", conn.Name(), opts.AgentVersion, contractResolution.Reason)
	}
	if contractResolution.UntestedVersion {
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s agent version %q: %s\n", conn.Name(), opts.AgentVersion, contractResolution.Reason)
	}
	if contractResolution.Status == connector.HookCompatibilityUnversioned &&
		actionMode &&
		envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
		return markUnverified(unversionedAgentAdmissionError(s.currentConfig().DataDir, conn.Name(), opts.AgentVersion, contractResolution.Reason))
	}
	if previous := previousLock; previous.Connector != "" {
		current := connector.NewHookContractLockEntry(opts, conn, version.Current().BinaryVersion)
		// Setup refreshes generated hook artifacts for every configured
		// connector on boot. A stale generated digest is therefore a repair
		// trigger, not an upstream compatibility failure. Keep failing closed
		// only when the agent version or selected contract changed.
		if connector.HookContractCompatibilityDrifted(previous, current) &&
			actionMode &&
			envvars.Getenv("DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT") != "1" {
			if err := hookContractDriftAdmission(conn.Name(), previous, current); err != nil {
				return err
			}
		}
	}

	if err := connector.SetupRecordingCreatedDirs(ctx, conn, opts); err != nil {
		return fmt.Errorf("connector %s setup failed: %w", conn.Name(), err)
	}
	if err := verifyHookScriptsOrRetry(ctx, opts, conn); err != nil {
		return fmt.Errorf("connector %s hook verification failed: %w", conn.Name(), err)
	}
	if err := verifyEffectiveHookRegistration(opts, conn); err != nil {
		return fmt.Errorf("connector %s registration verification failed: %w", conn.Name(), err)
	}
	if err := publishFreshHookRegistrationEvidence(opts, conn); err != nil {
		return fmt.Errorf("connector %s hook contract lock save failed: %w", conn.Name(), err)
	}
	// Publication is deliberately last: a connector that failed Setup or any
	// verification step must not leave a scanner override behind.
	publishConnectorRulePackOverrides(conn.Name(), compiledRules)
	rulesPublished = true
	return nil
}

// proxyShouldBindForConnector returns true when the active connector
// requires the proxy listener to be bound — i.e. the agent's data
// path goes through DefenseClaw. Codex, Claude Code, and other
// hook-native connectors return false: their LLM traffic stays
// direct-to-vendor while telemetry uses hooks/OTel.
// OpenClaw and ZeptoClaw always return true.
//
// Adding a new connector? Default-on (return true) is the
// conservative choice for guardrail-style adapters; only return
// false when the connector ships local hook/native telemetry that keeps
// DefenseClaw visible without a proxy listener.
func proxyShouldBindForConnector(conn connector.Connector, gc *config.GuardrailConfig) bool {
	if conn == nil {
		return true
	}
	if provider, ok := conn.(connector.ConnectorCapabilityProvider); ok {
		switch provider.Capabilities(connector.SetupOpts{}).LLMTrafficMode {
		case connector.LLMTrafficModeProxy:
			return true
		case connector.LLMTrafficModeHooksOnly:
			return false
		}
	}
	// Built-ins that predate ConnectorCapabilityProvider still use the shared
	// proxy classification, which follows the resolved OpenClaw hook mode (no
	// proxy for native OpenClaw on Windows). Unknown/plugin connectors retain
	// the conservative historical default unless they explicitly advertise a
	// traffic mode.
	if connector.UsesGuardrailProxy(conn.Name()) {
		return true
	}
	return !connector.IsKnownBuiltinConnector(conn.Name())
}

func managedEnterpriseGuardianOwnsConnectorLifecycle(cfg *config.Config, conn connector.Connector) bool {
	if cfg == nil || conn == nil || !managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return false
	}
	// The proxy family (OpenClaw, ZeptoClaw) stays with the gateway on every
	// OS. Native OpenClaw on Windows binds no proxy, and the bind test alone
	// handed it to the hook guardian, which has no installer for it.
	if connector.IsProxyConnector(conn.Name()) {
		return false
	}
	return !proxyShouldBindForConnector(conn, &cfg.Guardrail)
}

func lifecycleManagerForConnector(cfg *config.Config, conn connector.Connector) string {
	if managedEnterpriseGuardianOwnsConnectorLifecycle(cfg, conn) {
		return "enterprise_hook_guardian"
	}
	return "gateway"
}

func shouldRunProviderProbeForConnector(conn connector.Connector, gc *config.GuardrailConfig) bool {
	if gc == nil {
		return true
	}
	if gc.AllowEmptyProviders {
		return false
	}
	return proxyShouldBindForConnector(conn, gc)
}

func configuredConnectorName(cfg *config.Config) string {
	if cfg == nil || !cfg.HasConnectorConfigured() {
		return ""
	}
	if name := strings.TrimSpace(cfg.Guardrail.Connector); name != "" {
		return strings.ToLower(name)
	}
	mode := strings.ToLower(strings.TrimSpace(string(cfg.Claw.Mode)))
	if len(cfg.Guardrail.Connectors) > 0 {
		roster := cfg.ActiveConnectors()
		for _, listed := range roster {
			if listed == mode {
				return mode
			}
		}
		return roster[0]
	}
	return mode
}

func proxyShouldBindForConfiguredConnector(cfg *config.Config) bool {
	if cfg == nil || !cfg.HasConnectorConfigured() {
		return false
	}
	name := configuredConnectorName(cfg)
	if connector.UsesGuardrailProxy(name) {
		return true
	}
	return !connector.IsKnownBuiltinConnector(name)
}

// gatewayShouldConnectForConfiguredConnector decides whether the sidecar
// should run its WebSocket gateway dial loop against gateway.host:port.
// This is the OpenClaw fleet client (skill admission / exec approval /
// fleet event forwarding) — NOT the local guardrail proxy listener,
// which proxyShouldBindForConfiguredConnector gates separately.
//
// Heuristic (intentionally connector- + host-derived, no new config
// field):
//
//	openclaw / zeptoclaw       → dial. The WS upstream is the
//	                             whole point of these connectors;
//	                             skipping it would break every
//	                             existing OpenClaw install. Two
//	                             exceptions, both → SKIP: openclaw
//	                             comes only from claw.mode, the host
//	                             is loopback, fleet_mode is unset and
//	                             OpenClaw is not installed (no
//	                             openclaw.json, no binary), reported
//	                             as "OpenClaw is not installed"
//	                             (openClawImpliedButNotInstalled);
//	                             and openclaw + loopback host where
//	                             agent discovery found no OpenClaw:
//	                             nothing can listen there
//	                             (openClawNotInstalledLocally).
//	codex / claudecode + loopback host
//	                           → SKIP. These connectors emit telemetry
//	                             through hooks/native telemetry +
//	                             local API/audit only. The loopback
//	                             default (127.0.0.1:18789) means the
//	                             operator never wired in an OpenClaw
//	                             daemon — nothing is listening there
//	                             and ConnectWithRetry would spin
//	                             forever, pinning health on
//	                             RECONNECTING and spamming gateway.log.
//	codex / claudecode + non-loopback host
//	                           → dial. The operator pointed
//	                             gateway.host at a real upstream
//	                             (LAN IP, FQDN, etc.); they want
//	                             fleet integration alongside hooks.
//	hermes / cursor / copilot
//	                           → SKIP. These connectors are local
//	                             hook/native-telemetry surfaces in
//	                             this PR and do not use the OpenClaw
//	                             fleet WebSocket unless the operator
//	                             explicitly sets fleet_mode=enabled.
//	empty / unknown            → SKIP. Surfacing DISABLED is safer
//	                             than reconnect-loop noise against
//	                             an unconfigured upstream.
//
// Closes the "Gateway: RECONNECTING forever on a codex-only dev box"
// issue without breaking codex+OpenClaw operators who explicitly
// pointed gateway.host at their fleet. The codex+local-OpenClaw
// edge case (rare: OpenClaw daemon on 127.0.0.1 alongside codex)
// has an explicit `gateway.fleet_mode: enabled` override below.
func gatewayShouldConnectForConfiguredConnector(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	fleetMode := strings.ToLower(strings.TrimSpace(cfg.Gateway.FleetMode))
	// A managed standalone deployment is hook-only. Its connectors come
	// from guardrail.connectors; the fleet remains an explicit opt-in.
	// The fleet client authenticates with the gateway's own API token,
	// and on a managed host any local account can bind a loopback port
	// such as the default 127.0.0.1:18789, so that dial would hand the
	// token to whoever listens there. Dial only when the administrator
	// enabled the fleet explicitly and pointed it at another machine.
	if cfg.StandaloneEnterprise() {
		switch fleetMode {
		case "enabled", "on", "true":
			return !gatewayHostIsThisMachine(cfg.Gateway.Host)
		}
		return false
	}
	// Explicit operator override wins over the heuristic. We
	// intentionally fall THROUGH for any unrecognized value (incl.
	// typos) instead of returning a default, so a config typo can't
	// silently flip fleet integration on or off in production.
	switch fleetMode {
	case "enabled", "on", "true":
		return true
	case "disabled", "off", "false", "0":
		return false
	}
	if !cfg.SecureClientIntegration() && slices.Contains(cfg.ActiveConnectors(), "openclaw") {
		return !openClawImpliedButNotInstalled(cfg) && !openClawNotInstalledLocally(cfg)
	}
	switch configuredConnectorName(cfg) {
	case "openclaw":
		// Skip when claw.mode alone implies OpenClaw and nothing on this
		// machine is OpenClaw (#958; see openClawImpliedButNotInstalled), or
		// when discovery found no OpenClaw behind a loopback host.
		return !openClawImpliedButNotInstalled(cfg) && !openClawNotInstalledLocally(cfg)
	case "zeptoclaw":
		// Like OpenClaw, skip the loopback fleet address on a machine where
		// discovery found no ZeptoClaw: it would dial ws://127.0.0.1:18789
		// every 15 s for ever (GAP-0185).
		return (!(isLoopbackGatewayHost(cfg.Gateway.Host)) || !(connector.CachedAgentNotFound(cfg.DataDir, "zeptoclaw")))
	case "codex", "claudecode":
		return !isLoopbackGatewayHost(cfg.Gateway.Host)
	default:
		// Empty / unknown connector: prefer DISABLED over reconnect
		// spam. An operator who genuinely wants fleet dial will set
		// connector=openclaw or wire a non-loopback host.
		return false
	}
}

// openClawNotInstalledLocally reports a loopback fleet address on a machine
// where agent discovery found no OpenClaw. Older init configs named OpenClaw
// by default, so without this check such an install dials 127.0.0.1:18789
// forever and reports the gateway as reconnecting. A remote gateway.host
// still dials, and so does an install whose discovery has not run.
func openClawNotInstalledLocally(cfg *config.Config) bool {
	return isLoopbackGatewayHost(cfg.Gateway.Host) && connector.CachedAgentNotFound(cfg.DataDir, "openclaw")
}

// RequiresFleetGateway reports whether the configured topology depends on the
// OpenClaw fleet WebSocket subsystem. External readiness consumers use the
// same predicate as the sidecar, including the explicit fleet-mode override.
func RequiresFleetGateway(cfg *config.Config) bool {
	return gatewayShouldConnectForConfiguredConnector(cfg)
}

// isLoopbackGatewayHost reports whether host points at the local
// machine. Treats empty / "localhost" / any 127.0.0.0/8 IPv4 / ::1
// IPv6 as loopback. 0.0.0.0 (bind-all) is intentionally NOT loopback
// — operators using it usually mean "any iface", which implies a
// real listener somewhere.
//
// We do NOT do DNS resolution: the heuristic only reads what's in
// the config string. Resolving would slow down sidecar startup,
// add a network failure mode to a pure decision function, and
// could be racy if /etc/hosts changes between Run() and the dial.
// FQDNs are therefore treated as non-loopback — the right answer
// for the only case where they matter (operator pointing at a
// real fleet hostname).
func isLoopbackGatewayHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		// Empty falls back to viper default 127.0.0.1.
		return true
	}
	if h == "localhost" {
		return true
	}
	// Strip surrounding brackets from IPv6 literals (e.g. "[::1]").
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// gatewayHostIsThisMachine reports whether dialing host reaches a listener
// on this machine: a loopback host, or an unspecified (bind-all) address
// such as 0.0.0.0 or ::, which a dial also sends to the local host. The
// managed standalone profile refuses both for the fleet dial.
func gatewayHostIsThisMachine(host string) bool {
	if isLoopbackGatewayHost(host) {
		return true
	}
	h := strings.TrimSpace(strings.ToLower(host))
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsUnspecified()
}

// verifyHookScriptsOnDisk checks that every hook script the connector
// claims to own (HookScriptOwner.HookScriptNames) is present in
// <dataDir>/hooks. Returns the list of missing basenames so callers
// can decide whether to retry Setup, fall back, or fail loud. Connectors
// that do not implement HookScriptOwner contribute no entries — there
// is nothing connector-specific to verify and the generic inspect-*.sh
// scripts are checked separately by the connector's own Setup path.
func verifyHookScriptsOnDisk(opts connector.SetupOpts, conn connector.Connector) []string {
	if conn == nil {
		return nil
	}
	if runtimeProvider, ok := conn.(connector.HookRuntimeArtifactProvider); ok {
		var missing []string
		for _, path := range runtimeProvider.HookRuntimeArtifacts(opts) {
			if strings.TrimSpace(path) == "" {
				missing = append(missing, "<unresolved runtime artifact>")
				continue
			}
			if _, err := os.Stat(path); err != nil {
				missing = append(missing, path)
			}
		}
		return missing
	}
	owner, ok := conn.(connector.HookScriptOwner)
	if !ok {
		return nil
	}
	hookDir := filepath.Join(opts.DataDir, "hooks")
	var missing []string
	for _, name := range owner.HookScriptNames(opts) {
		if _, err := os.Stat(filepath.Join(hookDir, name)); err != nil {
			missing = append(missing, name)
		}
	}
	return missing
}

// verifyHookScriptsOrRetry checks that every connector-owned hook
// script is on disk and, if any are missing, runs a targeted retry of
// JUST the hook writer (not the full Setup). The documented failure
// mode is "hook writer raced / silently missed a write"; re-running
// Setup in full would needlessly re-patch the agent config, re-capture
// managed backups, re-install subprocess enforcement, etc. The narrow
// retry is also safe to invoke unconditionally on a freshly-completed
// install because writeHookScriptsCommonWithFailMode is idempotent
// (MkdirAll + WriteFile, no destructive side-effects).
//
// The ctx argument is reserved for connectors whose hook writer ever
// gains a cancellable code path; the current implementation does not
// require it.
func verifyHookScriptsOrRetry(ctx context.Context, opts connector.SetupOpts, conn connector.Connector) error {
	_ = ctx
	missing := verifyHookScriptsOnDisk(opts, conn)
	if len(missing) == 0 {
		return nil
	}
	if _, ok := conn.(connector.HookRuntimeArtifactProvider); ok {
		return fmt.Errorf("connector %s setup completed but runtime artifacts are missing: %v", conn.Name(), missing)
	}
	fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s setup completed but hook scripts missing on disk: %v — retrying hook writer\n", conn.Name(), missing)
	hookDir := filepath.Join(opts.DataDir, "hooks")
	if err := connector.WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, conn); err != nil {
		return fmt.Errorf("connector %s hook-writer retry after missing-hook detection failed: %w", conn.Name(), err)
	}
	if missing = verifyHookScriptsOnDisk(opts, conn); len(missing) > 0 {
		return fmt.Errorf("connector %s still missing hook scripts after hook-writer retry: %v", conn.Name(), missing)
	}
	fmt.Fprintf(os.Stderr, "[guardrail] connector %s hook-writer retry restored missing hook scripts\n", conn.Name())
	return nil
}

// verifyEffectiveHookRegistration closes the gap between generated artifacts
// and the agent-visible registration. Connector Setup is responsible for
// atomic publication; this final authoritative read prevents ready/active
// state from being published if a concurrent teardown or replacement wins
// after Setup's internal write verification.
func verifyEffectiveHookRegistration(opts connector.SetupOpts, conn connector.Connector) error {
	if conn == nil {
		return errors.New("connector is nil")
	}
	present, err := connector.OwnedHooksPresent(conn, opts)
	if err != nil {
		return fmt.Errorf("connector %s effective hook registration check: %w", conn.Name(), err)
	}
	if !present {
		return fmt.Errorf("connector %s setup completed without an effective hook registration", conn.Name())
	}
	return nil
}

// teardownRemovedConnectorsWhy tears down connectors that were active on
// a previous boot but are absent from the current active set — the
// set-difference path for the multi-connector boot path (removed = previous − current). It is intended to
// run once, before the per-connector setup loop.
//
// Failures are logged and collected (continue-on-error): stale state left by a
// connector being REMOVED must never block bringing up the connectors that
// are still active (DN1), while the returned names remain persisted for a
// later cleanup retry. why names, for each returned name, the error that kept it
// (rel-1-0-10 GAP-1745). Membership is compared case-insensitively so a case
// mismatch can never tear down a connector that is in fact still active.
//
// A previous name the registry cannot resolve is a connector this build no
// longer ships. A retired connector ID is torn down by its teardown-only
// owner and, like a registered connector, returned in failed for a retry
// when that cleanup cannot finish. Any other such name has no teardown owner:
// its agent config files are left untouched, only its DefenseClaw lock entry
// is dropped (dropUnregisteredConnectorState), and it is returned in dropped
// so Sidecar callers can audit it.
//
// retiredWorkspace is the configured connector workspace (claw.workspace_dir)
// the teardown of a retired connector also checks: a workspace-pinned older
// setup registered its hook there.
func teardownRemovedConnectorsWhy(registry *connector.Registry, previous, current []string, opts connector.SetupOpts, retiredWorkspace string, ctx context.Context, configured ...[]string) (failed, dropped []string, why map[string]string) {
	if registry == nil || len(previous) == 0 {
		return nil, nil, nil
	}
	why = map[string]string{}
	keepConfigured := current
	if len(configured) > 0 {
		keepConfigured = configured[0]
	}
	keep := make(map[string]struct{}, len(current))
	for _, n := range current {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			keep[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	for _, prev := range previous {
		prevName := strings.TrimSpace(prev)
		if prevName == "" {
			continue
		}
		if _, still := keep[strings.ToLower(prevName)]; still {
			continue
		}
		old, ok := registry.Get(prevName)
		if !ok {
			if !connectorDroppable(registry, prevName) {
				fmt.Fprintf(os.Stderr, "[guardrail] removed connector %q not in registry and a plugin may still provide it — skipping teardown, retaining for retry\n", prevName)
				failed, why[prevName] = append(failed, prevName), "not in the registry and a plugin may still provide it"
				continue
			}
			if err := retireOrDropUnregisteredConnector(ctx, registry, retiredConnectorOpts(opts.DataDir, retiredWorkspace), prevName, "removed", nil); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: %v\n", err)
				failed, why[prevName] = append(failed, prevName), err.Error()
				continue
			}
			dropped = append(dropped, prevName)
			continue
		}
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s no longer active — tearing down\n", prevName)
		teardownErr := old.Teardown(ctx, opts)
		if teardownErr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] teardown of removed connector %s: %v\n", prevName, teardownErr)
		}
		if err := verifyConnectorRemoved(old, opts, teardownErr); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: removed connector %s left stale state: %v\n", prevName, err)
			failed, why[prevName] = append(failed, prevName), err.Error()
			continue
		}
		if !containsFold(keepConfigured, prevName) {
			if err := removeTeardownHookFiles(registry, old, keepConfigured, opts); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: remove connector %s hook files: %v\n", prevName, err)
				failed, why[prevName] = append(failed, prevName), err.Error()
				continue
			}
		}
		if err := connector.ClearHookContractLockEntry(opts.DataDir, prevName); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: clear hook contract lock for removed connector %s: %v\n", prevName, err)
			failed, why[prevName] = append(failed, prevName), err.Error()
			continue
		}
		if len(keepConfigured) == 0 && !opts.ManagedEnterprise {
			if err := connector.RemoveUnusedSharedHookRuntime(opts.DataDir); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: remove unused shared hook runtime: %v\n", err)
				failed, why[prevName] = append(failed, prevName), err.Error()
				continue
			}
		}
		RemoveConnectorRulePackOverrides(prevName)
		fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s teardown verified clean\n", prevName)
	}
	return failed, dropped, why
}

// removeCreatedDirsOfRemoved removes the empty folders DefenseClaw created for
// each connector in previous that is no longer in keep and whose teardown did
// not fail: the skill and plugin folders the install watcher made and the
// folders of the agent's hook config files, so `setup remove` leaves a home as
// it was before the connector was set up (GAP-2354, GAP-2378). Only empty
// folders go, and one a remaining connector still watches stays. Not done for a
// managed computer, whose folders the administrator owns.
func (s *Sidecar) removeCreatedDirsOfRemoved(registry *connector.Registry, previous, keep, failed []string) {
	cfg := s.currentConfig()
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" || managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return
	}
	var keepDirs []string
	for _, name := range keep {
		keepDirs = append(keepDirs, cfg.CreatedDirsForConnector(name)...)
	}
	for _, name := range previous {
		if name = strings.TrimSpace(name); name == "" || containsFold(keep, name) || containsFold(failed, name) {
			continue
		}
		connector.RemoveWatcherCreatedDirsFor(cfg.DataDir, cfg.CreatedDirsForConnector(name), keepDirs)
		if registry == nil {
			continue
		}
		if conn, ok := registry.Get(name); ok {
			connector.RemoveCreatedDirsOf(conn, connector.SetupOpts{DataDir: cfg.DataDir, WorkspaceDir: cfg.ConnectorWorkspaceDir()})
		}
	}
}

func removeTeardownHookFiles(registry *connector.Registry, removed connector.Connector, current []string, opts connector.SetupOpts) error {
	if opts.ManagedEnterprise || strings.TrimSpace(opts.DataDir) == "" {
		return nil
	}
	peers := make([]connector.Connector, 0, len(current))
	for _, name := range current {
		if strings.EqualFold(strings.TrimSpace(name), removed.Name()) {
			continue
		}
		peer, ok := registry.Get(name)
		if !ok {
			return fmt.Errorf("cannot identify configured connector %q; leaving hook files in place", name)
		}
		peers = append(peers, peer)
	}
	return connector.RemovePerUserConnectorHookFiles(opts, removed, peers)
}

// removedConnectorDocHint points operators at the upgrade notes that list the
// connectors a build no longer ships and how to clean up after them by hand.
const removedConnectorDocHint = "see Upgrade → Renamed and removed connectors " +
	"(https://cisco-ai-defense.github.io/defenseclaw/docs/get-started/upgrade/#renamed-and-removed-connectors)"

// dropUnregisteredConnectorState forgets DefenseClaw's own bookkeeping for a
// connector name that this build does not ship (an older release registered it,
// the operator upgraded, and the registry can no longer resolve it).
//
// There is no teardown owner for such a name, so nothing here may edit the
// agent's host files: guessing at another product's config format is riskier
// than leaving a stale entry the upgrade notes tell the operator how to remove.
// The hook contract lock entry and the in-process rule-pack override are
// cleared, so the full-lock readiness gate stops waiting on a connector that
// can never become ready again, and the hook scripts and OTLP token
// DefenseClaw wrote for that name under dataDir/hooks are removed
// (connector.Registry.RemoveUnshippedConnectorFiles): an agent still pointing
// at a removed script then fails to start the hook instead of running a
// fail-closed script against a route that no longer exists. Names the
// registry does resolve keep the strict teardown-then-verify gate unchanged;
// callers check connectorDroppable first.
func dropUnregisteredConnectorState(registry *connector.Registry, dataDir, name, surface string, clearLock func(dataDir, connectorName string) error) error {
	if clearLock == nil {
		clearLock = connector.ClearHookContractLockEntry
	}
	fmt.Fprintf(os.Stderr,
		"[guardrail] WARNING: %s connector %q is not shipped by this build — dropping its DefenseClaw state; agent config files were not changed; %s\n",
		surface, name, removedConnectorDocHint)
	if err := clearLock(dataDir, name); err != nil {
		return fmt.Errorf("clear hook contract lock for unregistered connector %s: %w", name, err)
	}
	RemoveConnectorRulePackOverrides(name)
	if registry != nil {
		removed, err := registry.RemoveUnshippedConnectorFiles(dataDir, name)
		for _, path := range removed {
			fmt.Fprintf(os.Stderr, "[guardrail] removed DefenseClaw file %s left by connector %q\n", path, name)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: remove DefenseClaw files left by connector %q: %v\n", name, err)
		}
	}
	return nil
}

// connectorDroppable reports whether the state of a name the registry cannot
// resolve may be dropped: a retired connector ID (it has a teardown-only
// owner) or a name no built-in connector or plugin could provide. A plugin
// that failed to load, or a plugin directory that could not be scanned, keeps
// the strict retain-and-retry behaviour.
func connectorDroppable(registry *connector.Registry, name string) bool {
	if _, retired := connector.RetiredConnector(strings.TrimSpace(name)); retired {
		return true
	}
	return registry != nil && registry.NotShipped(name)
}

// retireOrDropUnregisteredConnector handles a name the registry cannot
// resolve. A retired connector ID has a teardown-only owner
// (connector.RetiredConnector). A cleanup it cannot finish or verify is
// returned with the lock entry kept, the way a registered connector's failed
// teardown is: the caller keeps the name (active roster or lock) so a later
// boot retries it. OpenHands and OmniGent (until 1.1) never fail: their
// teardown removes what DefenseClaw wrote and lists the rest. Any other name
// only loses DefenseClaw's lock state (dropUnregisteredConnectorState).
//
// opts is retiredConnectorOpts: the data directory and the configured
// connector workspace, where a workspace-pinned older setup registered its
// hook.
func retireOrDropUnregisteredConnector(ctx context.Context, registry *connector.Registry, opts connector.SetupOpts, name, surface string, clearLock func(dataDir, connectorName string) error) error {
	dataDir := opts.DataDir
	retired, ok := connector.RetiredConnector(name)
	if !ok {
		return dropUnregisteredConnectorState(registry, dataDir, name, surface, clearLock)
	}
	if clearLock == nil {
		clearLock = connector.ClearHookContractLockEntry
	}
	teardownErr := retired.Teardown(ctx, opts)
	logRemovedConnectorLeftovers(retired.Name(), opts)
	if teardownErr != nil {
		return fmt.Errorf("cleanup of retired connector %s: %w; %s", retired.Name(), teardownErr, removedConnectorDocHint)
	}
	if err := retired.VerifyClean(opts); err != nil {
		return fmt.Errorf("retired connector %s left state: %w; %s", retired.Name(), err, removedConnectorDocHint)
	}
	if err := clearLock(dataDir, retired.Name()); err != nil {
		if !connector.IsRemovedConnector(retired.Name()) {
			return fmt.Errorf("clear hook contract lock for retired connector %s: %w", retired.Name(), err)
		}
		// until 1.1: an OpenHands/OmniGent lock entry guards nothing; a
		// leftover one never keeps the name for a retry.
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: clear hook contract lock for %s: %v\n", retired.Name(), err)
	}
	RemoveConnectorRulePackOverrides(retired.Name())
	return nil
}

// removedConnectorNoticeLogged makes the removal notice one line per gateway
// process, not one per removed connector or boot path. until 1.1.
var removedConnectorNoticeLogged atomic.Bool

// logRemovedConnectorLeftovers logs the one removal notice for OpenHands or
// OmniGent (once per process), then one line for each thing its teardown could
// not remove, with the step, so the upgrade log names every such file. until 1.1.
func logRemovedConnectorLeftovers(name string, opts connector.SetupOpts) {
	leftovers, removed := connector.RemovedConnectorLeftovers(name, opts)
	if !removed {
		return
	}
	if removedConnectorNoticeLogged.CompareAndSwap(false, true) {
		fmt.Fprintf(os.Stderr, "[guardrail] %s\n", connector.RemovedConnectorNotice)
	}
	for _, left := range leftovers {
		fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s left %s: %s; to remove it: %s\n", name, left.Path, left.What, left.Step)
	}
}

// retiredConnectorOpts are the options a retired connector's teardown and
// verification get: the data directory and the configured connector
// workspace (claw.workspace_dir), where a workspace-pinned 1.0.x OpenHands
// setup registered its hook (<workspace>/.openhands/hooks.json). Nothing
// else: they write or read no other connector's state.
func retiredConnectorOpts(dataDir, workspaceDir string) connector.SetupOpts {
	return connector.SetupOpts{DataDir: dataDir, WorkspaceDir: workspaceDir}
}

// removeRemovedConnectorLeftovers runs the OpenHands/OmniGent teardown on
// every boot path, single- and multi-connector alike and with no connector
// configured, when a lock entry or a leftover of theirs is there: a 1.0.4
// host that dropped them from the roster kept both, and the single-connector
// and zero-connector boots have no orphan reconcile (GAP-1843, GAP-1926,
// GAP-2018). registry may be nil: a removed connector's teardown never uses it. It runs before any connector transaction captures
// state and never fails a boot. A managed install leaves it to the hook
// guardian, which runs it as each account. until 1.1.
func (s *Sidecar) removeRemovedConnectorLeftovers(ctx context.Context, registry *connector.Registry) {
	cfg := s.currentConfig()
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" || managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return
	}
	opts := s.retiredConnectorOpts()
	for _, name := range []string{"openhands", "omnigent"} {
		locked := connector.LoadHookContractLockEntry(opts.DataDir, name).Connector != ""
		if left, _ := connector.RemovedConnectorLeftovers(name, opts); !locked && len(left) == 0 {
			continue
		}
		if err := retireOrDropUnregisteredConnector(ctx, registry, opts, name, "lock-only", nil); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: %v\n", err)
			continue
		}
		if locked {
			s.auditDroppedConnectorState(name, "lock-only")
		}
	}
	s.reclaimUnguardedConnectorHooks(ctx, registry)
}

// retiredConnectorOpts is retiredConnectorOpts for the current config.
func (s *Sidecar) retiredConnectorOpts() connector.SetupOpts {
	cfg := s.currentConfig()
	if cfg == nil {
		return connector.SetupOpts{}
	}
	return retiredConnectorOpts(cfg.DataDir, cfg.ConnectorWorkspaceDir())
}

// auditDroppedConnectorState records that boot dropped the state of a
// connector this build does not ship.
func (s *Sidecar) auditDroppedConnectorState(name, surface string) {
	if s == nil || s.logger == nil {
		return
	}
	_ = s.logger.LogAction(
		string(audit.ActionSetupHookConnector),
		name,
		fmt.Sprintf("connector=%s action=drop-unregistered surface=%s host_files=untouched", name, surface),
	)
}

type orphanConnectorOptsResolver func(connector.Connector) (connector.SetupOpts, error)

type orphanConnectorReconcileOps struct {
	resolveOpts orphanConnectorOptsResolver
	clearLock   func(dataDir, connectorName string) error
	// workspaceDir is the configured connector workspace a retired
	// connector's teardown also checks (retiredConnectorOpts).
	workspaceDir string
	// audit, when set, records each unregistered connector whose lock entry
	// was dropped.
	audit func(connectorName string)
}

// reconcileOrphanedConnectorRegistrations removes protected lock evidence and
// host hooks that are absent from both the last published active roster and the
// requested configuration. These entries can be left by pre-transactional
// connector switches. Treating them as readiness-irrelevant would weaken the
// full-lock gate, while restoring them into the active roster would invent
// configuration. Cleanup therefore runs as a bounded recovery transaction
// before the requested setup snapshot is captured.
//
// A lock-only name the registry cannot resolve belongs to a connector this
// build no longer ships. Its lock entry is dropped without touching host files
// (dropUnregisteredConnectorState); this relaxes the full-lock gate only for
// names that no registered connector could ever satisfy.
func reconcileOrphanedConnectorRegistrations(
	ctx context.Context,
	registry *connector.Registry,
	dataDir string,
	desired []string,
	ops orphanConnectorReconcileOps,
) error {
	if registry == nil || ops.resolveOpts == nil || ops.clearLock == nil {
		return errors.New("orphaned connector reconciliation owner is unavailable")
	}
	entries, err := connector.LoadProtectedHookContractLockEntries(dataDir)
	if err != nil {
		return fmt.Errorf("load protected hook contract roster: %w", err)
	}
	desiredSet := make(map[string]struct{}, len(desired))
	for _, rawName := range desired {
		if name := strings.ToLower(strings.TrimSpace(rawName)); name != "" {
			desiredSet[name] = struct{}{}
		}
	}
	needsAuthority := false
	for name := range entries {
		if _, requested := desiredSet[name]; !requested {
			needsAuthority = true
			break
		}
	}
	if !needsAuthority {
		return nil
	}
	previous, err := connector.LoadProtectedActiveConnectors(dataDir)
	if err != nil {
		return fmt.Errorf("load protected active connector roster: %w", err)
	}
	retained := make(map[string]struct{}, len(desiredSet)+len(previous))
	for name := range desiredSet {
		retained[name] = struct{}{}
	}
	for _, name := range previous {
		retained[name] = struct{}{}
	}
	orphans := make([]string, 0)
	for name := range entries {
		if _, keep := retained[name]; !keep {
			orphans = append(orphans, name)
		}
	}
	sort.Strings(orphans)

	for _, name := range orphans {
		entry := entries[name]
		conn, ok := registry.Get(name)
		if !ok {
			if !connectorDroppable(registry, name) {
				return fmt.Errorf("protected lock-only connector %q is not registered and a plugin may still provide it (check plugin discovery); %s", name, removedConnectorDocHint)
			}
			// until 1.1: an OpenHands/OmniGent lock entry runs its teardown
			// too; it removes what DefenseClaw wrote and the entry, so the
			// next boot finds no orphan (GAP-1843).
			retiredOpts := retiredConnectorOpts(dataDir, ops.workspaceDir)
			if err := retireOrDropUnregisteredConnector(ctx, registry, retiredOpts, name, "lock-only", ops.clearLock); err != nil {
				return err
			}
			if ops.audit != nil {
				ops.audit(name)
			}
			continue
		}
		opts, err := ops.resolveOpts(conn)
		if err != nil {
			return fmt.Errorf("resolve lock-only connector %s teardown scope: %w", name, err)
		}
		point := multiConnectorSetupRollbackPoint{
			conn:         conn,
			opts:         opts,
			previousLock: entry,
		}
		if entry.RegistrationPosture != nil {
			opts, err = priorConnectorSetupOpts(point)
			if err != nil {
				return fmt.Errorf("resolve lock-only connector %s recorded posture: %w", name, err)
			}
		} else {
			// Older entries predate registration_posture. They are recoverable
			// only when the connector's current canonical config locations are
			// exactly the protected locations recorded in the lock.
			if err := requireExactOrphanHookLocations(opts, conn, entry); err != nil {
				return fmt.Errorf("validate lock-only connector %s teardown scope: %w", name, err)
			}
			opts.HookFailMode = entry.HookFailMode
			opts.AgentVersion = entry.RawAgentVersion
			opts.AgentExecutable = entry.AgentExecutable
			opts.HookContractID = entry.ContractID
		}
		restoreActiveState, err := connector.MarkConnectorInactive(dataDir, name)
		if err != nil {
			return fmt.Errorf("mark lock-only connector %s inactive: %w", name, err)
		}
		if err := conn.Teardown(ctx, opts); err != nil {
			return restoreOrphanActiveStateAfterFailure(
				restoreActiveState,
				fmt.Errorf("teardown lock-only connector %s: %w", name, err),
			)
		}
		if err := conn.VerifyClean(opts); err != nil {
			return restoreOrphanActiveStateAfterFailure(
				restoreActiveState,
				fmt.Errorf("verify lock-only connector %s cleanup: %w", name, err),
			)
		}
		if err := ops.clearLock(dataDir, name); err != nil {
			return restoreOrphanActiveStateAfterFailure(
				restoreActiveState,
				fmt.Errorf("clear lock-only connector %s contract evidence: %w", name, err),
			)
		}
		fmt.Fprintf(os.Stderr, "[guardrail] reconciled orphaned connector registration: %s\n", name)
	}
	return nil
}

func restoreOrphanActiveStateAfterFailure(restore func() error, stageErr error) error {
	if restore == nil {
		return errors.Join(stageErr, errors.New("restore prior active connector state: restore authority is unavailable"))
	}
	if err := restore(); err != nil {
		return errors.Join(stageErr, fmt.Errorf("restore prior active connector state: %w", err))
	}
	return stageErr
}

func requireExactOrphanHookLocations(
	opts connector.SetupOpts,
	conn connector.Connector,
	entry connector.HookContractLockEntry,
) error {
	recorded, err := canonicalConnectorPathSet(entry.Locations.HookConfigPaths)
	if err != nil {
		return fmt.Errorf("recorded hook config paths: %w", err)
	}
	resolved, err := canonicalConnectorPathSet(connector.ResolvedConnectorLocations(opts, conn).HookConfigPaths)
	if err != nil {
		return fmt.Errorf("resolved hook config paths: %w", err)
	}
	if len(recorded) == 0 || !reflect.DeepEqual(recorded, resolved) {
		return fmt.Errorf("protected hook config locations do not match the current canonical teardown scope")
	}
	return nil
}

func canonicalConnectorPathSet(paths []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(paths))
	for _, rawPath := range paths {
		path := strings.TrimSpace(rawPath)
		if path == "" || path != rawPath || strings.ContainsAny(path, "\x00\r\n") || !filepath.IsAbs(path) {
			return nil, fmt.Errorf("non-canonical absolute path %q", rawPath)
		}
		clean := filepath.Clean(path)
		if clean != path {
			return nil, fmt.Errorf("non-canonical absolute path %q", rawPath)
		}
		if runtime.GOOS == "windows" {
			clean = strings.ToLower(clean)
		}
		if _, duplicate := set[clean]; duplicate {
			return nil, fmt.Errorf("duplicate path %q", rawPath)
		}
		set[clean] = struct{}{}
	}
	return set, nil
}

// removedConnectorRollbackCandidates captures enough unfiltered authority to
// restore every connector which can be safely removed during an enabled
// multi-connector boot. A candidate without a complete prior lock/posture is
// retained in failedRemoved and is not torn down: removing it without rollback
// authority could make a later active-roster publication failure incoherent.
func (s *Sidecar) removedConnectorRollbackCandidates(
	registry *connector.Registry,
	previous, current []string,
	apiToken, proxyAddr, apiAddr string,
	lockState *connector.HookContractLockSnapshot,
) ([]multiConnectorSetupRollbackPoint, []string, []string, map[string]string) {
	if registry == nil || len(previous) == 0 {
		return nil, nil, nil, nil
	}
	why := map[string]string{}
	keep := make(map[string]struct{}, len(current))
	for _, name := range current {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			keep[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	var candidates []multiConnectorSetupRollbackPoint
	var failed []string
	// dropped lists the names that left the roster here without a teardown
	// (no build-shipped owner, or no lock and nothing installed), so a
	// caller that must account for every previous name counts them (GAP-2617).
	var dropped []string
	for _, previousName := range previous {
		name := strings.TrimSpace(previousName)
		if name == "" {
			continue
		}
		if _, stillActive := keep[strings.ToLower(name)]; stillActive {
			continue
		}
		conn, ok := registry.Get(name)
		if !ok {
			if !connectorDroppable(registry, name) {
				fmt.Fprintf(os.Stderr, "[guardrail] removed connector %q not in registry and a plugin may still provide it — retaining for teardown retry\n", name)
				failed, why[name] = append(failed, name), "not in the registry and a plugin may still provide it"
				continue
			}
			// No build-shipped owner can tear this name down, so retrying would
			// fail forever. Drop DefenseClaw's lock state and leave host files.
			if err := retireOrDropUnregisteredConnector(context.Background(), registry, s.retiredConnectorOpts(), name, "removed", nil); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: %v — retaining for teardown retry\n", err)
				failed, why[name] = append(failed, name), err.Error()
				continue
			}
			s.auditDroppedConnectorState(name, "removed")
			dropped = append(dropped, name)
			continue
		}
		opts, err := s.connectorSetupOptsChecked(conn, apiToken, proxyAddr, apiAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s rollback authority unavailable — retaining for teardown retry: %v\n", name, err)
			failed, why[name] = append(failed, name), err.Error()
			continue
		}
		conn.SetCredentials(opts.APIToken)
		point := multiConnectorSetupRollbackPoint{
			conn:             conn,
			opts:             opts,
			previouslyActive: true,
			previousLock:     lockState.RawEntry(name),
		}
		if dropRemovedConnectorWithNothingInstalled(conn, opts, point.previousLock) {
			// No lock and no registration: retrying its teardown on every
			// start can never succeed and only keeps a connector the config
			// no longer names in the active roster (GAP-2617).
			fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s has no hook contract lock and nothing installed — removed its hook credential and dropped it from the active roster\n", name)
			s.auditDroppedConnectorState(name, "removed-unregistered")
			dropped = append(dropped, name)
			continue
		}
		priorOpts, err := priorConnectorSetupOpts(point)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s has incomplete rollback evidence — retaining for teardown retry: %v\n", name, err)
			failed, why[name] = append(failed, name), err.Error()
			continue
		}
		pluginName := strings.ToLower(strings.TrimSpace(name))
		if pluginName == "opencode" || (pluginName == "amp" && runtime.GOOS == "windows") {
			point.pluginSnapshot, err = connector.CapturePluginArtifactRegistrationSnapshot(priorOpts, pluginName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] removed %s plugin rollback snapshot failed — retaining for teardown retry: %v\n", name, err)
				failed, why[name] = append(failed, name), err.Error()
				continue
			}
		}
		candidates = append(candidates, point)
	}
	return candidates, failed, dropped, why
}

// dropRemovedConnectorWithNothingInstalled reports whether a connector that
// left the configuration can leave the active roster without a teardown: it
// has no hook contract lock entry and a clean VerifyClean (no hooks, plugin or
// env DefenseClaw wrote in the agent's files). The per-user hook credential an
// older release may have issued for it is the only thing left; it is removed
// first (what Teardown does), so no route accepts it once the name is gone.
// Any lock, registration or a credential that cannot be removed keeps the
// strict retain-for-retry path.
func dropRemovedConnectorWithNothingInstalled(conn connector.Connector, opts connector.SetupOpts, lock connector.HookContractLockEntry) bool {
	if conn == nil || strings.TrimSpace(lock.Connector) != "" {
		return false
	}
	if err := conn.VerifyClean(opts); err != nil {
		return false
	}
	if err := connector.RemoveHookAPIToken(opts.DataDir, conn.Name()); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s: remove its hook credential: %v — retaining for teardown retry\n", conn.Name(), err)
		return false
	}
	return true
}

// teardownRemovedConnectorCandidates removes only connectors for which the
// caller already holds exact roster/lock/registration rollback authority. why
// holds, for each failed name, the error that failed it: the start error names
// it, so a user does not have to find it in gateway.log (rel-1-0-10 GAP-1549).
func teardownRemovedConnectorCandidates(
	candidates []multiConnectorSetupRollbackPoint,
	ctx context.Context,
	cleanup ...func(connector.Connector, connector.SetupOpts) error,
) ([]multiConnectorSetupRollbackPoint, []string, map[string]string) {
	removed := make([]multiConnectorSetupRollbackPoint, 0, len(candidates))
	var failed []string
	why := map[string]string{}
	for _, candidate := range candidates {
		name := candidate.conn.Name()
		priorOpts, err := priorConnectorSetupOpts(candidate)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s rollback evidence became invalid — retaining for teardown retry: %v\n", name, err)
			failed, why[name] = append(failed, name), err.Error()
			continue
		}
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s no longer active — tearing down transactionally\n", name)
		teardownErr := candidate.conn.Teardown(ctx, priorOpts)
		if teardownErr != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] teardown of removed connector %s: %v\n", name, teardownErr)
		}
		if err := verifyConnectorRemoved(candidate.conn, priorOpts, teardownErr); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: removed connector %s left stale state: %v\n", name, err)
			failed, why[name] = append(failed, name), err.Error()
			continue
		}
		if len(cleanup) > 0 {
			if err := cleanup[0](candidate.conn, priorOpts); err != nil {
				fmt.Fprintf(os.Stderr, "[guardrail] WARNING: remove connector %s hook files: %v\n", name, err)
				failed, why[name] = append(failed, name), err.Error()
				continue
			}
		}
		if err := connector.ClearHookContractLockEntry(priorOpts.DataDir, name); err != nil {
			fmt.Fprintf(os.Stderr, "[guardrail] WARNING: clear hook contract lock for removed connector %s: %v\n", name, err)
			failed, why[name] = append(failed, name), err.Error()
			continue
		}
		removed = append(removed, candidate)
		fmt.Fprintf(os.Stderr, "[guardrail] removed connector %s teardown verified clean with rollback authority retained\n", name)
	}
	return removed, failed, why
}

// connectorTeardownCauses names each failed connector with the error that
// failed its teardown, for the error the start returns.
func connectorTeardownCauses(failed []string, why map[string]string) string {
	parts := make([]string, 0, len(failed))
	for _, name := range failed {
		if cause := strings.TrimSpace(why[name]); cause != "" {
			parts = append(parts, name+" ("+cause+")")
		} else {
			parts = append(parts, name)
		}
	}
	return strings.Join(parts, "; ")
}

// connectorSwitchRefusal is the error of a switch refused before any teardown:
// a previous connector has no complete rollback authority.
func connectorSwitchRefusal(previousName, requestedName string, unavailable []string, why map[string]string) error {
	return fmt.Errorf(
		"refuse connector switch %s to %s without complete prior-registration rollback authority%s",
		previousName, requestedName, connectorCausesSuffix(unavailable, why),
	)
}

// connectorSwitchTeardownFailure is the error of a switch whose teardown
// failed: the prior registration was restored (rollbackErr nil) or the
// restore itself failed.
func connectorSwitchTeardownFailure(previousName, requestedName string, failed []string, why map[string]string, rollbackErr error) error {
	causes := connectorTeardownCauses(failed, why)
	if rollbackErr != nil {
		return fmt.Errorf(
			"connector switch %s to %s teardown failed: %s; prior-registration rollback incomplete: %w",
			previousName, requestedName, causes, rollbackErr,
		)
	}
	return fmt.Errorf(
		"connector switch %s to %s teardown failed: %s; restored the prior connector registration",
		previousName, requestedName, causes,
	)
}

// connectorCausesSuffix is ": <connector> (<cause>); ..." for the connectors in
// names, or "" when none is named.
func connectorCausesSuffix(names []string, why map[string]string) string {
	if len(names) == 0 {
		return ""
	}
	return ": " + connectorTeardownCauses(names, why)
}

// failGuardrailWithRollback is the shared fail-loud path for connector
// boot errors. It logs the failure with a stable surface label so
// operators can grep for the originating phase, rolls the partial
// setup back via recordAndRollbackFailedConnectorSetup, surfaces
// Guardrail=Error in the health snapshot, and returns the wrapped
// error so the caller can propagate it to the sidecar errCh.
//
// Centralising the sequence here keeps the two failure paths in
// runGuardrail (Setup error / hook verification error) in lockstep —
// any change to logging, rollback ordering, or health-state shape
// happens once and is covered by a single integration test.
func (s *Sidecar) failGuardrailWithRollback(ctx context.Context, opts connector.SetupOpts, conn connector.Connector, surface string, err error, authority ...multiConnectorSetupTransaction) error {
	if conn == nil || err == nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[guardrail] connector %s %s failed: %v\n", conn.Name(), surface, err)
	previouslyActive := !opts.ManagedEnterprise && len(authority) > 0 && len(authority[0].applied) > 0 && authority[0].applied[0].previouslyActive
	if previouslyActive && !errors.Is(err, connector.ErrSetupRefusedUnchanged) {
		err = fmt.Errorf("%w%s", err, refreshRefusalNextStep(err))
	}
	if !previouslyActive && !errors.Is(err, connector.ErrSetupRefusedUnchanged) {
		recordAndRollbackFailedConnectorSetup(conn, opts, ctx)
	}
	if s != nil && s.health != nil {
		s.health.SetGuardrail(StateError, err.Error(), nil)
	}
	return err
}

func (s *Sidecar) saveSingleConnectorReadyState(
	ctx context.Context,
	opts connector.SetupOpts,
	conn connector.Connector,
	rollbackAuthority ...multiConnectorSetupTransaction,
) error {
	transaction := multiConnectorSetupTransaction{}
	hasTransaction := false
	if len(rollbackAuthority) > 0 {
		transaction = rollbackAuthority[0]
		hasTransaction = transaction.hookLockState != nil
	}
	previousLock := connector.HookContractLockEntry{}
	if !hasTransaction {
		// Compatibility-only direct callers retain the historical fallback.
		// Production setup always supplies the unfiltered snapshot authority.
		previousLock = connector.LoadHookContractLockEntry(opts.DataDir, conn.Name())
	}
	failAndRestoreLock := func(surface string, cause error) error {
		failed := s.failGuardrailWithRollback(ctx, opts, conn, surface, cause, transaction)
		var restoreErr error
		if hasTransaction {
			restoreErr = rollbackMultiConnectorPublication(ctx, transaction)
		} else {
			restoreErr = restoreFailedConnectorLock(opts.DataDir, conn.Name(), previousLock)
		}
		if restoreErr != nil {
			failed = fmt.Errorf("%w; restore prior hook contract lock: %v", failed, restoreErr)
			if s != nil && s.health != nil {
				s.health.SetGuardrail(StateError, failed.Error(), nil)
			}
		}
		return failed
	}
	if err := publishFreshHookRegistrationEvidence(opts, conn); err != nil {
		lockErr := fmt.Errorf("connector %s hook contract lock save failed: %w", conn.Name(), err)
		return failAndRestoreLock("hook contract lock", lockErr)
	}
	if err := connector.SaveActiveConnectors(opts.DataDir, append([]string{conn.Name()}, transaction.keptRegistrations...)); err != nil {
		stateErr := fmt.Errorf("connector %s active state save failed after hook contract publication: %w", conn.Name(), err)
		return failAndRestoreLock("active state", stateErr)
	}
	return nil
}

// ErrHookContractAdmission is returned when action-mode setup refuses a
// connector before writing hook files. Callers must not tear down an already
// installed hook surface for this error — the existing registration is still
// the last verified contract.
var ErrHookContractAdmission = errors.New("hook contract admission failed")

// agentVersionUnread marks a refusal of an unversioned agent whose binary
// discovery found but whose version it could not read; its text is the cause.
// The next step is the cause's own, never closing an agent that is not the
// problem (GAP-1167, GAP-2479).
type agentVersionUnread string

func (e agentVersionUnread) Error() string { return string(e) }

// unversionedAgentAdmissionError is the action-mode refusal of an agent with
// no probed version. When discovery recorded why it has no version, the
// refusal quotes it and names the fix for that cause; the admission rule is
// unchanged.
func unversionedAgentAdmissionError(dataDir, name, agentVersion, reason string) error {
	probe, cause := connector.CachedAgentVersionProbeError(dataDir, name)
	if probe == "" && connector.CachedAgentNotFound(dataDir, name) {
		// The connector is enrolled but discovery found no agent binary for
		// this account, so there is no version to read and no open agent to
		// close. The fix is the agent or the connector, never the drift env
		// (GAP-2520).
		return fmt.Errorf("%w: connector %s agent version %q is not verified against a known hook contract: %w; put the agent back on the PATH of this account, or remove the connector (defenseclaw setup remove %s)", ErrHookContractAdmission, name, agentVersion, agentVersionUnread("discovery did not find the agent on the PATH of this account"), name)
	}
	if probe == "" {
		return fmt.Errorf("%w: connector %s agent version %q is not verified against a known hook contract: %s (set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 only for exploratory testing)", ErrHookContractAdmission, name, agentVersion, reason)
	}
	var why agentVersionUnread
	var next string
	switch cause {
	case connector.AgentVersionProbeDidNotRun:
		why, next = "the agent did not run when discovery read its version", "make it run from this account, for example by putting its runtime on PATH"
	case connector.AgentVersionProbeTimedOut:
		why, next = "the agent did not answer its version probe in time", "start it once from this account so its first start finishes (a cold disk or a busy host makes it slow)"
	case connector.AgentVersionProbeUntrustedPath:
		why, next = "discovery did not run the agent because its install path is not trusted", "install it where only administrators or this account can write, or put that install first on PATH"
	case connector.AgentVersionProbeNotProbed:
		why, next = "discovery has not read the agent's version yet", "check that it starts from this account"
	default:
		why, next = "discovery could not read the agent's version", "check that it starts from this account and prints its version"
	}
	return fmt.Errorf("%w: connector %s agent version %q is not verified against a known hook contract: %w (%s); %s", ErrHookContractAdmission, name, agentVersion, why, probe, next)
}

// refreshRefusalNextStep is the next step a failed refresh of an active
// connector names. Only a cause an open agent can explain tells the user to
// close it. An agent discovery could not find or read names its own fix
// (GAP-1167, GAP-2479, GAP-2520), and an agent that answered a setup probe
// too slowly is started once first (GAP-2520). An agent installed where
// another account can write is reinstalled, not closed (GAP-2479). A plugin
// folder another account can write is fixed with the command its refusal
// names, then the gateway is restarted (GAP-0730). An openclaw.json that is
// not valid JSON5 is fixed in the file named, then the gateway is restarted
// (GAP-0907).
func refreshRefusalNextStep(err error) string {
	switch {
	case errors.As(err, new(agentVersionUnread)):
		return ", then run: defenseclaw upgrade"
	case errors.Is(err, connector.ErrAgentVersionProbeTimeout):
		return "; the agent answered too slowly (a cold first start or a busy host): start it once from this account and let it finish, then run: defenseclaw upgrade"
	case errors.Is(err, connector.ErrPluginFolderCustody), errors.Is(err, connector.ErrOpenClawConfigSyntax):
		// The refusal names the folders and the command that clears it, or
		// the file, line and text of an openclaw.json that is not JSON5; a
		// closed agent or an upgrade changes neither (GAP-0730, GAP-0907).
		return "; then run: defenseclaw-gateway restart"
	case errors.Is(err, connector.ErrAgentInstallNotTrusted):
		return "; the agent is installed where another account can write: install it where only administrators or this account can write, or remove that write access, then run: defenseclaw upgrade"
	default:
		return "; close the agent holding its settings, then run: defenseclaw upgrade"
	}
}

// GuardrailAgentSettingsRefused is the guardrail health detail that maps each
// connector rerunning setup cannot start to the reason, so status can name
// the fix: the agent's own settings refused the hooks
// (connector.ErrAgentConfigRefusal, GAP-0578), or the agent is no longer
// installed for this account (GAP-0492). The key keeps its released name.
const GuardrailAgentSettingsRefused = "connectors_refused_by_agent_settings"

// GuardrailNotStartedReasons is the guardrail health detail that maps each
// configured connector this start did not start (connectors_not_started) to
// the reason its setup gave. Setup's readiness wait reports it for the
// connector it adds, so a missing agent is named instead of a roster mismatch
// (GAP-0620).
const GuardrailNotStartedReasons = "connectors_not_started_reasons"

// GuardrailNotStartedRepairs is the guardrail health detail that maps a
// connector in GuardrailNotStartedReasons to the repair its refusal carries,
// as fields apart from the reason: the reason is prose, and a repair holds
// paths and accounts a reader must be able to copy exactly (GAP-0731).
const GuardrailNotStartedRepairs = "connectors_not_started_repairs"

// NotStartedRepair is the repair of a refusal: the shell command that repairs
// what a command can repair and the steps only a person can take. A field
// longer than notStartedRepairMaxBytes is left out, never cut, and OmittedBytes
// says how many bytes were left out.
type NotStartedRepair struct {
	Fix          string `json:"fix,omitempty"`
	ByHand       string `json:"by_hand,omitempty"`
	OmittedBytes int    `json:"omitted_bytes,omitempty"`
}

// notStartedReasonMaxBytes bounds one reason in guardrail health.
const notStartedReasonMaxBytes = 1024

// notStartedRepairMaxBytes bounds each field of a repair in guardrail health.
const notStartedRepairMaxBytes = 8192

func (t *multiConnectorSetupTransaction) noteNotStarted(name string, err error) {
	if err == nil {
		return
	}
	if t.notStartedReasons == nil {
		t.notStartedReasons = map[string]string{}
	}
	key := strings.ToLower(strings.TrimSpace(name))
	reason, repair := splitNotStartedRefusal(err)
	t.notStartedReasons[key] = boundNotStartedReason(reason)
	delete(t.notStartedRepairs, key)
	if repair != (NotStartedRepair{}) {
		if t.notStartedRepairs == nil {
			t.notStartedRepairs = map[string]NotStartedRepair{}
		}
		t.notStartedRepairs[key] = repair
	}
}

// splitNotStartedRefusal returns the text of err with the repair of a
// refusal that carries one (connector.RepairedRefusal) taken out of it, and
// that repair. The repair comes from the error's own fields, never from its
// text, so no name in the text can move the boundary between the two.
func splitNotStartedRefusal(err error) (string, NotStartedRepair) {
	var refusal connector.RepairedRefusal
	if !errors.As(err, &refusal) {
		return err.Error(), NotStartedRepair{}
	}
	text, whole := err.Error(), refusal.Error()
	if at := strings.LastIndex(text, whole); at >= 0 {
		text = text[:at] + refusal.CauseText() + text[at+len(whole):]
	}
	fix, byHand := refusal.Repair()
	var repair NotStartedRepair
	for _, field := range []struct {
		value string
		to    *string
	}{{fix, &repair.Fix}, {byHand, &repair.ByHand}} {
		if len(field.value) > notStartedRepairMaxBytes {
			repair.OmittedBytes += len(field.value)
			continue
		}
		*field.to = field.value
	}
	return text, repair
}

// boundNotStartedReason bounds a reason at notStartedReasonMaxBytes.
func boundNotStartedReason(reason string) string {
	if len(reason) <= notStartedReasonMaxBytes {
		return reason
	}
	return strings.ToValidUTF8(reason[:notStartedReasonMaxBytes], "") + " [truncated; the gateway log has the rest]"
}

// notStartedReasonsFor returns the recorded reasons of the connectors in
// notStarted, the ones a later setup in the same start did not bring up.
func (t *multiConnectorSetupTransaction) notStartedReasonsFor(notStarted []string) map[string]string {
	reasons := map[string]string{}
	for _, name := range notStarted {
		key := strings.ToLower(strings.TrimSpace(name))
		if reason, ok := t.notStartedReasons[key]; ok {
			reasons[key] = reason
		}
	}
	return reasons
}

// notStartedRepairsFor returns the recorded repairs of the connectors in
// notStarted.
func (t *multiConnectorSetupTransaction) notStartedRepairsFor(notStarted []string) map[string]NotStartedRepair {
	repairs := map[string]NotStartedRepair{}
	for _, name := range notStarted {
		key := strings.ToLower(strings.TrimSpace(name))
		if repair, ok := t.notStartedRepairs[key]; ok {
			repairs[key] = repair
		}
	}
	return repairs
}

// GuardrailHookContractAdmissionRefused is the guardrail health detail that
// lists the connectors refused by the hook-contract admission gate when that
// refusal alone stopped the guardrail. The rest of the gateway keeps running.
const GuardrailHookContractAdmissionRefused = "hook_contract_admission_refused"

// errReleaseContractRefusal marks an admission refusal that this release's
// hook-contract table caused for an agent a previous release admitted. It is
// never reported as upstream drift (exit 3): an upgrade must roll back.
var errReleaseContractRefusal = errors.New("refused by this release's hook-contract table for an agent that an earlier release admitted")

// hookContractAdmissionRefusal names the connectors behind a guardrail that
// stopped at the admission gate, so health can report them without parsing
// error text. It matches ErrHookContractAdmission.
type hookContractAdmissionRefusal struct {
	connectors []string
	err        error
}

func (e *hookContractAdmissionRefusal) Error() string { return e.err.Error() }

func (e *hookContractAdmissionRefusal) Unwrap() error { return e.err }

func guardrailFailureDetails(err error) map[string]interface{} {
	var refusal *hookContractAdmissionRefusal
	if !errors.As(err, &refusal) || len(refusal.connectors) == 0 {
		return nil
	}
	return map[string]interface{}{
		GuardrailHookContractAdmissionRefused: append([]string(nil), refusal.connectors...),
	}
}

// hookContractDriftAdmission refuses upstream agent drift to a version with
// no compatible hook contract. A contract change that only a different
// DefenseClaw release introduced for the same agent version is expected after
// an upgrade or rollback, and an agent update to a version that still
// resolves to a contract is routine: both are logged and admitted, and the
// Setup that follows refreshes the lock.
func hookContractDriftAdmission(name string, previous, current connector.HookContractLockEntry) error {
	if connector.HookContractChangedByDefenseClawRelease(previous, current) {
		writer := "an earlier DefenseClaw release"
		if previous.DefenseClawVersion != "" {
			writer = "DefenseClaw " + previous.DefenseClawVersion
		}
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s hook contract %s (written by %s) is now %s in DefenseClaw %s; agent version %q is unchanged, refreshing the lock\n",
			name, previous.ContractID, writer, current.ContractID, current.DefenseClawVersion, current.RawAgentVersion)
		return nil
	}
	if connector.HookContractAgentUpdateAdmitted(previous, current) && current.CompatibilityStatus == connector.HookCompatibilityNotGated {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: connector %s agent version changed from %q to %q; its hooks are not version-gated, refreshing the lock\n",
			name, previous.RawAgentVersion, current.RawAgentVersion)
		return nil
	}
	if connector.HookContractAgentUpdateAdmitted(previous, current) {
		fmt.Fprintf(os.Stderr, "[guardrail] connector %s agent version changed from %q to %q; hook contract %s is compatible (%s), refreshing the lock\n",
			name, previous.RawAgentVersion, current.RawAgentVersion, current.ContractID, current.CompatibilityReason)
		return nil
	}
	return fmt.Errorf("%w: connector %s hook contract drift detected: previous version=%q contract=%s current version=%q contract=%s (rerun discovery/setup to refresh the lock, or set DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 for exploratory testing)", ErrHookContractAdmission, name, previous.RawAgentVersion, previous.ContractID, current.RawAgentVersion, current.ContractID)
}

func publishFreshHookRegistrationEvidence(opts connector.SetupOpts, conn connector.Connector) error {
	lockEntry := connector.NewHookContractLockEntry(opts, conn, version.Current().BinaryVersion)
	if err := connector.SaveFreshHookContractLockEntry(opts.DataDir, lockEntry); err != nil {
		return err
	}
	current, err := connector.HookRuntimeRegistrationCurrent(
		opts,
		conn,
		version.Current().BinaryVersion,
	)
	if err != nil {
		return fmt.Errorf("verify fresh runtime registration evidence: %w", err)
	}
	if !current {
		return errors.New("fresh runtime registration evidence does not match the active connector contract")
	}
	return nil
}

// verifyConnectorRemoved is the clean-removal proof of a teardown whose error
// the caller only logs: VerifyClean, and, after a teardown that failed, the
// absence of the hook credential it issued. A teardown that removed the hook
// registration but could not delete the connector-scoped token left a
// credential that still authenticates to its hook route; the removal is then
// not complete, so the lock entry stays and the next start retries it
// (GAP-0858).
func verifyConnectorRemoved(conn connector.Connector, opts connector.SetupOpts, teardownErr error) error {
	if err := conn.VerifyClean(opts); err != nil {
		return err
	}
	if teardownErr == nil {
		return nil
	}
	if err := connector.HookAPITokenRevocationPending(opts, conn.Name()); err != nil {
		return fmt.Errorf("%w (teardown: %v)", err, teardownErr)
	}
	return nil
}

func recordAndRollbackFailedConnectorSetup(conn connector.Connector, opts connector.SetupOpts, ctx context.Context) {
	if err := rollbackFailedConnectorSetup(conn, opts, ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: partial connector setup rollback incomplete: %v\n", err)
	}
}

func rollbackFailedConnectorSetup(conn connector.Connector, opts connector.SetupOpts, ctx context.Context) error {
	if conn == nil {
		return nil
	}
	fmt.Fprintf(os.Stderr, "[guardrail] rolling back partial %s setup\n", conn.Name())
	// Per-user installs only: managed and Secure Client rollbacks keep the
	// tombstone they have always written.
	opts.FailedSetupFailClosed = !opts.ManagedEnterprise && connector.HookFailClosed(opts, conn)
	opts.SetupRollback = true
	var rollbackErrors []error
	if err := conn.Teardown(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] rollback teardown of %s: %v\n", conn.Name(), err)
		rollbackErrors = append(rollbackErrors, fmt.Errorf("connector %s teardown: %w", conn.Name(), err))
	}
	if err := conn.VerifyClean(opts); err != nil {
		fmt.Fprintf(os.Stderr, "[guardrail] WARNING: partial %s setup left stale state and will be retried on next connector switch: %v\n", conn.Name(), err)
		rollbackErrors = append(rollbackErrors, fmt.Errorf("verify connector %s cleanup: %w", conn.Name(), err))
		return errors.Join(rollbackErrors...)
	}
	fmt.Fprintf(os.Stderr, "[guardrail] partial %s setup rolled back cleanly\n", conn.Name())
	return errors.Join(rollbackErrors...)
}

func restoreFailedConnectorLock(dataDir, connectorName string, previous connector.HookContractLockEntry) error {
	if strings.TrimSpace(previous.Connector) == "" {
		return connector.ClearHookContractLockEntry(dataDir, connectorName)
	}
	return connector.SaveHookContractLockEntry(dataDir, previous)
}

func restoreSingleConnectorSetupPoint(
	ctx context.Context,
	transaction multiConnectorSetupTransaction,
	cause error,
) error {
	if errors.Is(cause, connector.ErrSetupRefusedUnchanged) {
		// Setup refused before it changed anything, so the connector keeps
		// the registration it had. Re-applying that registration needs the
		// posture a 0.8.x lock never recorded, and re-ran the Setup that had
		// just refused (GAP-1241). Connectors a switch removed are still put
		// back below.
		transaction.applied = nil
	}
	rollbackErr := rollbackMultiConnectorPublication(ctx, transaction)
	if rollbackErr == nil {
		return cause
	}
	return fmt.Errorf("%w; connector setup rollback incomplete: %v", cause, rollbackErr)
}

// runAIDiscovery starts continuous shadow-AI visibility when enabled.
func (s *Sidecar) runAIDiscovery(ctx context.Context) error {
	aiDiscovery, runDiscovery, claimed := s.claimAIDiscoveryRun()
	if aiDiscovery == nil {
		s.health.SetAIDiscovery(StateDisabled, "", nil)
		<-ctx.Done()
		return ctx.Err()
	}
	if !claimed || runDiscovery == nil {
		return fmt.Errorf("ai discovery service is already running or retired")
	}
	// A de-privileged Cowork VM gateway reads the session homes through its
	// root sensor helper (cowork-1-0-8 GAP-0008); nil everywhere else.
	if reader := brokeredHomeReader(s.currentConfig()); reader != nil {
		defer inventory.SetBrokeredHomeReader(reader)()
	}
	s.health.SetAIDiscovery(StateStarting, "", map[string]interface{}{
		"mode":                      s.currentConfig().AIDiscovery.Mode,
		"scan_interval_min":         s.currentConfig().AIDiscovery.ScanIntervalMin,
		"process_interval_s":        s.currentConfig().AIDiscovery.ProcessIntervalSec,
		"include_shell_history":     s.currentConfig().AIDiscovery.IncludeShellHistory,
		"include_package_manifests": s.currentConfig().AIDiscovery.IncludePackageManifests,
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- runDiscovery(ctx)
	}()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-errCh:
			if ctx.Err() != nil {
				if err != nil && !isContextTermination(err) {
					s.health.SetAIDiscovery(StateError, err.Error(), nil)
					return err
				}
				s.health.SetAIDiscovery(StateStopped, "", nil)
				return ctx.Err()
			}
			if err != nil {
				s.health.SetAIDiscovery(StateError, err.Error(), nil)
				return err
			}
			s.health.SetAIDiscovery(StateStopped, "", nil)
			return nil
		case <-ticker.C:
			report := aiDiscovery.Snapshot()
			s.health.SetAIDiscovery(StateRunning, "", map[string]interface{}{
				"mode":            report.Summary.PrivacyMode,
				"last_scan":       report.Summary.ScannedAt.Format(time.RFC3339),
				"active_signals":  report.Summary.ActiveSignals,
				"new_signals":     report.Summary.NewSignals,
				"changed_signals": report.Summary.ChangedSignals,
				"gone_signals":    report.Summary.GoneSignals,
				"files_scanned":   report.Summary.FilesScanned,
				"result":          report.Summary.Result,
			})
		case <-ctx.Done():
			// Run owns the inventory database. Wait for its cancellation path to
			// finish the active scan and close the store before runRestartable can
			// start the replacement generation.
			err := <-errCh
			if err != nil && !isContextTermination(err) {
				s.health.SetAIDiscovery(StateError, err.Error(), nil)
				return err
			}
			s.health.SetAIDiscovery(StateStopped, "", nil)
			return ctx.Err()
		}
	}
}

// runAPI starts the REST API server.
func (s *Sidecar) runAPI(ctx context.Context) error {
	addr := apiListenAddr(s.currentConfig())
	api := newAPIServer(addr, s.health, s.client, s.store, s.logger, cloneConfig(s.currentConfig()))
	api.SetEmergencyStop(s.emergencyStop)
	api.SetShutdownRequester(s.requestProcessShutdown)
	api.codexNativeReviewStatus = s.currentCodexNativeReviewStatus
	api.SetMCPAdmissionStatus(func(connector, server, home, cwd string) watcher.MCPAdmissionStatus {
		return s.installWatcher.Load().MCPAdmissionStatus(watcher.MCPAdmissionQuery{
			Connector: connector, Server: server, Home: home, CWD: cwd,
		})
	})
	if watcherUsesEnrolledUserDirs(s.currentConfig()) {
		api.SetMCPPublished(func(connector, server, home, cwd, digest string) watcher.MCPPublication {
			return s.installWatcher.Load().MCPPublished(watcher.MCPAdmissionQuery{
				Connector: connector, Server: server, Home: home, CWD: cwd,
			}, digest)
		})
	}
	api.SetMCPRefreshBeforeCall(s.refreshEnrolledMCPBeforeCall)
	if s.configMgr != nil {
		api.SetConfigRuntime(s.configMgr.Reload, s.currentConfig)
		api.SetGenerationSource(s.Generation)
	}
	if router, ok := s.modelRouter.(*engineRouter); ok && router != nil {
		ro := newRouteOnlyServer(router, s.currentConfig, s.currentConfig().DataDir)
		ro.metrics = func() hookLifecycleMetricV8Runtime {
			r, _ := s.observabilityV8LifecycleRuntime().(hookLifecycleMetricV8Runtime)
			return r
		}
		api.SetRouteOnly(ro)
		api.onRouteKeyRotated = func() { s.rerenderRouteOnly(s.currentConfig()) }
		go s.runRouteOnlyReadiness(ctx, ro)
	}
	// The API scans with the profile set of the current generation; deriving
	// it again here doubled the profile work of every start (GAP-0276).
	if g := s.Generation(); g != nil {
		api.setGuardrailProfiles(g.Profiles)
	} else {
		api.initGuardrailProfiles(api.scannerCfg)
	}
	api.projectSkills = &s.projectSkills
	api.rootCoverage = func() []watcher.RootCoverageIssue {
		if current := s.installWatcher.Load(); current != nil {
			return current.RootCoverageIssues()
		}
		return nil
	}
	api.hookMCP = &s.hookMCP
	api.mcpTools = &s.mcpTools
	s.setAPIServer(api)
	defer s.setAPIServer(nil)
	if set := api.guardrailProfileSet(); set != nil {
		set.logProfileWarnings()
	}
	api.SetHILTApprovalManager(s.hilt)
	// Wire the Cisco AI Defense inspector onto the API server so the
	// hook lane (inspectToolPolicy / inspectMessageContent) can forward
	// tool calls + tool results to AID.
	//
	// Selection:
	//   - deployment_mode = managed_enterprise → construct the
	//     token-authenticated CiscoDefenseClawInspectClient. If the
	//     managed cloud auth provider can't initialize (unsupported
	//     OS, no provider registered, agent unavailable after the
	//     retry ladder), leave the inspector unset — remote inspection
	//     is disabled, with no silent fallback to API-key auth.
	//   - otherwise → the opensource NewCiscoInspectClient, unchanged.
	//     Returns nil when no key resolves; the hook lane silently
	//     skips AID and falls back to the regex + CodeGuard verdict.
	//
	// Callers must nil-check the concrete pointer BEFORE assigning to
	// Inspector (interface): a typed-nil wrapper is a non-nil
	// interface and defeats every downstream `!= nil` guard.
	if inspector := s.pickInspector(ctx); inspector != nil {
		api.SetCiscoInspector(inspector)
	} else if cfg := s.currentConfig(); cfg != nil && cfg.ManagedAIDOnly() {
		// The managed provider could not be built (broker key briefly
		// locked, broker not up yet, library missing). Keep retrying in the
		// background instead of leaving inspection off until a restart.
		// Only the Secure Client profile builds its inspector from the
		// managed cloud auth provider; a standalone inspector that is off
		// or misconfigured stays as reported.
		go s.retryManagedInspector(ctx, api)
	}
	// Wire the LLM judge onto the API server so hook connectors listed
	// in guardrail.judge.hook_connectors get live-content adjudication
	// on the hook lane (inspectMessageContent). Same instance as the
	// proxy lane's router judge — one Bifrost client cache, one verdict
	// cache. nil when guardrail.judge.enabled is false; the hook lane
	// then skips the judge exactly as before.
	if judge := s.sharedJudge(); judge != nil {
		api.SetHookJudge(judge)
	}
	if g := currentGeneration(); g != nil {
		api.SetHookDecisionJudge(g.decisionJudge)
	}
	api.SetAIDiscoveryService(s.aiDiscoverySnapshot())
	api.SetAIRuntimeService(s.aiRuntimeSnapshot())
	api.SetNotifier(s.osNotifier)
	api.SetWebhookSource(s.webhooksSnapshot)
	// /policy/reload rebuilds the generation now (Rego and rule packs are
	// also watched, so this is a hint for scripts); the watcher's admission
	// reads the rebuilt generation.
	api.SetPolicyReloader(func() error {
		if s.configMgr == nil {
			return fmt.Errorf("config manager is not running")
		}
		return s.configMgr.ReloadAssets(ctx, "api:policy_reload")
	})
	api.SetRecordedGenerationReloader(func() error {
		if s.configMgr == nil {
			return fmt.Errorf("config manager is not running")
		}
		return s.configMgr.ReloadRecordedGeneration(ctx, "api:policy_reload")
	})
	reg := connector.NewDefaultRegistry()
	if s.currentConfig().PluginDir != "" {
		_ = reg.DiscoverPlugins(s.currentConfig().PluginDir)
	}
	api.SetConnectorRegistry(reg)
	// Wire the Edge Connector fleet management API only when explicitly enabled.
	fleetStartup := s.currentConfig()
	if fleetStartup.Fleet.Enabled {
		fleetMgr := fleetmanager.New(func(alert fleetmanager.Alert) {
			// Stderr line for immediate local visibility (unchanged).
			fmt.Fprintf(os.Stderr, "[fleet-alert] type=%s device=%d severity=%s: %s\n",
				alert.Type, alert.DeviceID, alert.Severity, alert.Message)

			// Route through the gateway's audit pipeline so fleet alerts
			// reach SQLite, Splunk, OTLP, JSONL, and webhooks automatically.
			if s.logger != nil {
				severity := strings.ToUpper(alert.Severity)
				if severity == "" {
					severity = "WARN"
				}
				_ = s.logger.LogAlert("fleet", severity,
					fmt.Sprintf("fleet.%s device=%d: %s", alert.Type, alert.DeviceID, alert.Message),
					map[string]any{
						"alert_type": string(alert.Type),
						"device_id":  alert.DeviceID,
						"severity":   alert.Severity,
					})
			}

			// Dispatch to webhook endpoints so external integrations
			// (PagerDuty, Slack, SIEM) receive fleet events in real time.
			if webhooks := s.webhooksSnapshot(); webhooks != nil {
				webhooks.Dispatch(audit.Event{
					Timestamp: alert.Timestamp,
					Action:    string(audit.ActionFleetAlert),
					Target:    fmt.Sprintf("%d", alert.DeviceID),
					Actor:     "fleet-manager",
					Details:   fmt.Sprintf("type=%s severity=%s: %s", alert.Type, alert.Severity, alert.Message),
					Severity:  strings.ToUpper(alert.Severity),
				})
			}
		})
		// Persist Fleet state to SQLite. Device keys, decommission tombstones,
		// and boot replay baselines are security state: Fleet cannot start if
		// they cannot be loaded durably.
		fleetDataDir := filepath.Join(s.currentConfig().DataDir, "fleet")
		var fleetDirErr error
		if runtime.GOOS == "windows" {
			// Create with a private DACL before SQLite can create device-key
			// WAL/SHM files, even under an elevated token whose inherited ACL
			// would otherwise grant Users read access.
			fleetDirErr = safefile.ProtectDirectory(fleetDataDir)
		} else {
			fleetDirErr = os.MkdirAll(fleetDataDir, 0o700)
		}
		if fleetDirErr != nil {
			return fmt.Errorf("fleet data dir: %w", fleetDirErr)
		}
		deviceStore, err := fleet.NewSQLiteStore(filepath.Join(fleetDataDir, "devices.db"))
		if err != nil {
			return fmt.Errorf("fleet SQLite device store: %w", err)
		}
		defer deviceStore.Close()
		fleetMgr.SetStore(deviceStore)
		if n, err := fleetMgr.LoadFromStore(); err != nil {
			return fmt.Errorf("fleet load from device store: %w", err)
		} else if n > 0 {
			fmt.Fprintf(os.Stderr, "[sidecar] fleet loaded %d devices from store\n", n)
			// Initialize Prometheus metrics from restored device state so
			// gauges reflect reality immediately after a gateway restart
			// instead of showing 0 until the next heartbeat cycle.
			devices := fleetMgr.ListDevices()
			for _, d := range devices {
				switch d.Status {
				case fleetmanager.StatusOnline:
					fleet.GlobalMetrics.DevicesOnline.Add(1)
				case fleetmanager.StatusOffline:
					fleet.GlobalMetrics.DevicesOffline.Add(1)
				case fleetmanager.StatusDegraded:
					fleet.GlobalMetrics.DevicesDegraded.Add(1)
				case fleetmanager.StatusLockdown:
					fleet.GlobalMetrics.DevicesLockdown.Add(1)
				}
			}
			fmt.Fprintf(os.Stderr, "[sidecar] fleet metrics initialized from %d restored devices\n", len(devices))
		}
		fleetCache := fleetverdict.NewCache(s.currentConfig().Fleet.EffectiveVerdictCacheSize(), func(tenantID, fleetID uint16, h [32]byte) (fleetverdict.Action, uint8) {
			// Default-deny: unknown tool hashes must not be auto-allowed
			// when no cloud inspection pipeline is configured.
			return fleetverdict.ActionBlock, 3 // severity=3 (high)
		})
		fleet.WireMetrics(fleetMgr, fleetCache, nil)

		// Wire the policy service so policy endpoints (push, emergency, versions)
		// are functional instead of returning 501.
		otaKeyHex, keyErr := s.currentConfig().Fleet.ResolvedOTAHMACKey()
		var policySigner fleetpolicy.Signer
		var signerErr error
		if keyErr != nil {
			signerErr = keyErr
		} else {
			resolvedSigner, err := fleetpolicy.NewHMACSignerFromKeyHex(otaKeyHex)
			signerErr = err
			if err == nil {
				policySigner = resolvedSigner
			}
		}
		if signerErr != nil {
			fmt.Fprintf(os.Stderr, "[sidecar] WARNING: policy signer unavailable: %v — policy push/emergency will fail\n", signerErr)
		}
		sqlPS, err := fleetpolicy.NewSQLitePolicyStore(filepath.Join(fleetDataDir, "policies.db"))
		if err != nil {
			return fmt.Errorf("fleet SQLite policy store: %w", err)
		}
		defer sqlPS.Close()
		var policyStore fleetpolicy.PolicyStore = sqlPS
		var fleetMQTTClient fleetmqtt.Client // nil until a real broker is configured
		var fleetBridge *fleetmqtt.Bridge    // nil until a real broker is configured

		// Start the MQTT bridge if a broker URL is configured. The bridge
		// subscribes to heartbeat and verdict-request topics from edge devices
		// and routes them to the fleet manager / verdict cache.
		if brokerURL := s.currentConfig().Fleet.EffectiveMQTTBrokerURL(); brokerURL != "" {
			clientID, err := newFleetMQTTClientID()
			if err != nil {
				return fmt.Errorf("generate Fleet MQTT client ID: %w", err)
			}
			tcpClient := fleetmqtt.NewPahoClient(brokerURL, clientID, s.currentConfig().Fleet.MQTTRequireTLS)
			tcpClient.SetCredentials(
				s.currentConfig().Fleet.ResolvedMQTTUser(),
				s.currentConfig().Fleet.ResolvedMQTTPass(),
			)

			fleetMQTTClient = tcpClient
			bridge := fleetmqtt.NewBridge(tcpClient, fleetMgr, fleetCache)
			fleetBridge = bridge
			// Wire block metric so BLOCK verdicts increment the Prometheus counter
			bridge.SetOnBlock(func() { fleet.GlobalMetrics.BlocksTotal.Add(1) })
			bridge.SetOnAllow(func() { fleet.GlobalMetrics.AllowsTotal.Add(1) })
			// Wire per-device key resolution from the SQLite store so the
			// bridge verifies/computes verdict HMACs with the correct key
			// instead of falling back to the fleet-wide shared key.
			if deviceStore != nil {
				bridge.SetDeviceKeyStore(deviceStore)
				if ids, err := deviceStore.LoadDecommissioned(); err != nil {
					return fmt.Errorf("fleet load decommission tombstones: %w", err)
				} else if len(ids) > 0 {
					for _, id := range ids {
						bridge.MarkDecommissioned(id)
					}
					fmt.Fprintf(os.Stderr, "[sidecar] fleet restored %d decommission tombstones\n", len(ids))
				}
			}
			fleetCfg := s.currentConfig().Fleet
			if fleetCfg.AutoRegister || strings.EqualFold(os.Getenv("DCLAW_FLEET_AUTO_REGISTER"), "true") {
				bridge.AllowAutoRegistration = true
				fmt.Fprintln(os.Stderr, "[sidecar] fleet auto-registration requested; bridge permits it only in explicit unmanaged development mode")
			}
		} else {
			fmt.Fprintln(os.Stderr, "[sidecar] DCLAW_MQTT_BROKER_URL not set — fleet MQTT bridge disabled")
		}

		policySvc := fleetpolicy.NewService(policyStore, policySigner, fleetMQTTClient, &fleetpolicy.Config{
			CompilerPath:    s.currentConfig().Fleet.PolicyCompilerPath,
			EmergencyKeyHex: s.currentConfig().Fleet.ResolvedEmergencyKey(),
		})
		if fleetBridge != nil {
			// Configure catch-up before subscriptions can receive a registration:
			// clean MQTT sessions lose OTA messages while a device is offline.
			fleetBridge.SetReplayForDevice(policySvc.ReplayLatestForDevice)
			go func() {
				if err := fleetBridge.Start(ctx); err != nil && ctx.Err() == nil {
					fmt.Fprintf(os.Stderr, "[sidecar] fleet MQTT bridge error: %v\n", err)
				}
			}()
			fmt.Fprintf(os.Stderr, "[sidecar] fleet MQTT bridge started (broker=%s)\n", s.currentConfig().Fleet.EffectiveMQTTBrokerURL())
		}

		perUser := !managed.IsManagedEnterprise(fleetStartup.DeploymentMode) && !fleetStartup.Substrate.Enabled
		fleetOpts := []fleet.APIOption{
			fleet.WithPolicyService(policySvc),
			fleet.WithFleetSettings(fleet.FleetSettings{
				APIToken:     fleetStartup.Fleet.ResolvedAPIToken(),
				TenantTokens: fleetStartup.Fleet.ResolvedTenantTokens(),
			}),
			fleet.WithCredentialTransport(s.fleetCredentialTransportSource(ctx, perUser)),
		}
		if fleetBridge != nil {
			fleetOpts = append(fleetOpts, fleet.WithMQTTBridge(fleetBridge))
		}
		if s.logger != nil {
			fleetOpts = append(fleetOpts, fleet.WithAuditEmitter(s.logger))
		}
		if deviceStore != nil {
			fleetOpts = append(fleetOpts, fleet.WithDeviceKeyStore(deviceStore))
			fleetOpts = append(fleetOpts, fleet.WithDecommissionStore(deviceStore))
		}
		api.SetFleetAPI(fleet.NewAPI(ctx, fleetMgr, fleetCache, fleetOpts...))
	}
	// Load scoped tokens that connector setup or the enterprise hook guardian
	// previously minted. Failures are non-fatal: tokenAuth still accepts the
	// master gateway bearer for legacy/manual installs, while scoped-token
	// paths remain fail-closed until their token can be read.
	if scoped, err := connector.LoadAllOTLPPathTokens(s.currentConfig().DataDir); err == nil {
		api.SetOTLPPathTokens(scoped)
	} else {
		fmt.Fprintf(os.Stderr, "[sidecar] load OTLP path-tokens: %v\n", err)
	}
	if scoped, err := connector.LoadHookAPITokens(s.currentConfig().DataDir, reg.Names()); err == nil {
		api.SetHookAPITokens(scoped)
	} else {
		fmt.Fprintf(os.Stderr, "[sidecar] load hook API tokens: %v\n", err)
	}
	// OpenShell sandboxes: the hook ingress, the egress proxy and the
	// manager live and restart with the API (apiNeedsRestart covers the
	// enabled switch and both listener ports).
	if rt, err := s.newSandboxRuntime(api); err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] sandbox subsystem: %v\n", err)
		s.health.SetSandbox(StateError, err.Error(), nil)
	} else if rt != nil {
		defer s.esSandboxes.attach(s.emergencyStop, rt, s.currentConfig)()
		return rt.run(ctx, api.Run)
	}
	if s.substrateBuild != nil {
		// serve --substrate: the actor and admin listeners run with the API.
		return s.runWithSubstrate(ctx, api, api.Run)
	}
	return api.Run(ctx)
}

// MQTT 3.1.1 guarantees support for 23-character client IDs. Random bytes
// keep separate gateway containers (often both PID 1) from evicting each
// other at the broker; clean sessions do not require a persistent identity.
func newFleetMQTTClientID() (string, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("dclaw-%x", id[:8]), nil
}

// subscribeToSessions subscribes the connection to the session events of the
// gateway (session.message and session.tool for tool call/result tracing).
// One connection-level subscription covers every session, also those that
// start after this call (GAP-0224).
func (s *Sidecar) subscribeToSessions(ctx context.Context) {
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.client.SessionsSubscribe(subCtx); err != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] subscribe to session events failed (will still receive agent events): %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "[sidecar] subscribed to session events\n")
}

func (s *Sidecar) logHello(h *HelloOK) {
	fmt.Fprintf(os.Stderr, "[sidecar] connected to gateway (protocol v%d)\n", h.Protocol)
	if h.Features != nil {
		fmt.Fprintf(os.Stderr, "[sidecar] methods: %s\n", strings.Join(h.Features.Methods, ", "))
		fmt.Fprintf(os.Stderr, "[sidecar] events:  %s\n", strings.Join(h.Features.Events, ", "))
	}
}

// apiListenAddr is the host:port the REST API listens on and the address every
// hook script, plugin, and health probe must dial. config.APIBindHost owns the
// host so they share one listener.
func apiListenAddr(cfg *config.Config) string {
	return fmt.Sprintf("%s:%d", config.APIBindHost(cfg), cfg.Gateway.APIPort)
}

// Client returns the underlying gateway client for direct RPC calls.
func (s *Sidecar) Client() *Client {
	return s.client
}

// Health returns the shared health tracker.
func (s *Sidecar) Health() *SidecarHealth {
	return s.health
}

// ensureGatewayTokenSynthesis resolves and (if absent) generates the
// gateway token used by the API server's tokenAuth middleware and by
// every hook script written into the workspace. It is idempotent:
//
//	first call:  reads ResolvedToken(); if empty calls EnsureGatewayToken
//	             which atomically writes DEFENSECLAW_GATEWAY_TOKEN into
//	             $DEFENSECLAW_HOME/.env at mode 0600, then mirrors into
//	             os.Setenv so subsequent ResolveAPIKey() calls see it.
//	later calls: ResolvedToken() now returns the synthesized value,
//	             so we short-circuit without touching .env or env vars.
//
// Sidecar.Run calls this BEFORE spawning any goroutine so the
// AI-discovery service can install its keyed path-hash digest from the
// very first scan (S2.MEDIUM). runGuardrail then calls it
// again on its own goroutine and gets the same already-resolved value
// — preserving the existing call sequence (Setup → API → guardrail
// proxy) without race or double-write.
//
// Returns an error only when EnsureGatewayToken itself fails (disk
// full, .env permissions wrong, etc); callers are expected to treat
// that as fatal because the API server cannot authenticate without a
// known token.
func (s *Sidecar) ensureGatewayTokenSynthesis() (string, error) {
	cfg := s.currentConfig()
	if tok, needed := masterGatewayToken(cfg); !needed {
		return tok, nil
	}
	dotenvPath := filepath.Join(cfg.DataDir, ".env")
	tok, err := EnsureGatewayToken(dotenvPath, openClawGatewayTokens(&cfg.Gateway)...)
	if err != nil {
		return "", err
	}
	next := cloneConfig(cfg)
	next.Gateway.Token = tok
	s.publishConfig(next)
	// Mirror into the process env so sub-callers (judge LLM init,
	// hook generators, OTLP path-token loaders) all observe the
	// same value through their normal os.Getenv lookup path.
	_ = os.Setenv("DEFENSECLAW_GATEWAY_TOKEN", tok)
	return tok, nil
}

// deriveAIInventoryHashKey returns the per-installation HMAC key that
// inventory.SetPathHashKey uses to keyed-hash discovered paths in
// AI-discovery events. Derivation contract:
//
//	key = HMAC-SHA256(apiToken, "ai-discovery/path-hash/v1")
//
// Using the gateway token as the HMAC *secret* (rather than reusing it
// as the key directly) means a leak of the path-hash key alone does not
// disclose the gateway token. Namespacing with the version label means
// the derivation can be evolved (v2, v3, ...) without rotating the
// gateway token. Returning nil for an empty token keeps the legacy
// unsalted SHA-256 fallback in inventory.hashPath, which is what tests
// and detached scan utilities (no sidecar / no gateway token) expect.
func deriveAIInventoryHashKey(apiToken string) []byte {
	if apiToken == "" {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(apiToken))
	_, _ = mac.Write([]byte("ai-discovery/path-hash/v1"))
	return mac.Sum(nil)
}

// masterGatewayToken returns the DefenseClaw gateway token cfg resolves,
// and reports whether EnsureGatewayToken must mint one: none resolves, or
// the one that does is an OpenClaw gateway token (R-TOK). ResolvedToken
// already skips OPENCLAW_GATEWAY_TOKEN and a value equal to it; this also
// refuses the openclaw.json gateway.auth.token, which a 1.0.9 auth repair
// copied into DEFENSECLAW_GATEWAY_TOKEN.
func masterGatewayToken(cfg *config.Config) (string, bool) {
	tok := cfg.Gateway.ResolvedToken()
	if tok == "" {
		return "", true
	}
	for _, openClaw := range openClawGatewayTokens(&cfg.Gateway) {
		if tok == openClaw {
			return "", true
		}
	}
	return tok, false
}

// openClawGatewayTokens are the OpenClaw gateway tokens the master must not
// equal: the saved OpenClaw WebSocket credential and the openclaw.json
// gateway.auth.token.
func openClawGatewayTokens(g *config.GatewayConfig) []string {
	var tokens []string
	if t := strings.TrimSpace(g.OpenClawToken); t != "" {
		tokens = append(tokens, t)
	}
	if t, ok, _ := readOpenClawGatewayTokenAt(openClawConfigPathOf(g)); ok && strings.TrimSpace(t) != "" {
		tokens = append(tokens, strings.TrimSpace(t))
	}
	return tokens
}
