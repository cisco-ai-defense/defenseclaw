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
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks/guardianstate"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
)

const (
	observabilityV8HealthSnapshotTimeout = 100 * time.Millisecond
	// ObservabilityV8HealthSnapshotUnavailable is the stable, non-sensitive
	// sentinel emitted when a bounded telemetry snapshot cannot be read.
	// Startup readiness may retry this exact condition; other consumers still
	// receive the fail-closed StateError health record.
	ObservabilityV8HealthSnapshotUnavailable = "observability_v8_health_unavailable"
)

type observabilityV8HealthSource interface {
	DestinationHealthSnapshot(context.Context) (observabilityruntime.DestinationHealthSnapshot, error)
}

type observabilityV8FailureObservation struct {
	generation uint64
	code       string
	occurredAt time.Time
}

type observabilityV8EventHistoryObservation struct {
	generation         uint64
	sequence           uint64
	active             bool
	lastFailureClass   string
	lastFailurePrimary uint8
	lastFailureAt      time.Time
}

type observabilityV8EventHistorySnapshot struct {
	activeCode         string
	lastFailureClass   string
	lastFailurePrimary uint8
	// lastFailureAt is when the last write failure happened (the recovery
	// time of a failure episode that has ended), so a reader can tell a
	// recent one from one long recovered (GAP-1627, GAP-1752).
	lastFailureAt time.Time
}

type SubsystemState string

const (
	StateStarting     SubsystemState = "starting"
	StateRunning      SubsystemState = "running"
	StateReconnecting SubsystemState = "reconnecting"
	StateStopped      SubsystemState = "stopped"
	StateError        SubsystemState = "error"
	StateDisabled     SubsystemState = "disabled"
	// StateDegraded marks a subsystem that is up but needs operator action:
	// the sandbox subsystem reports it when a sandbox listener, the sandbox
	// manager or the OpenShell gateway fails (sidecar_sandbox.go).
	StateDegraded SubsystemState = "degraded"
)

type SubsystemHealth struct {
	State     SubsystemState         `json:"state"`
	Since     time.Time              `json:"since"`
	LastError string                 `json:"last_error,omitempty"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

// ConfigurationState is the overall daemon+guardian readiness state
// a deferred-config managed-enterprise install exposes on the
// health snapshot. This is distinct from the per-subsystem
// SubsystemState above: SubsystemState reports each component's own
// health, ConfigurationState reports the CROSS-subsystem "is the
// managed-enterprise Windows deployment ready to accept traffic yet"
// question that Cisco Secure Client and downstream
// dashboards read.
type ConfigurationState string

const (
	// ConfigStateWaitingForConfig — the gateway daemon has not yet
	// loaded a valid config.yaml. This is the initial state on a
	// deferred-config install (`defenseclaw enterprise windows
	// install --deferred-config`) before UCB drops the config file.
	ConfigStateWaitingForConfig ConfigurationState = "waiting_for_config"
	// ConfigStateWaitingForTargets — the daemon has loaded config,
	// but the hook-guardian has not yet loaded targets.yaml.
	ConfigStateWaitingForTargets ConfigurationState = "waiting_for_targets"
	// ConfigStateReady — both daemon config and guardian targets are
	// loaded, hook enforcement is engaged.
	ConfigStateReady ConfigurationState = "ready"
)

// ConfigurationHealth is the value published under
// HealthSnapshot.Configuration. Since tracks the moment the current
// State value was entered — a bounded-wait indicator downstream
// consumers can page on without needing to inspect service uptime;
// it changes only when State changes.
type ConfigurationHealth struct {
	State ConfigurationState `json:"state"`
	Since time.Time          `json:"since"`
}

// ConnectorHealth reports a connector's identity, mode, and live counters.
type ConnectorHealth struct {
	Name                string                       `json:"name"`
	State               SubsystemState               `json:"state"`
	Source              string                       `json:"source,omitempty"`
	Since               time.Time                    `json:"since"`
	LastActivityAt      *time.Time                   `json:"last_activity_at,omitempty"`
	LastLoadHeartbeatAt *time.Time                   `json:"load_heartbeat_at,omitempty"`
	ToolInspectionMode  connector.ToolInspectionMode `json:"tool_inspection_mode"`
	SubprocessPolicy    connector.SubprocessPolicy   `json:"subprocess_policy"`
	Requests            int64                        `json:"requests"`
	Errors              int64                        `json:"errors"`
	ToolInspections     int64                        `json:"tool_inspections"`
	ToolBlocks          int64                        `json:"tool_blocks"`
	SubprocessBlocks    int64                        `json:"subprocess_blocks"`
	// Surfaces are the connector's product surfaces with their own live
	// counters, keyed by surface ("cowork" on claudecode: Claude Cowork,
	// which runs Claude Desktop's bundled Claude Code). Absent until one
	// sends a hook event. The surface is caller-reported (the hook's
	// X-DefenseClaw-Cowork header): these counters are attribution, never
	// proof of coverage.
	Surfaces map[string]ConnectorSurfaceHealth `json:"surfaces,omitempty"`
}

// ConnectorSurfaceHealth is one product surface of a connector.
type ConnectorSurfaceHealth struct {
	Requests       int64      `json:"requests"`
	LastActivityAt *time.Time `json:"last_activity_at,omitempty"`
	// LastSessionStartAt is the last SessionStart that reported the
	// surface. Cowork runs each turn as its own short Claude Code session;
	// like every surface counter it is caller-reported attribution, not
	// proof that the hooks load in Cowork.
	LastSessionStartAt *time.Time `json:"last_session_start_at,omitempty"`
}

type HealthSnapshot struct {
	StartedAt             time.Time        `json:"started_at"`
	UptimeMs              int64            `json:"uptime_ms"`
	Gateway               SubsystemHealth  `json:"gateway"`
	Watcher               SubsystemHealth  `json:"watcher"`
	Config                SubsystemHealth  `json:"config"`
	API                   SubsystemHealth  `json:"api"`
	Guardrail             SubsystemHealth  `json:"guardrail"`
	Routing               SubsystemHealth  `json:"routing"`
	Telemetry             SubsystemHealth  `json:"telemetry"`
	AIDiscovery           SubsystemHealth  `json:"ai_discovery"`
	AIRuntime             SubsystemHealth  `json:"ai_runtime"`
	ApplicationProtection SubsystemHealth  `json:"application_protection"`
	Sandbox               *SubsystemHealth `json:"sandbox,omitempty"`
	EmergencyStop         *SubsystemHealth `json:"emergency_stop,omitempty"`
	// Configuration is the overall daemon+guardian readiness state,
	// distinct from the per-subsystem Config/Gateway fields above.
	// Populated only in managed_enterprise deployments;
	// omitted from the payload for OSS / SaaS / DP / CP hosts so
	// downstream consumers don't have to reason about the field for
	// deployments where it never has meaning.
	Configuration *ConfigurationHealth `json:"configuration,omitempty"`
	// Managed reports the local UDS gRPC server (internal/ipc) that
	// serves the DefenseClaw ↔ AVC contract. Present only when the
	// server has been started (managed_enterprise or managed.enabled).
	Managed *SubsystemHealth `json:"managed,omitempty"`
	// Enumerator reports the DefenseClawHookEnumerator SCM service's
	// interval-loop state. Present only on
	// Windows managed_enterprise where the enumerator service runs.
	// The three-state signal (`starting` / `running` / `error`) lets
	// operators see whether new user profiles will actually get
	// picked up on the next tick, distinct from the guardian's own
	// health (guardian may be READY while enumerator is ERROR — the
	// existing on-disk targets.yaml still drives reconciles, but new
	// users won't appear until the enumerator recovers).
	Enumerator *SubsystemHealth `json:"enumerator,omitempty"`
	// Connector is the primary/active connector, retained for back-compat
	// with single-connector clients. Connectors lists every active
	// connector with its own live counters (multi-connector view).
	Connector  *ConnectorHealth  `json:"connector,omitempty"`
	Connectors []ConnectorHealth `json:"connectors,omitempty"`
	// Interception is the plugin self-test / last agent-proxy hop
	// signal for OpenClaw. Omitted until the interceptor reports a
	// result or the proxy sees an authenticated X-DC-Target-URL hop.
	Interception *InterceptionHealth `json:"interception,omitempty"`
	// OpenClawPlugin is when the OpenClaw plugin last called in with its
	// scoped credential, and the hook mode it runs. Omitted until it does:
	// a status that names a hook mode before then only repeats what setup
	// expects (rel-1-0-10 REVIEW-4 P1-1).
	OpenClawPlugin *OpenClawPluginHealth `json:"openclaw_plugin,omitempty"`
}

// OpenClawPluginHealth is the evidence that OpenClaw loaded the plugin.
type OpenClawPluginHealth struct {
	LastSeenAt string `json:"last_seen_at"`
	HookMode   string `json:"hook_mode,omitempty"`
}

// InterceptionSelfTestFreshness is three plugin self-test cadences.
// A stopped interceptor must not keep /health.interception.verified true.
const InterceptionSelfTestFreshness = 3 * time.Minute

// InterceptionHealth is the additive doctor signal that a live
// :4000 listener is actually receiving interceptor-rewritten LLM
// traffic, not just answering /health.
type InterceptionHealth struct {
	Verified           bool   `json:"verified"`
	LastVerifiedAt     string `json:"last_verified_at,omitempty"`
	LastAgentTrafficAt string `json:"last_agent_traffic_at,omitempty"`
	// LastAgentModelActivityAt is when the agent last completed a model call, as
	// the gateway event stream reports it.
	LastAgentModelActivityAt string `json:"last_agent_model_activity_at,omitempty"`
	// AgentModelCalls counts the model calls OpenClaw reported as completed
	// since this gateway started; AgentModelCallsProxied counts those paired
	// with an agent proxy hop of their own. Each hop pairs with at most one
	// call, so a proxied call never vouches for a later one (GAP-0836). Both
	// are omitted at zero, so a Secure Client health document is unchanged.
	AgentModelCalls        uint64 `json:"agent_model_calls,omitempty"`
	AgentModelCallsProxied uint64 `json:"agent_model_calls_proxied,omitempty"`
	// LastUnproxiedModelCallAt and LastProxiedModelCallAt are when a model
	// call last completed without and with a hop of its own.
	LastUnproxiedModelCallAt string `json:"last_unproxied_model_call_at,omitempty"`
	LastProxiedModelCallAt   string `json:"last_proxied_model_call_at,omitempty"`
}

// agentHopPairingWindow bounds how long an agent proxy hop waits for the
// model call it carried to complete; an older hop pairs with no call.
const agentHopPairingWindow = 10 * time.Minute

// maxUnpairedAgentHops and maxCountedModelCallIDs bound the pairing state.
const (
	maxUnpairedAgentHops   = 256
	maxCountedModelCallIDs = 512
)

type SidecarHealth struct {
	mu sync.RWMutex
	// skippedAtStart blocks retained hook registrations until a restart can
	// finish connector setup and publish its own policy.
	skippedAtStart map[string]string
	// Setup state keeps retained registrations tied to the connector's
	// configured outage mode until setup succeeds. An absent-agent skip
	// remains denied until this process restarts.
	connectorSetupPending                  map[string]struct{}
	connectorSetupFailed                   map[string]struct{}
	gateway                                SubsystemHealth
	watcher                                SubsystemHealth
	config                                 SubsystemHealth
	api                                    SubsystemHealth
	guardrail                              SubsystemHealth
	routing                                SubsystemHealth
	telemetry                              SubsystemHealth
	aiDiscovery                            SubsystemHealth
	aiRuntime                              SubsystemHealth
	applicationProtection                  SubsystemHealth
	sandbox                                *SubsystemHealth
	emergencyStop                          *SubsystemHealth
	startedAt                              time.Time
	observabilityV8Source                  observabilityV8HealthSource
	observabilityV8ActiveGeneration        uint64
	observabilityV8Failures                map[string]observabilityV8FailureObservation
	observabilityV8RetentionState          string
	observabilityV8RetentionFailure        string
	observabilityV8RetentionDays           int64
	observabilityV8RetentionMaxStoreMB     int64
	observabilityV8RetentionStoreSizeBytes int64
	observabilityV8RetentionStoreCapBytes  int64
	observabilityV8RetentionCapReason      audit.RetentionCapReason
	observabilityV8EventHistoryGeneration  uint64
	observabilityV8EventHistory            map[string]observabilityV8EventHistoryObservation
	// observabilityV8LastChange is when the latest event-history or
	// destination health change happened. telemetryShownState and
	// telemetryShownSince remember the telemetry state the last snapshot
	// rendered and when it began, so "since" moves with each change (GAP-1800).
	observabilityV8LastChange time.Time
	telemetryShownState       SubsystemState
	telemetryShownSince       time.Time
	managed                   *SubsystemHealth
	// enumerator tracks the DefenseClawHookEnumerator SCM service.
	// Nil until SetEnumerator is called at
	// least once — a nil pointer omits the "enumerator" block from
	// the snapshot, which is the correct behaviour for every
	// deployment mode other than managed_enterprise on Windows.
	enumerator *SubsystemHealth

	// configuration is the collapsed daemon+guardian state.
	// Nil until SetDaemonConfigLoaded is called at least once — a
	// nil pointer omits the top-level "configuration" block from the
	// snapshot, which is the correct behaviour for every deployment
	// mode other than managed_enterprise. The pointer becomes
	// non-nil after the first call and stays non-nil for the life of
	// the process (a managed_enterprise daemon never "un-enters"
	// deferred-config mode).
	configuration *ConfigurationHealth
	// daemonConfigLoaded is the daemon-side half of the collapsing
	// rule. SetDaemonConfigLoaded flips this
	// true when v8 config parses; it never goes false again.
	daemonConfigLoaded bool
	// guardianStateReader is best-effort probe wired by the daemon
	// after it knows the state root path. Returns one of
	// guardianstate.State{WaitingForTargets,Ready,Unknown}. Nil until
	// wired; nil ⇒ collapsing rule falls to the safe default
	// (waiting_for_targets when daemon is loaded).
	guardianStateReader func() string
	// guardianStateReaderEpoch is bumped every time
	// SetGuardianStateReader installs a new callback (including nil).
	// Samplers capture the epoch alongside the state; under the
	// write lock they check whether it still matches, and re-sample
	// outside the lock if a concurrent installer has raced ahead of
	// them. Prevents a stale StateUnknown sample from a pre-install
	// snapshot from clobbering a fresh StateReady sample the
	// installer already applied.
	guardianStateReaderEpoch uint64

	interceptionReported     bool
	openClawPluginSeenAt     time.Time
	openClawPluginHookMode   string
	interceptionVerified     bool
	interceptionVerifiedAt   time.Time
	lastAgentProxyTrafficAt  time.Time
	lastAgentModelActivityAt time.Time
	// Model-call pairing (GAP-0836): agent proxy hops not yet paired with a
	// completed model call (oldest first), the paired counters, and the
	// message IDs already counted, so a repeated frame counts once.
	unpairedAgentHops        []time.Time
	agentModelCalls          uint64
	agentModelCallsProxied   uint64
	lastProxiedModelCallAt   time.Time
	lastUnproxiedModelCallAt time.Time
	countedModelCallIDs      map[string]struct{}
	countedModelCallOrder    []string

	// subscribers receive a non-blocking notification after every Set*
	// call, so long-lived consumers (like the IPC GetHealth stream)
	// can react to state changes without polling Snapshot() on a
	// ticker. The channel buffer is size 1: writes are non-blocking
	// and coalesce naturally into a single wake-up when a subscriber
	// hasn't yet drained the previous notification.
	subMu sync.Mutex
	subs  []chan struct{}

	// Per-connector health + counters. In multi-connector mode every active
	// connector gets its own ConnectorHealth so live counters are truthful
	// per connector rather than a process-global tally stapled onto one
	// arbitrary "primary". The map structure is guarded by mu; per-entry
	// counters are atomic for a lock-free increment hot path. primaryConn
	// names the connector surfaced in the back-compat singular
	// HealthSnapshot.Connector field.
	connStats   map[string]*connectorStats
	primaryConn string

	// routeOnly is merged into routing.details.route_only by Snapshot.
	routeOnly []routeOnlyReadiness
}

// connectorStats holds one connector's static health plus its atomic live
// counters. Pointers are stored in SidecarHealth.connStats so the atomics are
// stable across snapshot reads.
type connectorStats struct {
	name               string
	state              SubsystemState
	source             string
	since              time.Time
	toolInspectionMode connector.ToolInspectionMode
	subprocessPolicy   connector.SubprocessPolicy

	requests            atomic.Int64
	lastActivityAt      atomic.Int64
	lastLoadHeartbeatAt atomic.Int64
	errors              atomic.Int64
	toolInspections     atomic.Int64
	toolBlocks          atomic.Int64
	subprocessBlocks    atomic.Int64

	// The Cowork surface of claudecode (RecordConnectorSurfaceRequestFor).
	// One fixed surface keeps the hot path lock-free and the map bounded.
	coworkRequests           atomic.Int64
	coworkLastActivityAt     atomic.Int64
	coworkLastSessionStartAt atomic.Int64
}

func (s *connectorStats) snapshot() ConnectorHealth {
	// Load Requests before LastActivityAt. RecordConnectorRequestFor stores the
	// timestamp first, so a snapshot that observes a new request can never pair
	// that count with a missing activity timestamp.
	requests := s.requests.Load()
	var lastActivityAt *time.Time
	if unixNanos := s.lastActivityAt.Load(); unixNanos > 0 {
		activityAt := time.Unix(0, unixNanos).UTC()
		lastActivityAt = &activityAt
	}
	var lastLoadHeartbeatAt *time.Time
	if unixNanos := s.lastLoadHeartbeatAt.Load(); unixNanos > 0 {
		heartbeatAt := time.Unix(0, unixNanos).UTC()
		lastLoadHeartbeatAt = &heartbeatAt
	}
	return ConnectorHealth{
		Name:                s.name,
		State:               s.state,
		Source:              s.source,
		Since:               s.since,
		LastActivityAt:      lastActivityAt,
		LastLoadHeartbeatAt: lastLoadHeartbeatAt,
		ToolInspectionMode:  s.toolInspectionMode,
		SubprocessPolicy:    s.subprocessPolicy,
		Requests:            requests,
		Errors:              s.errors.Load(),
		ToolInspections:     s.toolInspections.Load(),
		ToolBlocks:          s.toolBlocks.Load(),
		SubprocessBlocks:    s.subprocessBlocks.Load(),
		Surfaces:            s.surfaceSnapshot(),
	}
}

func (s *connectorStats) surfaceSnapshot() map[string]ConnectorSurfaceHealth {
	// Requests before the timestamp, as in snapshot.
	requests := s.coworkRequests.Load()
	if requests == 0 {
		return nil
	}
	surface := ConnectorSurfaceHealth{Requests: requests}
	if unixNanos := s.coworkLastActivityAt.Load(); unixNanos > 0 {
		at := time.Unix(0, unixNanos).UTC()
		surface.LastActivityAt = &at
	}
	if unixNanos := s.coworkLastSessionStartAt.Load(); unixNanos > 0 {
		at := time.Unix(0, unixNanos).UTC()
		surface.LastSessionStartAt = &at
	}
	return map[string]ConnectorSurfaceHealth{connector.CoworkSurface: surface}
}

func (s *connectorStats) recordActivity(at time.Time) {
	candidate := at.UnixNano()
	for {
		current := s.lastActivityAt.Load()
		if candidate <= current {
			return
		}
		if s.lastActivityAt.CompareAndSwap(current, candidate) {
			return
		}
	}
}

func recordLatestTimestamp(target *atomic.Int64, at time.Time) {
	candidate := at.UnixNano()
	for {
		current := target.Load()
		if candidate <= current {
			return
		}
		if target.CompareAndSwap(current, candidate) {
			return
		}
	}
}

// connName normalizes a connector name into a stable map key.
func connName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func NewSidecarHealth() *SidecarHealth {
	now := time.Now()
	// The judge summary covers the calls since this gateway started.
	judgeHealth.reset()
	decisionModelHealth.reset()
	initial := SubsystemHealth{State: StateStarting, Since: now}
	disabled := SubsystemHealth{State: StateDisabled, Since: now}
	return &SidecarHealth{
		gateway:               initial,
		watcher:               initial,
		config:                initial,
		api:                   initial,
		guardrail:             disabled,
		routing:               disabled,
		telemetry:             disabled,
		aiDiscovery:           disabled,
		applicationProtection: disabled,
		startedAt:             now,
	}
}

func (h *SidecarHealth) SetConfig(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.config = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetDaemonConfigLoaded is the daemon-side half of the
// deferred-config collapsing rule. Call once with `false` right after
// the sidecar is constructed if the daemon is entering a
// waiting-for-config loop, then again with `true` once v8 config
// parses. Idempotent: repeated calls with the same value are no-ops,
// so a wait loop that "wakes on every fsnotify event" doesn't spam
// state transitions.
//
// The first call transitions the internal `configuration` field from
// nil to a pointer, which is what makes the top-level "configuration"
// block appear in the health snapshot JSON. Deployments that never
// call this method (OSS / SaaS / DP / CP) keep the nil pointer and
// the snapshot omits the block entirely.
func (h *SidecarHealth) SetDaemonConfigLoaded(loaded bool) {
	// updateConfiguration handles:
	//   - I/O-outside-lock discipline
	//   - notify-only-on-transition
	//   - epoch CAS retry
	//
	// The mutate callback runs under the write lock exactly once
	// per successful attempt. Its own I/O footprint is zero: just
	// scalar assignments + the *ConfigurationHealth allocation on
	// first call. Everything expensive (the guardian reader) lives
	// in updateConfiguration's outside-lock sampler.
	h.updateConfiguration(func() {
		if h.configuration == nil {
			h.configuration = &ConfigurationHealth{
				State: ConfigStateWaitingForConfig,
				Since: time.Now(),
			}
		}
		h.daemonConfigLoaded = loaded
	})
}

// SetGuardianStateReader wires the sidecar's cross-process probe for
// the hook-guardian's state file. The callback returns one of
// guardianstate.State{WaitingForTargets, Ready, Unknown}; the sidecar
// applies the safe-default collapsing rule when the probe returns
// StateUnknown (missing file, unreadable, malformed) so a
// guardian-side crash never falsely publishes "ready".
//
// Nil clears the reader (used by tests). Passing a reader triggers an
// immediate recompute so the snapshot picks up whatever the current
// guardian state file says without waiting for the next
// RefreshConfiguration tick.
func (h *SidecarHealth) SetGuardianStateReader(fn func() string) {
	// Fetch the state via the NEW reader before acquiring the write
	// lock. This is the special case updateConfiguration cannot
	// serve directly: we need to use `fn` (which we haven't
	// installed yet) to sample. Handle it inline with the same
	// discipline — outside-lock I/O + short in-lock critical section
	// + notify-only-on-change — but skip the epoch retry because
	// there's nothing to be stale against: `fn` IS the new reader.
	guardianState := snapshotGuardianStateFrom(fn)

	h.mu.Lock()
	h.guardianStateReader = fn
	// Bump the epoch so ANY in-flight sampler that captured a
	// stale reader is forced to re-sample instead of clobbering
	// the fresh state we're applying below.
	h.guardianStateReaderEpoch++
	var changed bool
	if h.configuration != nil {
		prev := h.configuration.State
		h.recomputeConfigurationLocked(guardianState)
		changed = h.configuration.State != prev
	}
	h.mu.Unlock()
	if changed {
		h.notifySubscribers()
	}
}

// RefreshConfiguration re-reads the guardian state (via the wired
// reader, if any) and re-applies the collapsing rule. Meant to be
// called on a periodic ticker by the daemon so a guardian-side
// transition (waiting_for_targets → ready) is observed even when
// nothing on the daemon side has changed. If no reader is wired the
// call is a no-op.
func (h *SidecarHealth) RefreshConfiguration() {
	// updateConfiguration handles the whole discipline:
	// outside-lock guardian I/O, notify-only-on-change, and the
	// epoch CAS retry that catches a concurrent SetGuardianStateReader
	// racing ahead of our sample.
	//
	// mutate is nil for RefreshConfiguration — the periodic tick
	// carries no state change of its own; it only asks the collapsing
	// rule to re-fold whatever fresh guardian state a poll surfaces.
	h.updateConfiguration(nil)
}

// snapshotGuardianState reads the guardian state via the wired
// reader WITHOUT holding h.mu. Returns the sampled state along with
// the reader epoch observed at sample time so a caller acquiring the
// write lock can detect a concurrent SetGuardianStateReader that
// raced ahead and re-sample if needed.
//
// Snapshots the reader function under the read lock (a pointer copy,
// no I/O) and then invokes it outside — same lock discipline as
// observabilityV8Source is called with in Snapshot(). Returns
// guardianstate.StateUnknown when no reader is wired so the
// collapsing rule's safe-default branch runs.
func (h *SidecarHealth) snapshotGuardianState() (string, uint64) {
	h.mu.RLock()
	reader := h.guardianStateReader
	epoch := h.guardianStateReaderEpoch
	h.mu.RUnlock()
	return snapshotGuardianStateFrom(reader), epoch
}

// snapshotGuardianStateFrom invokes a specific reader function outside
// any lock. Broken out so SetGuardianStateReader can use the freshly-
// installed callback in the same call — using snapshotGuardianState
// there would race against the caller's own SetGuardianStateReader
// write.
func snapshotGuardianStateFrom(reader func() string) string {
	if reader == nil {
		return guardianstate.StateUnknown
	}
	return reader()
}

// updateConfiguration is the shared write-lock protocol used by
// SetDaemonConfigLoaded and RefreshConfiguration to fold a fresh
// guardian sample into the collapsed configuration state.
// SetGuardianStateReader has its own inline variant because it must
// use the CALLER-supplied reader (which it hasn't installed yet) to
// sample, rather than the currently-installed one.
//
// The compare-and-apply retry catches this race:
//
//	Goroutine A:                        Goroutine B:
//	  samples reader (epoch E1) → SA
//	                                       SetGuardianStateReader
//	                                       bumps epoch → E2, applies SB
//	  acquires lock
//	  observes epoch != E1
//	  drops lock, resamples (epoch E2) → SA'
//	  acquires lock
//	  observes epoch == E2, applies SA'
//
// Without the retry, A would apply SA under the lock, silently
// clobbering B's fresh SB with a sample taken against the OLD reader.
//
// mutate is invoked under the write lock exactly once per successful
// attempt; it must be short (no I/O). Passing mutate==nil means "no
// caller-supplied state change — just re-fold whatever fresh guardian
// state a poll surfaces"; that's the RefreshConfiguration case, and
// this function bails out cheaply for non-managed-enterprise
// deployments (see the read-locked fast-path below).
//
// Bounded retries prevent a livelock under pathological
// SetGuardianStateReader churn; if the cap is hit we still apply the
// last sample and the NEXT RefreshConfiguration tick corrects any
// drift within one poll interval.
//
// The name is deliberately NOT `updateConfigurationUnderLock` — the
// `Locked` suffix elsewhere in this file (e.g.
// recomputeConfigurationLocked) marks "caller already holds h.mu",
// and this function is the opposite: it acquires h.mu itself. sync
// mutexes aren't reentrant, so a maintainer following the file's
// convention would deadlock on a call from an already-lock-holding
// site.
func (h *SidecarHealth) updateConfiguration(mutate func()) {
	// Fast path: if there's no configuration tracking active AND the
	// caller has no state change to apply, skip the guardian file
	// read entirely. Non-managed-enterprise deployments never wire a
	// state reader either, but the periodic RefreshConfiguration
	// ticker still runs — without this bail-out, every tick would
	// pointlessly open + read the guardian .state file (or return
	// StateUnknown from a nil reader) and then discard the result.
	if mutate == nil {
		h.mu.RLock()
		inactive := h.configuration == nil
		h.mu.RUnlock()
		if inactive {
			return
		}
	}

	const guardianSampleMaxAttempts = 4
	var changed bool
	for i := 0; i < guardianSampleMaxAttempts; i++ {
		state, sampledEpoch := h.snapshotGuardianState()
		h.mu.Lock()
		if h.guardianStateReaderEpoch != sampledEpoch && i < guardianSampleMaxAttempts-1 {
			// Concurrent SetGuardianStateReader raced ahead; drop
			// the lock and re-sample against the new reader.
			h.mu.Unlock()
			continue
		}
		var prev ConfigurationState
		if h.configuration != nil {
			prev = h.configuration.State
		}
		if mutate != nil {
			mutate()
		}
		if h.configuration == nil {
			// mutate did NOT initialise configuration and it was
			// already nil — the deployment never entered
			// managed-enterprise deferred-config mode. Nothing to
			// recompute; notifySubscribers stays silent.
			h.mu.Unlock()
			return
		}
		h.recomputeConfigurationLocked(state)
		changed = h.configuration.State != prev
		h.mu.Unlock()
		break
	}
	if changed {
		h.notifySubscribers()
	}
}

// recomputeConfigurationLocked applies the collapsing rule; caller
// holds h.mu (write lock) and passes the already-read guardian state
// so the recompute never performs I/O under the lock.
//
// Order:
//  1. Daemon not loaded ⇒ waiting_for_config, regardless of guardian.
//     If UCB drops targets.yaml first, the daemon still says
//     waiting_for_config until config.yaml lands, then goes straight
//     to ready.
//  2. Daemon loaded, guardian state = StateReady ⇒ ready.
//  3. Daemon loaded, guardian state = StateWaitingForTargets or
//     StateUnknown (missing / unreadable / malformed file, OR no
//     reader wired) ⇒ waiting_for_targets. This is the safe default:
//     the sidecar never false-positive-publishes ready.
//
// Since only advances when the collapsed state actually changes,
// so a snapshot taken 30s into a wait returns the SAME Since as
// one taken at the wait's start.
//
// The switch below compares against `guardianstate` package
// constants so a rename or
// reshaping of the state vocabulary is caught by the compiler,
// not by a silent fall-through to the default branch.
func (h *SidecarHealth) recomputeConfigurationLocked(guardianState string) {
	if h.configuration == nil {
		return
	}
	var next ConfigurationState
	// The waiting_for_config branch below is only reachable if
	// SetDaemonConfigLoaded(false) has run. In production this never
	// happens on the initial-boot path: rootPersistentPreRunE blocks in
	// waitForConfigV8Managed before runSidecar ever constructs the
	// SidecarHealth, so during the deferred-config wait window this
	// method has no configuration to update anyway. Only unit tests
	// exercise the branch today. Left in place because (a) removing
	// CONFIGURATION_STATE_WAITING_FOR_CONFIG would be a proto wire-compat
	// change to AVC UI clients that already receive it as a valid enum
	// value, and (b) a future hot-reload path that wants to publish a
	// "reload in progress" state can call SetDaemonConfigLoaded(false)
	// at the reload's start and back to true when the new config lands,
	// without any additional plumbing here.
	if !h.daemonConfigLoaded {
		next = ConfigStateWaitingForConfig
	} else {
		switch guardianState {
		case guardianstate.StateReady:
			next = ConfigStateReady
		case guardianstate.StateWaitingForTargets:
			next = ConfigStateWaitingForTargets
		default:
			// StateUnknown or any future addition (empty string,
			// unrecognised body) — safe default. Guardian may be
			// starting up, crashed mid-boot, no reader wired yet,
			// or the state file may be transiently unreadable during
			// a rename; report waiting_for_targets rather than
			// stale ready.
			next = ConfigStateWaitingForTargets
		}
	}
	if h.configuration.State == next {
		return
	}
	h.configuration = &ConfigurationHealth{
		State: next,
		Since: time.Now(),
	}
}

func (h *SidecarHealth) SetGateway(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.gateway = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetWatcher(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.watcher = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetWatcherDetail sets one detail of the watcher health, keeping its state
// and since; a zero value removes it.
func (h *SidecarHealth) SetWatcherDetail(key string, value int) {
	h.mu.Lock()
	details := make(map[string]interface{}, len(h.watcher.Details)+1)
	for k, v := range h.watcher.Details {
		details[k] = v
	}
	if value == 0 {
		delete(details, key)
	} else {
		details[key] = value
	}
	h.watcher.Details = details
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetAPI(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.api = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetGuardrail(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.guardrail = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) markConnectorSkippedAtStart(name, reason string) {
	h.mu.Lock()
	if h.skippedAtStart == nil {
		h.skippedAtStart = make(map[string]string)
	}
	h.skippedAtStart[connName(name)] = reason
	h.mu.Unlock()
}

func (h *SidecarHealth) connectorSkippedAtStartReason(name string) string {
	if h == nil {
		return ""
	}
	h.mu.RLock()
	reason := h.skippedAtStart[connName(name)]
	h.mu.RUnlock()
	return reason
}

func (h *SidecarHealth) beginConnectorSetup(names []string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.connectorSetupPending == nil {
		h.connectorSetupPending = make(map[string]struct{}, len(names))
	}
	for _, name := range names {
		if key := connName(name); key != "" {
			h.connectorSetupPending[key] = struct{}{}
			delete(h.connectorSetupFailed, key)
		}
	}
	h.mu.Unlock()
}

func (h *SidecarHealth) finishConnectorSetup(succeeded, failed []string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	for _, name := range succeeded {
		delete(h.connectorSetupPending, connName(name))
		delete(h.connectorSetupFailed, connName(name))
	}
	if h.connectorSetupFailed == nil {
		h.connectorSetupFailed = make(map[string]struct{}, len(failed))
	}
	for _, name := range failed {
		key := connName(name)
		delete(h.connectorSetupPending, key)
		h.connectorSetupFailed[key] = struct{}{}
	}
	h.mu.Unlock()
}

type connectorHookAdmissionState uint8

const (
	connectorHookReady connectorHookAdmissionState = iota
	connectorHookPending
	connectorHookFailed
	connectorHookSkipped
)

func (h *SidecarHealth) connectorHookAdmission(name string) (string, connectorHookAdmissionState) {
	if h == nil {
		return "", connectorHookReady
	}
	key := connName(name)
	h.mu.RLock()
	skipped := h.skippedAtStart[key] != ""
	_, pending := h.connectorSetupPending[key]
	_, failed := h.connectorSetupFailed[key]
	h.mu.RUnlock()
	if skipped {
		return fmt.Sprintf("the %s agent is not installed for this account; reinstall it and run defenseclaw-gateway restart, or run defenseclaw setup remove %s", key, key), connectorHookSkipped
	}
	if pending {
		return fmt.Sprintf("%s connector setup is pending; wait for the gateway to finish or run defenseclaw-gateway restart", key), connectorHookPending
	}
	if failed {
		return fmt.Sprintf("%s connector setup did not finish; check defenseclaw-gateway status and restart after correcting it", key), connectorHookFailed
	}
	return "", connectorHookReady
}

// RecordOpenClawPluginSeen stores that the OpenClaw plugin called in with
// its scoped credential, and the hook mode it reported (hybrid, native,
// proxy; anything else is dropped).
func (h *SidecarHealth) RecordOpenClawPluginSeen(hookMode string) {
	if h == nil {
		return
	}
	switch hookMode {
	case "hybrid", "native", "proxy":
	default:
		hookMode = ""
	}
	h.mu.Lock()
	h.openClawPluginSeenAt = time.Now().UTC()
	h.openClawPluginHookMode = hookMode
	h.mu.Unlock()
}

// RecordInterceptionResult stores the plugin's sentinel self-test.
// A true result means a classified LLM URL was rewritten to the
// local guardrail proxy before any upstream hop.
func (h *SidecarHealth) RecordInterceptionResult(ok bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.interceptionReported = true
	h.interceptionVerified = ok
	h.interceptionVerifiedAt = time.Now().UTC()
	h.mu.Unlock()
	h.notifySubscribers()
}

// RecordAgentProxyTraffic records that an authenticated proxy
// request arrived with X-DC-Target-URL, which is the interceptor's
// rewrite marker for real agent LLM traffic.
func (h *SidecarHealth) RecordAgentProxyTraffic() {
	if h == nil {
		return
	}
	now := time.Now()
	h.mu.Lock()
	h.lastAgentProxyTrafficAt = now.UTC()
	h.unpairedAgentHops = append(h.unpairedAgentHops, now)
	if n := len(h.unpairedAgentHops); n > maxUnpairedAgentHops {
		h.unpairedAgentHops = h.unpairedAgentHops[n-maxUnpairedAgentHops:]
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// RecordAgentModelActivity records that the agent completed the model call
// messageID, as the OpenClaw gateway event stream reports it, and pairs it
// with the oldest unpaired agent proxy hop of the pairing window. A call with
// no hop left did not go through the proxy. A failed call is counted only
// when it took a hop: one that failed before any request is no evidence of a
// bypass. Doctor reads the paired counters (GAP-0836).
func (h *SidecarHealth) RecordAgentModelActivity(messageID string, failed bool) {
	if h == nil {
		return
	}
	now := time.Now()
	h.mu.Lock()
	if messageID != "" {
		if _, seen := h.countedModelCallIDs[messageID]; seen {
			h.mu.Unlock()
			return
		}
		if h.countedModelCallIDs == nil {
			h.countedModelCallIDs = make(map[string]struct{})
		}
		h.countedModelCallIDs[messageID] = struct{}{}
		h.countedModelCallOrder = append(h.countedModelCallOrder, messageID)
		if len(h.countedModelCallOrder) > maxCountedModelCallIDs {
			delete(h.countedModelCallIDs, h.countedModelCallOrder[0])
			h.countedModelCallOrder = h.countedModelCallOrder[1:]
		}
	}
	for len(h.unpairedAgentHops) > 0 && now.Sub(h.unpairedAgentHops[0]) > agentHopPairingWindow {
		h.unpairedAgentHops = h.unpairedAgentHops[1:]
	}
	paired := len(h.unpairedAgentHops) > 0
	if paired {
		h.unpairedAgentHops = h.unpairedAgentHops[1:]
	}
	if paired || !failed {
		h.lastAgentModelActivityAt = now.UTC()
		h.agentModelCalls++
		if paired {
			h.agentModelCallsProxied++
			h.lastProxiedModelCallAt = now.UTC()
		} else {
			h.lastUnproxiedModelCallAt = now.UTC()
		}
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetRouting(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.routing = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetRouteOnlyReadiness publishes the route-only readiness of every routed
// connector (nil: none), shown as routing.details.route_only.
func (h *SidecarHealth) SetRouteOnlyReadiness(r []routeOnlyReadiness) {
	h.mu.Lock()
	if reflect.DeepEqual(h.routeOnly, r) {
		// The periodic recheck found nothing new: no subscriber wake-up.
		h.mu.Unlock()
		return
	}
	h.routeOnly = r
	h.mu.Unlock()
	h.notifySubscribers()
}

// routingWithRouteOnly is the routing subsystem with the route-only
// readiness in a copy of its details (the stored map is never written).
func routingWithRouteOnly(routing SubsystemHealth, ro []routeOnlyReadiness) SubsystemHealth {
	if len(ro) == 0 {
		return routing
	}
	details := make(map[string]interface{}, len(routing.Details)+1)
	for k, v := range routing.Details {
		details[k] = v
	}
	details["route_only"] = append([]routeOnlyReadiness(nil), ro...)
	routing.Details = details
	return routing
}

func (h *SidecarHealth) SetTelemetry(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.telemetry = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) bindObservabilityV8HealthSource(source observabilityV8HealthSource) {
	if h == nil || source == nil {
		return
	}
	h.mu.Lock()
	h.observabilityV8Source = source
	h.telemetry = SubsystemHealth{State: StateRunning, Since: time.Now()}
	h.telemetryShownState, h.telemetryShownSince = StateRunning, h.telemetry.Since
	h.observabilityV8LastChange = time.Time{}
	if h.observabilityV8Failures == nil {
		h.observabilityV8Failures = make(map[string]observabilityV8FailureObservation)
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) clearObservabilityV8HealthSource() {
	if h == nil {
		return
	}
	changed := false
	h.mu.Lock()
	if h.observabilityV8Source != nil {
		h.observabilityV8Source = nil
		h.observabilityV8ActiveGeneration = 0
		h.observabilityV8Failures = nil
		h.observabilityV8EventHistoryGeneration = 0
		h.observabilityV8EventHistory = nil
		h.telemetry = SubsystemHealth{State: StateStopped, Since: time.Now()}
		h.telemetryShownState, h.telemetryShownSince = "", time.Time{}
		changed = true
	}
	h.mu.Unlock()
	if changed {
		h.notifySubscribers()
	}
}

func (h *SidecarHealth) observeObservabilityV8Failure(
	destination string,
	generation uint64,
	code string,
	occurredAt time.Time,
) {
	if h == nil || generation == 0 || !observability.IsStableToken(destination) ||
		len(destination) > 64 || !validObservabilityV8FailureCode(code) || occurredAt.IsZero() {
		return
	}
	h.mu.Lock()
	if h.observabilityV8ActiveGeneration != 0 && generation < h.observabilityV8ActiveGeneration {
		h.mu.Unlock()
		return
	}
	if h.observabilityV8Failures == nil {
		h.observabilityV8Failures = make(map[string]observabilityV8FailureObservation)
	}
	if len(h.observabilityV8Failures) >= configObservabilityV8MaxHealthDestinations {
		if _, exists := h.observabilityV8Failures[destination]; !exists {
			h.mu.Unlock()
			return
		}
	}
	current := h.observabilityV8Failures[destination]
	if generation < current.generation ||
		(generation == current.generation && occurredAt.Before(current.occurredAt)) {
		h.mu.Unlock()
		return
	}
	h.observabilityV8Failures[destination] = observabilityV8FailureObservation{
		generation: generation, code: code, occurredAt: occurredAt.UTC(),
	}
	h.noteObservabilityV8ChangeLocked(occurredAt)
	h.mu.Unlock()
	h.notifySubscribers()
}

func validObservabilityV8FailureCode(code string) bool {
	if delivery.IsFailureCode(delivery.FailureCode(code)) {
		return true
	}
	switch code {
	case string(delivery.HealthReasonQueueFull), string(delivery.HealthReasonRetryable),
		string(delivery.HealthReasonPartial), string(delivery.HealthReasonDeliveryFailed),
		string(delivery.HealthReasonOriginLoop),
		"generation_mismatch", "pipeline_failed", "projection_failed",
		"route_identity_mismatch", "payload_failed",
		"queue_rejected", "panic_isolated", "compatibility_projection_failed":
		// unsupported_shape is not listed: a record the destination's profile
		// does not project (Galileo takes traces only) is dropped by design
		// and counted by the consumer, so it is not a destination failure
		// (GAP-0078).
		return true
	default:
		return false
	}
}

func (h *SidecarHealth) setObservabilityV8Retention(status observabilityruntime.RetentionControllerStatus) {
	state, failure := string(status.State), string(status.Failure)
	if h == nil || status.RetentionDays < 0 || status.MaxStoreMB < 0 ||
		status.MaxStoreMB > audit.RetentionMaxStoreMB ||
		!validObservabilityV8RetentionState(state) || !validObservabilityV8RetentionFailure(failure) {
		return
	}
	h.mu.Lock()
	h.observabilityV8RetentionState = state
	h.observabilityV8RetentionDays = status.RetentionDays
	h.observabilityV8RetentionFailure = failure
	h.observabilityV8RetentionMaxStoreMB = status.MaxStoreMB
	h.observabilityV8RetentionStoreSizeBytes = 0
	h.observabilityV8RetentionStoreCapBytes = 0
	h.observabilityV8RetentionCapReason = ""
	if state == "warning" && status.StoreCapBytes == status.MaxStoreMB<<20 &&
		status.StoreSizeBytes > status.StoreCapBytes && status.StoreCapBytes > 0 &&
		validObservabilityV8RetentionCapReason(status.CapReason) {
		h.observabilityV8RetentionStoreSizeBytes = status.StoreSizeBytes
		h.observabilityV8RetentionStoreCapBytes = status.StoreCapBytes
		h.observabilityV8RetentionCapReason = status.CapReason
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func validObservabilityV8RetentionCapReason(reason audit.RetentionCapReason) bool {
	return reason == audit.RetentionCapActiveCorrelation || reason == audit.RetentionCapRetainedHistory
}

func validObservabilityV8RetentionFailure(failure string) bool {
	switch failure {
	case "", "run_failed", "scheduler_failed":
		return true
	default:
		return false
	}
}

func (h *SidecarHealth) observeObservabilityV8EventHistory(
	transition audit.EventHistoryHealthTransition,
) {
	if h == nil || !validObservabilityV8EventHistoryTransition(transition) {
		return
	}
	h.mu.Lock()
	if transition.Generation < h.observabilityV8EventHistoryGeneration {
		h.mu.Unlock()
		return
	}
	if transition.Generation > h.observabilityV8EventHistoryGeneration {
		h.observabilityV8EventHistoryGeneration = transition.Generation
	}
	if h.observabilityV8EventHistory == nil {
		h.observabilityV8EventHistory = make(map[string]observabilityV8EventHistoryObservation, 4)
	}
	code := string(transition.Code)
	current := h.observabilityV8EventHistory[code]
	if transition.Generation < current.generation ||
		transition.Generation == current.generation && transition.Sequence <= current.sequence {
		h.mu.Unlock()
		return
	}
	observation := observabilityV8EventHistoryObservation{
		generation: transition.Generation, sequence: transition.Sequence,
		active:           transition.State == audit.EventHistoryHealthFailed,
		lastFailureClass: current.lastFailureClass, lastFailurePrimary: current.lastFailurePrimary,
		lastFailureAt: current.lastFailureAt,
	}
	if observation.active && transition.Code == audit.EventHistoryHealthWriteFailed {
		observation.lastFailureClass = string(transition.SQLiteClass)
		observation.lastFailurePrimary = transition.SQLitePrimaryCode
		observation.lastFailureAt = transition.OccurredAt
	} else if current.active && transition.Code == audit.EventHistoryHealthWriteFailed {
		// The audit store reports one failed transition per episode, so the
		// writes kept failing until this recovery: the last failed write was
		// just before it, not at the start of the episode (GAP-1752).
		observation.lastFailureAt = transition.OccurredAt
	}
	h.observabilityV8EventHistory[code] = observation
	h.noteObservabilityV8ChangeLocked(transition.OccurredAt)
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) noteObservabilityV8ChangeLocked(at time.Time) {
	if at.After(h.observabilityV8LastChange) {
		h.observabilityV8LastChange = at
	}
}

// telemetrySince returns when the rendered telemetry state began. The bind
// time holds until the state changes; a change dates from the health event
// behind it (now, when none is newer). Keeping the bind time made a recovered
// audit store read "RUNNING since" the start of the outage (GAP-1800).
func (h *SidecarHealth) telemetrySince(state SubsystemState, fallback time.Time) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.telemetryShownState == "" {
		h.telemetryShownState, h.telemetryShownSince = state, fallback
	} else if state != h.telemetryShownState {
		since := h.observabilityV8LastChange
		if !since.After(h.telemetryShownSince) {
			since = time.Now()
		}
		h.telemetryShownState, h.telemetryShownSince = state, since
	}
	return h.telemetryShownSince
}

func (h *SidecarHealth) bindObservabilityV8EventHistoryGeneration(generation uint64) {
	if h == nil || generation == 0 {
		return
	}
	changed := false
	h.mu.Lock()
	if generation > h.observabilityV8EventHistoryGeneration {
		h.observabilityV8EventHistoryGeneration = generation
		changed = true
	}
	h.mu.Unlock()
	if changed {
		h.notifySubscribers()
	}
}

func snapshotObservabilityV8EventHistory(
	generation uint64,
	observations map[string]observabilityV8EventHistoryObservation,
) observabilityV8EventHistorySnapshot {
	result := observabilityV8EventHistorySnapshot{}
	var activeGeneration uint64
	var activeSequence uint64
	write := observations[string(audit.EventHistoryHealthWriteFailed)]
	if write.generation != 0 && write.generation <= generation {
		result.lastFailureClass = write.lastFailureClass
		result.lastFailurePrimary = write.lastFailurePrimary
		result.lastFailureAt = write.lastFailureAt
	}
	for code, observation := range observations {
		if observation.generation == 0 || observation.generation > generation || !observation.active ||
			observation.generation < activeGeneration ||
			observation.generation == activeGeneration && observation.sequence < activeSequence {
			continue
		}
		activeGeneration = observation.generation
		activeSequence = observation.sequence
		result.activeCode = code
	}
	return result
}

func validObservabilityV8EventHistoryTransition(transition audit.EventHistoryHealthTransition) bool {
	return audit.ValidEventHistoryHealthTransition(transition)
}

func validObservabilityV8EventHistoryFailure(code string) bool {
	switch code {
	case "projection_rejected", "integrity_unsigned", "integrity_signing_failed", "sqlite_write_failed":
		return true
	default:
		return false
	}
}

func validObservabilityV8RetentionState(state string) bool {
	switch state {
	case "waiting_for_readiness", "healthy", "warning", "degraded", "disabled", "stopped":
		return true
	default:
		return false
	}
}

const configObservabilityV8MaxHealthDestinations = 65

func (h *SidecarHealth) SetAIDiscovery(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.aiDiscovery = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetAIRuntime records the runtime planes' state.
//
// Reported separately from AIDiscovery because the two answer different
// questions and fail independently: the inventory scanner can be healthy while
// every runtime plane is blind, and an operator reading one as the other would
// draw exactly the wrong conclusion about coverage.
func (h *SidecarHealth) SetAIRuntime(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.aiRuntime = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetApplicationProtection(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.applicationProtection = SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetSandbox(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.sandbox = &SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

func (h *SidecarHealth) SetEmergencyStop(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.emergencyStop = &SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetManaged records the current state of the local UDS gRPC server
// (internal/ipc) that serves the DefenseClaw ↔ AVC contract. Called
// from the IPC package as it moves through Starting → Running → Stopped
// / Error.
func (h *SidecarHealth) SetManaged(state SubsystemState, lastErr string, details map[string]interface{}) {
	h.mu.Lock()
	h.managed = &SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   details,
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// SetEnumerator records the current state of the
// DefenseClawHookEnumerator SCM service's interval loop. Called from the enumerator CLI subcommand as it
// moves through:
//
//   - Starting: service just booted, initial-cycle-delay running.
//   - Running:  first successful cycle emitted; subsequent ticks
//     replace this with the same Running state so the LastError
//     field clears.
//   - Error:    a cycle failed (registry unreadable, atomic-replace
//     failed, YAML marshal error). LastError carries the specific
//     reason. The interval loop keeps ticking; the state flips back
//     to Running on the next successful cycle.
//
// Wiring status: the enumerator CLI and the sidecar live in
// separate processes, so SetEnumerator cannot be called across that
// boundary directly. The follow-up work is to (1) have the enumerator
// CLI atomically publish `.enumerator-state` alongside every cycle
// (mirroring the guardianstate JSON), and (2) plumb a
// SetEnumeratorStateReader callback on SidecarHealth that the daemon
// wires to a file-watching poller which translates the on-disk record
// into SetEnumerator invocations. Both halves belong in a coordinated
// follow-up PR because they touch the enumerator CLI, the daemon
// bootstrap, and a new state-file schema; wiring only half would leak
// stale health without corresponding writes. Until then, callers that
// run the enumerator via the CLI (production) see the Snapshot's
// Enumerator field stay nil, and only in-process test callers exercise
// SetEnumerator directly.
//
// Nil-safe: the enumerator subcommand may run standalone
// (`--once` from an installer shell-out) with no SidecarHealth
// wired; in that case the caller passes a nil *SidecarHealth
// receiver and this method is a no-op via the Go zero-value
// method-call semantics (receiver is a pointer, so a nil check up
// front is enough).
//
// `details` is DEEP-COPIED before storage. A caller retaining a
// reference to the input map cannot mutate the stored subsystem
// health after the call returns — Snapshot() then serves an equally
// independent copy so a JSON marshal path and a live setter cannot
// race on the same map.
func (h *SidecarHealth) SetEnumerator(state SubsystemState, lastErr string, details map[string]interface{}) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.enumerator = &SubsystemHealth{
		State:     state,
		Since:     time.Now(),
		LastError: lastErr,
		Details:   cloneSubsystemDetails(details),
	}
	h.mu.Unlock()
	h.notifySubscribers()
}

// cloneSubsystemDetails deep-copies the top-level map, every nested
// map[string]interface{}, and the common slice / typed-map values that
// health-detail callers actually emit today ([]string / []int for
// cycle-counter and per-target flavor fields alongside the flat
// primitives + nested map[string]interface{} shapes). A shallow copy
// of these types would let a Snapshot() consumer mutate the internal
// slice header and race against a subsequent Set* call.
//
// Types not covered here fall through to a value-copy of the interface
// header; the invariant callers must respect is: any type passed as a
// Details value must be either a primitive, a map or slice this
// function knows how to clone, or a fully-immutable struct that a
// consumer cannot mutate through the returned interface. Bump this
// switch when a new mutable value type gets emitted through SetHealth.
//
// Returns nil for a nil input so the stored SubsystemHealth.Details
// carries the same zero-value semantics — a Snapshot consumer sees
// `"details": null` in JSON only when the caller explicitly wanted
// that, not because of an internal allocation.
func cloneSubsystemDetails(in map[string]interface{}) map[string]interface{} {
	if in == nil {
		return nil
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = cloneSubsystemDetailValue(v)
	}
	return out
}

// cloneSubsystemDetailValue clones the mutable value types health
// details may carry. Kept outside the outer map loop so recursive
// callers (nested maps, nested slices of maps) share the same coverage.
func cloneSubsystemDetailValue(v interface{}) interface{} {
	switch typed := v.(type) {
	case nil:
		return nil
	case map[string]interface{}:
		return cloneSubsystemDetails(typed)
	case map[string]string:
		if typed == nil {
			return map[string]string(nil)
		}
		copyOf := make(map[string]string, len(typed))
		for k, val := range typed {
			copyOf[k] = val
		}
		return copyOf
	case []interface{}:
		if typed == nil {
			return []interface{}(nil)
		}
		copyOf := make([]interface{}, len(typed))
		for i, elem := range typed {
			copyOf[i] = cloneSubsystemDetailValue(elem)
		}
		return copyOf
	case []string:
		if typed == nil {
			return []string(nil)
		}
		copyOf := make([]string, len(typed))
		copy(copyOf, typed)
		return copyOf
	case []int:
		if typed == nil {
			return []int(nil)
		}
		copyOf := make([]int, len(typed))
		copy(copyOf, typed)
		return copyOf
	case []int64:
		if typed == nil {
			return []int64(nil)
		}
		copyOf := make([]int64, len(typed))
		copy(copyOf, typed)
		return copyOf
	default:
		return v
	}
}

// cloneSubsystemHealth deep-copies a *SubsystemHealth pointer so
// Snapshot() consumers cannot mutate internal state by holding onto
// the returned pointer's fields. Returns nil for a nil input.
func cloneSubsystemHealth(in *SubsystemHealth) *SubsystemHealth {
	if in == nil {
		return nil
	}
	return &SubsystemHealth{
		State:     in.State,
		Since:     in.Since,
		LastError: in.LastError,
		Details:   cloneSubsystemDetails(in.Details),
	}
}

// Subscribe returns a channel that receives a non-blocking notification
// (a single struct{} value, buffered depth 1) after every Set* call.
// Consumers coalesce multiple rapid changes naturally: the channel
// stays at depth 1, so a subscriber that hasn't drained the previous
// wake-up simply sees one more pending event when they next read.
//
// The returned cancel closes and unregisters the channel; call it
// exactly once when the subscriber exits so the internal slice does
// not grow with dead entries.
func (h *SidecarHealth) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.subMu.Lock()
	h.subs = append(h.subs, ch)
	h.subMu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			// Hold subMu across both the slice mutation and the
			// close so a concurrent notifySubscribers cannot pick
			// up this channel from a stale snapshot and send on
			// it after close. Allocating a fresh backing array
			// also prevents a reader that already copied the
			// slice header from seeing the removed entry mutated
			// underneath them.
			h.subMu.Lock()
			next := make([]chan struct{}, 0, len(h.subs))
			for _, existing := range h.subs {
				if existing != ch {
					next = append(next, existing)
				}
			}
			h.subs = next
			close(ch)
			h.subMu.Unlock()
		})
	}
	return ch, cancel
}

// notifySubscribers fans out a non-blocking wake-up to every current
// subscriber. Never blocks: a full 1-element buffer means the
// subscriber already has a pending notification, so we drop the
// extra. Held under subMu so a concurrent cancel cannot close a
// channel between our decision to send and the send itself.
func (h *SidecarHealth) notifySubscribers() {
	h.subMu.Lock()
	defer h.subMu.Unlock()
	for _, ch := range h.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// SetConnector registers (or updates) a connector's health entry and marks it
// as the primary connector surfaced in the singular HealthSnapshot.Connector
// field. Counters for an already-registered connector are preserved across
// re-registration (e.g. a connector hot-swap) so live totals are not reset.
func (h *SidecarHealth) SetConnector(name string, mode connector.ToolInspectionMode, policy connector.SubprocessPolicy) {
	h.registerConnector(name, mode, policy, "manual", true)
}

// RegisterConnector registers (or updates) a connector's health entry WITHOUT
// changing which connector is primary. The multi-connector boot loop calls
// this for every active connector so each appears with its own live counters.
func (h *SidecarHealth) RegisterConnector(name string, mode connector.ToolInspectionMode, policy connector.SubprocessPolicy) {
	h.registerConnector(name, mode, policy, "manual", false)
}

func (h *SidecarHealth) RegisterConnectorWithSource(name string, mode connector.ToolInspectionMode, policy connector.SubprocessPolicy, source string) {
	h.registerConnector(name, mode, policy, source, false)
}

func (h *SidecarHealth) registerConnector(name string, mode connector.ToolInspectionMode, policy connector.SubprocessPolicy, source string, primary bool) {
	key := connName(name)
	if key == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.connStats == nil {
		h.connStats = make(map[string]*connectorStats)
	}
	s := h.connStats[key]
	if s == nil {
		s = &connectorStats{name: key, since: time.Now()}
		h.connStats[key] = s
	}
	s.state = StateRunning
	if strings.TrimSpace(source) == "" {
		source = "manual"
	}
	s.source = strings.ToLower(strings.TrimSpace(source))
	s.toolInspectionMode = mode
	s.subprocessPolicy = policy
	if primary {
		h.primaryConn = key
	}
}

// RetainConnectors drops the connectors set up from config ("manual") that
// are not in names, so a connector set that changed in-process leaves the
// roster a fresh start would show. Connectors activated by application
// protection keep their entries.
func (h *SidecarHealth) RetainConnectors(names ...string) {
	keep := make(map[string]struct{}, len(names))
	for _, name := range names {
		keep[connName(name)] = struct{}{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, s := range h.connStats {
		if _, ok := keep[key]; ok || s.source != "manual" {
			continue
		}
		delete(h.connStats, key)
		if h.primaryConn == key {
			h.primaryConn = ""
		}
	}
}

func (h *SidecarHealth) HasConnector(name string) bool {
	key := connName(name)
	if key == "" {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.connStats[key]
	return s != nil && s.state == StateRunning
}

func (h *SidecarHealth) HasConnectorSource(name, source string) bool {
	key := connName(name)
	wantSource := strings.ToLower(strings.TrimSpace(source))
	if key == "" || wantSource == "" {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	s := h.connStats[key]
	return s != nil && s.state == StateRunning && strings.EqualFold(strings.TrimSpace(s.source), wantSource)
}

// statsFor returns the counter bucket for a connector, lazily creating it so
// counts are never lost if a hook fires before the connector is registered.
// An empty name routes to the primary connector (back-compat).
func (h *SidecarHealth) statsFor(name string) *connectorStats {
	key := connName(name)
	h.mu.RLock()
	if key == "" {
		key = h.primaryConn
	}
	s := h.connStats[key]
	h.mu.RUnlock()
	if s != nil {
		return s
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if key == "" {
		key = h.primaryConn
	}
	if key == "" {
		key = "unknown"
	}
	if h.connStats == nil {
		h.connStats = make(map[string]*connectorStats)
	}
	if s = h.connStats[key]; s == nil {
		s = &connectorStats{name: key, state: StateRunning, since: time.Now()}
		h.connStats[key] = s
	}
	return s
}

// RecordConnectorRequestFor records one accepted hook event for a connector.
// The timestamp is stored before the count so a concurrent health snapshot
// never exposes a new request without its matching activity time.
func (h *SidecarHealth) RecordConnectorRequestFor(name string) {
	stats := h.statsFor(name)
	stats.recordActivity(time.Now())
	stats.requests.Add(1)
}

// RecordConnectorSurfaceRequestFor records one accepted hook event (by its
// native name) of a connector's product surface. Only the Cowork surface is
// counted; any other value is ignored.
func (h *SidecarHealth) RecordConnectorSurfaceRequestFor(name, surface, event string) {
	if surface != connector.CoworkSurface {
		return
	}
	stats := h.statsFor(name)
	now := time.Now()
	if event == "SessionStart" {
		recordLatestTimestamp(&stats.coworkLastSessionStartAt, now)
	}
	recordLatestTimestamp(&stats.coworkLastActivityAt, now)
	stats.coworkRequests.Add(1)
}

// RecordConnectorLoadHeartbeatFor records proof that a connector's managed
// bridge actually loaded. File presence alone cannot distinguish a live
// OpenCode plugin from --pure/external-plugin-disabled operation.
func (h *SidecarHealth) RecordConnectorLoadHeartbeatFor(name string) {
	recordLatestTimestamp(&h.statsFor(name).lastLoadHeartbeatAt, time.Now())
}

// RecordConnectorErrorFor increments the error counter for a connector.
func (h *SidecarHealth) RecordConnectorErrorFor(name string) { h.statsFor(name).errors.Add(1) }

// RecordToolInspectionFor increments the tool-inspection counter for a connector.
func (h *SidecarHealth) RecordToolInspectionFor(name string) { h.statsFor(name).toolInspections.Add(1) }

// RecordToolBlockFor increments the tool-block counter for a connector.
func (h *SidecarHealth) RecordToolBlockFor(name string) { h.statsFor(name).toolBlocks.Add(1) }

// RecordSubprocessBlockFor increments the subprocess-block counter for a connector.
func (h *SidecarHealth) RecordSubprocessBlockFor(name string) {
	h.statsFor(name).subprocessBlocks.Add(1)
}

// Back-compat no-arg variants route to the primary connector. Prefer the
// *For(name) variants from hook handlers so counters stay per-connector.
func (h *SidecarHealth) RecordConnectorRequest() { h.RecordConnectorRequestFor("") }
func (h *SidecarHealth) RecordConnectorError()   { h.RecordConnectorErrorFor("") }
func (h *SidecarHealth) RecordToolInspection()   { h.RecordToolInspectionFor("") }
func (h *SidecarHealth) RecordToolBlock()        { h.RecordToolBlockFor("") }
func (h *SidecarHealth) RecordSubprocessBlock()  { h.RecordSubprocessBlockFor("") }

func (h *SidecarHealth) Snapshot() HealthSnapshot {
	h.mu.RLock()
	snap := HealthSnapshot{
		StartedAt:             h.startedAt,
		UptimeMs:              time.Since(h.startedAt).Milliseconds(),
		Gateway:               h.gateway,
		Watcher:               h.watcher,
		Config:                h.config,
		API:                   h.api,
		Guardrail:             withSteeringHealth(withJudgeHealth(h.guardrail)),
		Routing:               routingWithRouteOnly(h.routing, h.routeOnly),
		Telemetry:             h.telemetry,
		AIDiscovery:           h.aiDiscovery,
		AIRuntime:             h.aiRuntime,
		ApplicationProtection: h.applicationProtection,
		Sandbox:               h.sandbox,
		EmergencyStop:         h.emergencyStop,
		Managed:               h.managed,
		// Enumerator is deep-cloned so a caller mutating the returned
		// pointer's Details map cannot race with a concurrent
		// SetEnumerator.
		Enumerator: cloneSubsystemHealth(h.enumerator),
	}
	// Deep-copy the configuration pointer under the read lock so a
	// caller mutating the returned snapshot cannot race with a Set*
	// on the sidecar. Non-managed-enterprise deployments leave
	// h.configuration nil and this field stays omitted from the
	// snapshot JSON per its omitempty tag.
	if h.configuration != nil {
		cfg := *h.configuration
		snap.Configuration = &cfg
	}
	source := h.observabilityV8Source
	failures := make(map[string]observabilityV8FailureObservation, len(h.observabilityV8Failures))
	for name, failure := range h.observabilityV8Failures {
		failures[name] = failure
	}
	retentionState := h.observabilityV8RetentionState
	retentionFailure := h.observabilityV8RetentionFailure
	retentionDays := h.observabilityV8RetentionDays
	retentionMaxStoreMB := h.observabilityV8RetentionMaxStoreMB
	retentionStoreSizeBytes := h.observabilityV8RetentionStoreSizeBytes
	retentionStoreCapBytes := h.observabilityV8RetentionStoreCapBytes
	retentionCapReason := h.observabilityV8RetentionCapReason
	eventHistoryGeneration := h.observabilityV8EventHistoryGeneration
	eventHistoryObservations := make(
		map[string]observabilityV8EventHistoryObservation,
		len(h.observabilityV8EventHistory),
	)
	for code, observation := range h.observabilityV8EventHistory {
		eventHistoryObservations[code] = observation
	}

	if len(h.connStats) > 0 {
		names := make([]string, 0, len(h.connStats))
		for name := range h.connStats {
			names = append(names, name)
		}
		sort.Strings(names)

		conns := make([]ConnectorHealth, 0, len(names))
		for _, name := range names {
			conns = append(conns, h.connStats[name].snapshot())
		}
		snap.Connectors = conns

		// Back-compat singular: the primary connector (or the first
		// registered when no primary was explicitly marked).
		primary := h.primaryConn
		if primary == "" {
			primary = names[0]
		}
		if s := h.connStats[primary]; s != nil {
			ch := s.snapshot()
			snap.Connector = &ch
		}
	}
	if h.interceptionReported || !h.lastAgentProxyTrafficAt.IsZero() || !h.lastAgentModelActivityAt.IsZero() {
		verified := h.interceptionVerified
		if verified && (h.interceptionVerifiedAt.IsZero() || time.Since(h.interceptionVerifiedAt) > InterceptionSelfTestFreshness) {
			verified = false
		}
		info := &InterceptionHealth{Verified: verified}
		if !h.interceptionVerifiedAt.IsZero() {
			info.LastVerifiedAt = h.interceptionVerifiedAt.UTC().Format(time.RFC3339)
		}
		if !h.lastAgentProxyTrafficAt.IsZero() {
			info.LastAgentTrafficAt = h.lastAgentProxyTrafficAt.UTC().Format(time.RFC3339)
		}
		if !h.lastAgentModelActivityAt.IsZero() {
			info.LastAgentModelActivityAt = h.lastAgentModelActivityAt.UTC().Format(time.RFC3339)
		}
		info.AgentModelCalls = h.agentModelCalls
		info.AgentModelCallsProxied = h.agentModelCallsProxied
		if !h.lastUnproxiedModelCallAt.IsZero() {
			info.LastUnproxiedModelCallAt = h.lastUnproxiedModelCallAt.UTC().Format(time.RFC3339)
		}
		if !h.lastProxiedModelCallAt.IsZero() {
			info.LastProxiedModelCallAt = h.lastProxiedModelCallAt.UTC().Format(time.RFC3339)
		}
		snap.Interception = info
	}
	if !h.openClawPluginSeenAt.IsZero() {
		snap.OpenClawPlugin = &OpenClawPluginHealth{
			LastSeenAt: h.openClawPluginSeenAt.Format(time.RFC3339),
			HookMode:   h.openClawPluginHookMode,
		}
	}
	h.mu.RUnlock()

	if source != nil {
		ctx, cancel := context.WithTimeout(context.Background(), observabilityV8HealthSnapshotTimeout)
		live, ok := readObservabilityV8HealthSnapshot(ctx, source)
		cancel()
		if ok {
			failures = h.reconcileObservabilityV8Failures(live)
			eventHistory := h.reconcileObservabilityV8EventHistory(live.Generation)
			snap.Telemetry = renderObservabilityV8Health(
				snap.Telemetry.Since, live, failures,
				retentionState, retentionFailure, retentionDays, eventHistory,
			)
		} else {
			eventHistory := snapshotObservabilityV8EventHistory(
				eventHistoryGeneration, eventHistoryObservations,
			)
			snap.Telemetry = renderObservabilityV8HealthUnavailable(
				snap.Telemetry.Since,
				retentionState, retentionFailure, retentionDays, eventHistory,
			)
		}
		if _, reported := snap.Telemetry.Details["retention_days"]; reported && retentionMaxStoreMB > 0 {
			// The size cap goes with the retention it bounds (GAP-0141).
			snap.Telemetry.Details["retention_max_store_mb"] = retentionMaxStoreMB
		}
		if retentionState == "warning" && retentionStoreCapBytes == retentionMaxStoreMB<<20 &&
			retentionStoreSizeBytes > retentionStoreCapBytes && retentionStoreCapBytes > 0 &&
			validObservabilityV8RetentionCapReason(retentionCapReason) {
			snap.Telemetry.Details["retention_cap_used_bytes"] = retentionStoreSizeBytes
			snap.Telemetry.Details["retention_cap_bytes"] = retentionStoreCapBytes
			snap.Telemetry.Details["retention_cap_reason"] = string(retentionCapReason)
		}
		snap.Telemetry.Since = h.telemetrySince(snap.Telemetry.State, snap.Telemetry.Since)
	}

	return snap
}

func (h *SidecarHealth) reconcileObservabilityV8EventHistory(
	generation uint64,
) observabilityV8EventHistorySnapshot {
	h.bindObservabilityV8EventHistoryGeneration(generation)
	h.mu.RLock()
	defer h.mu.RUnlock()
	return snapshotObservabilityV8EventHistory(
		h.observabilityV8EventHistoryGeneration, h.observabilityV8EventHistory,
	)
}

func (h *SidecarHealth) reconcileObservabilityV8Failures(
	snapshot observabilityruntime.DestinationHealthSnapshot,
) map[string]observabilityV8FailureObservation {
	active := make(map[string]struct{}, len(snapshot.Destinations))
	for _, destination := range snapshot.Destinations {
		active[destination.Name] = struct{}{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.observabilityV8ActiveGeneration = snapshot.Generation
	result := make(map[string]observabilityV8FailureObservation, len(h.observabilityV8Failures))
	for name, failure := range h.observabilityV8Failures {
		_, exists := active[name]
		if !exists || failure.generation != snapshot.Generation {
			delete(h.observabilityV8Failures, name)
			continue
		}
		result[name] = failure
	}
	return result
}

func readObservabilityV8HealthSnapshot(
	ctx context.Context,
	source observabilityV8HealthSource,
) (snapshot observabilityruntime.DestinationHealthSnapshot, ok bool) {
	if ctx == nil || source == nil {
		return observabilityruntime.DestinationHealthSnapshot{}, false
	}
	defer func() {
		if recover() != nil {
			snapshot = observabilityruntime.DestinationHealthSnapshot{}
			ok = false
		}
	}()
	snapshot, err := source.DestinationHealthSnapshot(ctx)
	return snapshot, err == nil
}

func renderObservabilityV8HealthUnavailable(
	since time.Time,
	retentionState string,
	retentionFailure string,
	retentionDays int64,
	eventHistory observabilityV8EventHistorySnapshot,
) SubsystemHealth {
	// The source error and recovered panic value may contain destination
	// endpoints, credentials, or payload fragments. Expose only one stable
	// code plus the bounded failure fields accepted by the health setters.
	details := map[string]interface{}{"snapshot_state": "unavailable"}
	if validObservabilityV8RetentionState(retentionState) {
		details["retention_state"] = retentionState
		details["retention_days"] = retentionDays
		if retentionFailure != "" && validObservabilityV8RetentionFailure(retentionFailure) {
			details["retention_failure"] = retentionFailure
		}
	}
	appendObservabilityV8EventHistoryDetails(details, eventHistory)
	return SubsystemHealth{
		State:     StateError,
		Since:     since,
		LastError: ObservabilityV8HealthSnapshotUnavailable,
		Details:   details,
	}
}

func renderObservabilityV8Health(
	since time.Time,
	snapshot observabilityruntime.DestinationHealthSnapshot,
	failures map[string]observabilityV8FailureObservation,
	retentionState string,
	retentionFailure string,
	retentionDays int64,
	eventHistory observabilityV8EventHistorySnapshot,
) SubsystemHealth {
	details := make(map[string]interface{}, 6)
	details["generation"] = snapshot.Generation
	destinations := make([]map[string]interface{}, 0, len(snapshot.Destinations))
	aggregate := StateRunning
	optionalFailures := make([]string, 0, len(snapshot.Destinations))
	for _, destination := range snapshot.Destinations {
		row := map[string]interface{}{
			"name": destination.Name, "kind": string(destination.Kind),
			"enabled": destination.Enabled, "generation": snapshot.Generation,
			"circuit_state":        string(destination.CircuitState),
			"consecutive_failures": destination.ConsecutiveFailures,
		}
		signals := make([]string, len(destination.Signals))
		for index, signal := range destination.Signals {
			signals[index] = string(signal)
		}
		row["signals"] = signals
		if destination.State != "" {
			row["state"] = string(destination.State)
		}
		if destination.Reason != "" {
			row["reason"] = destination.Reason
		}
		if !destination.CircuitOpenUntil.IsZero() {
			row["circuit_open_until"] = destination.CircuitOpenUntil.UTC().Format(time.RFC3339Nano)
		}
		if destination.LastFailureClass != "" {
			row["last_failure_class"] = string(destination.LastFailureClass)
		}
		if destination.LastFailureCode != "" {
			row["last_failure_code"] = string(destination.LastFailureCode)
		}
		if destination.Queue != nil {
			row["queue"] = renderObservabilityV8Queue(*destination.Queue, destination.Counters)
		}
		row["counters"] = renderObservabilityV8Counters(destination.Counters)
		if destination.MetricExportsScoped {
			row["counters_scope"] = "log and trace records; metric export attempts are counted only in signal_health"
		}
		queueRows := make([]map[string]interface{}, 0, len(destination.Sources))
		signalRows := make([]map[string]interface{}, 0, len(destination.Sources))
		for _, source := range destination.Sources {
			signalRow := map[string]interface{}{
				"signal": source.Signal, "state": string(source.State),
				"counters":             renderObservabilityV8Counters(source.Counters),
				"circuit_state":        string(source.CircuitState),
				"consecutive_failures": source.ConsecutiveFailures,
			}
			if source.Reason != "" {
				signalRow["reason"] = source.Reason
			}
			if !source.LastSuccess.IsZero() {
				signalRow["last_success_at"] = source.LastSuccess.UTC().Format(time.RFC3339Nano)
			}
			if !source.LastFailure.IsZero() {
				signalRow["last_failure_at"] = source.LastFailure.UTC().Format(time.RFC3339Nano)
			}
			if !source.CircuitOpenUntil.IsZero() {
				signalRow["circuit_open_until"] = source.CircuitOpenUntil.UTC().Format(time.RFC3339Nano)
			}
			if source.LastFailureClass != "" {
				signalRow["last_failure_class"] = string(source.LastFailureClass)
			}
			if source.LastFailureCode != "" {
				signalRow["last_failure_code"] = string(source.LastFailureCode)
			}
			if source.Queue != nil {
				queue := renderObservabilityV8Queue(*source.Queue, source.Counters)
				signalRow["queue"] = queue
				queueRow := renderObservabilityV8Queue(*source.Queue, source.Counters)
				queueRow["signal"] = source.Signal
				queueRow["state"] = string(source.State)
				if source.Reason != "" {
					queueRow["reason"] = source.Reason
				}
				if !source.LastSuccess.IsZero() {
					queueRow["last_success_at"] = source.LastSuccess.UTC().Format(time.RFC3339Nano)
				}
				if !source.LastFailure.IsZero() {
					queueRow["last_failure_at"] = source.LastFailure.UTC().Format(time.RFC3339Nano)
				}
				queueRow["circuit_state"] = string(source.CircuitState)
				queueRow["consecutive_failures"] = source.ConsecutiveFailures
				if !source.CircuitOpenUntil.IsZero() {
					queueRow["circuit_open_until"] = source.CircuitOpenUntil.UTC().Format(time.RFC3339Nano)
				}
				if source.LastFailureClass != "" {
					queueRow["last_failure_class"] = string(source.LastFailureClass)
				}
				if source.LastFailureCode != "" {
					queueRow["last_failure_code"] = string(source.LastFailureCode)
				}
				queueRows = append(queueRows, queueRow)
			}
			signalRows = append(signalRows, signalRow)
		}
		if len(signalRows) > 0 {
			row["signal_health"] = signalRows
		}
		if len(queueRows) > 0 {
			row["queues"] = queueRows
		}
		lastFailure := destination.LastFailure
		activeFailureCode := string(destination.LastFailureCode)
		destinationDegraded := destination.Enabled && (destination.State == delivery.HealthDegraded ||
			destination.State == delivery.HealthFailing || destination.State == delivery.HealthStopped)
		if observed, ok := failures[destination.Name]; ok &&
			observed.generation == snapshot.Generation &&
			!destination.LastSuccess.After(observed.occurredAt) {
			row["failure"] = observed.code
			activeFailureCode = observed.code
			destinationDegraded = true
			if observed.occurredAt.After(lastFailure) {
				lastFailure = observed.occurredAt
			}
		}
		if !destination.LastSuccess.IsZero() {
			row["last_success_at"] = destination.LastSuccess.UTC().Format(time.RFC3339Nano)
		}
		if !lastFailure.IsZero() {
			row["last_failure_at"] = lastFailure.UTC().Format(time.RFC3339Nano)
		}
		if destinationDegraded {
			if destination.Kind == config.ObservabilityV8DestinationLocalSQLite {
				aggregate = StateError
			} else {
				optionalFailures = append(optionalFailures, observabilityV8OptionalFailureSummary(
					destination.Name, destination.State, destination.Reason, activeFailureCode,
				))
			}
		}
		destinations = append(destinations, row)
	}
	details["destination_count"] = len(destinations)
	details["destinations"] = destinations
	sort.Strings(optionalFailures)
	details["optional_destination_state"] = "healthy"
	details["optional_destination_failure_count"] = len(optionalFailures)
	if len(optionalFailures) > 0 {
		details["optional_destination_state"] = "degraded"
		details["optional_destination_failure_summary"] = boundedObservabilityV8FailureSummary(optionalFailures)
	}
	if validObservabilityV8RetentionState(retentionState) {
		details["retention_state"] = retentionState
		details["retention_days"] = retentionDays
		if retentionFailure != "" && validObservabilityV8RetentionFailure(retentionFailure) {
			details["retention_failure"] = retentionFailure
		}
		if retentionState == "degraded" {
			aggregate = StateError
		}
	}
	if eventHistory.activeCode != "" {
		aggregate = StateError
	}
	// While the loss journal cannot be written, records missing from the
	// local history are counted in memory only and a restart would lose
	// that count (GAP-1129).
	if journal := snapshot.LocalWriteLossJournal; journal.State == observabilityruntime.LocalWriteLossJournalFailing {
		details["local_write_loss_journal"] = journal.State
		details["local_write_loss_journal_failed_writes"] = journal.FailedWrites
		aggregate = StateError
	}
	appendObservabilityV8EventHistoryDetails(details, eventHistory)
	return SubsystemHealth{State: aggregate, Since: since, Details: details}
}

const (
	observabilityV8MaxFailureSummaryItems = 8
	observabilityV8MaxFailureSummaryBytes = 512
)

func observabilityV8OptionalFailureSummary(
	destination string,
	state delivery.HealthState,
	reason string,
	code string,
) string {
	if code == "" {
		code = reason
	}
	if code == "" {
		code = string(delivery.FailureCodeUnspecified)
	}
	return destination + ":" + string(state) + ":" + code
}

func boundedObservabilityV8FailureSummary(failures []string) string {
	if len(failures) == 0 {
		return ""
	}
	limit := len(failures)
	if limit > observabilityV8MaxFailureSummaryItems {
		limit = observabilityV8MaxFailureSummaryItems
	}
	var summary strings.Builder
	for index := 0; index < limit; index++ {
		separator := ""
		if summary.Len() > 0 {
			separator = ","
		}
		remaining := observabilityV8MaxFailureSummaryBytes - summary.Len() - len(separator)
		if remaining <= 0 {
			break
		}
		value := failures[index]
		if len(value) > remaining {
			value = value[:remaining]
		}
		summary.WriteString(separator)
		summary.WriteString(value)
		if len(value) == remaining {
			break
		}
	}
	return summary.String()
}

func appendObservabilityV8EventHistoryDetails(
	details map[string]interface{},
	eventHistory observabilityV8EventHistorySnapshot,
) {
	if eventHistory.activeCode != "" && validObservabilityV8EventHistoryFailure(eventHistory.activeCode) {
		details["event_history_failure"] = eventHistory.activeCode
	}
	if eventHistory.lastFailureClass != "" {
		details["event_history_last_sqlite_class"] = eventHistory.lastFailureClass
		if eventHistory.lastFailurePrimary != 0 {
			details["event_history_last_sqlite_primary_code"] = eventHistory.lastFailurePrimary
		}
		if !eventHistory.lastFailureAt.IsZero() {
			details["event_history_last_failure_at"] = eventHistory.lastFailureAt.UTC().Format(time.RFC3339Nano)
		}
	}
}

func renderObservabilityV8Queue(
	queue delivery.QueueSnapshot,
	counters delivery.Counters,
) map[string]interface{} {
	return map[string]interface{}{
		"items": queue.Items, "bytes": queue.Bytes,
		"in_flight_items": queue.InFlightItems, "in_flight_bytes": queue.InFlightBytes,
		"max_items": queue.MaxItems, "max_bytes": queue.MaxBytes,
		"dropped":  counters.Dropped,
		"counters": renderObservabilityV8Counters(counters),
	}
}

func renderObservabilityV8Counters(counters delivery.Counters) map[string]interface{} {
	return map[string]interface{}{
		"accepted": counters.Accepted, "delivered": counters.Delivered,
		"retried": counters.Retried, "dropped": counters.Dropped,
		"rejected": counters.Rejected,
	}
}
