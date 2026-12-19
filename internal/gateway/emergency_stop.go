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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/policy"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

const (
	emergencyStopAPIPath                 = "/api/v1/emergency-stop"
	emergencyStopAdminReloadPath         = "/api/v1/admin/emergency-stop/reload"
	managedEmergencyStopEnforcementPath  = "/api/v1/managed/emergency-stop-enforcement"
	emergencyStopV8Producer              = "gateway.emergency_stop"
	emergencyStopActiveGaugeInterval     = 60 * time.Second
	emergencyStopCoalesceWindow          = time.Minute
	emergencyStopCoalesceMaxEntries      = 512
	emergencyStopEnforcementBodyMaxBytes = 4096
)

// EmergencyStopEnforcementReport is the zero-PII payload posted by Z1
// hook-guardian (Unix peer UID 0 / Windows admin token) to record process or
// kernel enforcement summaries in audit.db and Telemetry v8.
type EmergencyStopEnforcementReport struct {
	Epoch        uint64   `json:"epoch"`
	DirectiveID  string   `json:"directive_id,omitempty"`
	Mode         string   `json:"mode"`
	Layer        string   `json:"layer"`
	Connector    string   `json:"connector,omitempty"`
	Outcome      string   `json:"outcome"`
	Count        int64    `json:"count"`
	Summary      string   `json:"summary,omitempty"`
	DirectiveIDs []string `json:"directive_ids,omitempty"`
}

// EmergencyStopRuntime holds the live lock-free Emergency Stop snapshot for
// the gateway (API, hooks, inspect, proxy, ACP, sandbox). It is intentionally
// decoupled from config Generation so config reloads and policy bundle updates
// never clear an active emergency stop, and when disengaged snap is nil (zero
// allocations, zero background goroutines).
type EmergencyStopRuntime struct {
	snap atomic.Pointer[emergencystop.Snapshot]

	mu                 sync.Mutex
	store              emergencystop.Store
	logger             *audit.Logger
	health             *SidecarHealth
	emitter            func() sidecarRuntimeEmitter
	cfgSource          func() *config.Config
	now                func() time.Time
	onChange           []func(*emergencystop.Snapshot)
	lastImportedEpoch  uint64
	cursorLoaded       bool
	lastLoadStatus     emergencystop.LoadStatus
	lastInvalidAlerted bool
	activeGaugeCancel  context.CancelFunc
	baseCtx            context.Context
	coalescer          *emergencyStopAuditCoalescer
}

// NewEmergencyStopRuntime creates an EmergencyStopRuntime backed by store.
func NewEmergencyStopRuntime(
	store emergencystop.Store,
	logger *audit.Logger,
	health *SidecarHealth,
	cfgSource func() *config.Config,
	emitter func() sidecarRuntimeEmitter,
) *EmergencyStopRuntime {
	rt := &EmergencyStopRuntime{
		store:     store,
		logger:    logger,
		health:    health,
		cfgSource: cfgSource,
		emitter:   emitter,
		now:       time.Now,
		baseCtx:   context.Background(),
	}
	rt.coalescer = newEmergencyStopAuditCoalescer(rt.now)
	return rt
}

// EmergencyStopStoreForConfig builds the FileStore matching cfg's deployment mode.
// Returns nil on Secure Client (excluded in M1-M4).
func EmergencyStopStoreForConfig(cfg *config.Config) emergencystop.Store {
	if cfg == nil || cfg.SecureClientIntegration() {
		return nil
	}
	if cfg.StandaloneEnterprise() {
		layout, err := standaloneLayoutForRuntime()
		if err != nil {
			return nil
		}
		return emergencystop.NewFileStore(emergencystop.FileStoreOptions{
			Layout: emergencystop.ManagedLayout(
				layout.EmergencyStopDir,
				layout.EmergencyStopLockPath,
				layout.EmergencyStopLatchPath,
				layout.EmergencyStopContainedPath,
				layout.GuardianAuthDir,
			),
			TrustCheck: managed.ValidateTrustedFilePath,
		})
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		dataDir = config.DefaultDataPath()
	}
	return emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout: emergencystop.OSSLayout(dataDir),
	})
}

// SetBaseContext binds the sidecar lifetime context for the engaged-only active
// gauge loop. No goroutine is started while disengaged.
func (r *EmergencyStopRuntime) SetBaseContext(ctx context.Context) {
	if r == nil || ctx == nil {
		return
	}
	r.mu.Lock()
	r.baseCtx = ctx
	r.mu.Unlock()
}

// OnChange registers a callback invoked after every Reload (used by M2 sandbox
// generation bump and M3 OSS process sweep).
func (r *EmergencyStopRuntime) OnChange(fn func(*emergencystop.Snapshot)) {
	if r == nil || fn == nil {
		return
	}
	r.mu.Lock()
	r.onChange = append(r.onChange, fn)
	r.mu.Unlock()
}

// Snapshot returns the current immutable snapshot (nil when disengaged).
func (r *EmergencyStopRuntime) Snapshot() *emergencystop.Snapshot {
	if r == nil {
		return nil
	}
	return r.snap.Load()
}

// Store returns the underlying store.
func (r *EmergencyStopRuntime) Store() emergencystop.Store {
	if r == nil {
		return nil
	}
	return r.store
}

// Epoch returns the active snapshot's monotonic epoch, or 0 when disengaged.
func (r *EmergencyStopRuntime) Epoch() uint64 {
	if r == nil {
		return 0
	}
	s := r.snap.Load()
	if s == nil {
		return 0
	}
	return s.Epoch
}

// Evaluate checks req against the live atomic snapshot. Zero allocations when
// disengaged (snap == nil).
func (r *EmergencyStopRuntime) Evaluate(req emergencystop.RequestContext) emergencystop.Decision {
	if r == nil {
		return emergencystop.Decision{}
	}
	s := r.snap.Load()
	if s == nil {
		return emergencystop.Decision{}
	}
	return s.Evaluate(req, r.now())
}

// Reload loads state.json + latch from disk, publishes the new snapshot
// atomically, imports any missed history entries into audit.db/v8, updates
// /health, and manages the engaged-only active gauge ticker.
func (r *EmergencyStopRuntime) Reload(ctx context.Context, reason string) emergencystop.LoadStatus {
	if r == nil || r.store == nil {
		return emergencystop.LoadStatus{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// One reload at a time: the load, the publish and the history import
	// run under r.mu, so two concurrent reloads (fsnotify and an HTTP poke)
	// can never publish an older load over a newer one.
	r.mu.Lock()
	now := r.now().UTC()
	snap, status := emergencystop.LoadSnapshot(r.store, now)
	r.snap.Store(snap)
	r.lastLoadStatus = status
	r.updateHealthLocked(snap, status, now)
	r.syncActiveGaugeLocked(snap, now)
	r.emitLayerStatesLocked(ctx, snap, status, now)
	r.importMissedHistoryLocked(ctx, status)
	if status.Invalid && !r.lastInvalidAlerted {
		r.lastInvalidAlerted = true
		r.recordStateChangedLocked(ctx, audit.ActionEmergencyStopInvalid, "invalid", "state-invalid", nil, status.StateEpoch, emergencystop.ModeDeny, 0, status.InvalidReason, "HIGH", observability.OutcomeFailed)
		if r.emitter != nil {
			if emitter := r.emitter(); emitter != nil {
				if mr, ok := emitter.(hookLifecycleMetricV8Runtime); ok {
					recordGatewayErrorV8(ctx, mr, string(gatewaylog.SubsystemEmergencyStop), string(gatewaylog.ErrCodeEmergencyStopStateInvalid))
				}
			}
		}
	} else if !status.Invalid {
		r.lastInvalidAlerted = false
	}
	callbacks := append([]func(*emergencystop.Snapshot){}, r.onChange...)
	r.mu.Unlock()

	if snap != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] reload (%s): engaged epoch=%d active=%d invalid=%v\n",
			reason, snap.Epoch, status.ActiveCount, snap.Invalid)
	}
	// Callbacks run outside r.mu with the snapshot published now, which a
	// later concurrent reload may already have replaced: the last callback
	// always sees the newest snapshot.
	current := r.snap.Load()
	for _, fn := range callbacks {
		fn(current)
	}
	return status
}

// Stop cancels any engaged-only active gauge goroutine cleanly on shutdown.
func (r *EmergencyStopRuntime) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.activeGaugeCancel != nil {
		r.activeGaugeCancel()
		r.activeGaugeCancel = nil
	}
	r.mu.Unlock()
}

func (r *EmergencyStopRuntime) updateHealthLocked(snap *emergencystop.Snapshot, status emergencystop.LoadStatus, now time.Time) {
	if r.health == nil {
		return
	}
	if status.Invalid {
		r.health.SetEmergencyStop(StateError, status.InvalidReason, map[string]interface{}{
			"active":         true,
			"invalid":        true,
			"invalid_reason": status.InvalidReason,
			"epoch":          status.StateEpoch,
			"error_code":     string(gatewaylog.ErrCodeEmergencyStopStateInvalid),
		})
		return
	}
	active := snap != nil && snap.HasActiveAt(now)
	strictest, _ := snap.StrictestMode(now)
	details := map[string]interface{}{
		"active":       active,
		"epoch":        status.StateEpoch,
		"active_count": status.ActiveCount,
	}
	if strictest != "" {
		details["mode"] = string(strictest)
	}
	r.health.SetEmergencyStop(StateRunning, "", details)
}

// syncActiveGaugeLocked runs the 60s active gauge loop ONLY while engaged.
// When disengaged, it emits one final 0 and exits immediately so idle cost is 0 goroutines.
func (r *EmergencyStopRuntime) syncActiveGaugeLocked(snap *emergencystop.Snapshot, now time.Time) {
	engaged := snap != nil && snap.HasActiveAt(now)
	if !engaged {
		if r.activeGaugeCancel != nil {
			r.activeGaugeCancel()
			r.activeGaugeCancel = nil
			r.emitActiveGaugeV8(context.Background(), 0)
		}
		return
	}
	r.emitActiveGaugeV8(context.Background(), 1)
	if r.activeGaugeCancel != nil {
		return
	}
	base := r.baseCtx
	if base == nil {
		base = context.Background()
	}
	loopCtx, cancel := context.WithCancel(base)
	r.activeGaugeCancel = cancel
	go func() {
		ticker := time.NewTicker(emergencyStopActiveGaugeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				cur := r.snap.Load()
				if cur == nil || !cur.HasActiveAt(r.now()) {
					r.mu.Lock()
					latest := r.snap.Load()
					if latest == nil || !latest.HasActiveAt(r.now()) {
						if r.activeGaugeCancel != nil {
							r.activeGaugeCancel()
							r.activeGaugeCancel = nil
						}
						r.mu.Unlock()
						r.emitActiveGaugeV8(loopCtx, 0)
						return
					}
					cur = latest
					r.mu.Unlock()
				}
				r.emitActiveGaugeV8(loopCtx, 1)
				r.mu.Lock()
				r.emitLayerStatesLocked(loopCtx, cur, r.lastLoadStatus, r.now())
				r.mu.Unlock()
			}
		}
	}()
}

// importMissedHistoryLocked imports lifecycle rows written to history/ by Z0
// CLI while the gateway was down, advancing lastImportedEpoch monotonically.
// The cursor persists in the gateway's data directory
// (emergencyStopHistoryCursorFile), so a restarted gateway never imports an
// engage or release into audit.db and the SIEM a second time.
func (r *EmergencyStopRuntime) importMissedHistoryLocked(ctx context.Context, status emergencystop.LoadStatus) {
	if !r.cursorLoaded {
		r.cursorLoaded = true
		r.lastImportedEpoch = r.loadHistoryCursorLocked(status)
	}
	entries, err := r.store.ReadHistoryAfter(r.lastImportedEpoch)
	if err != nil || len(entries) == 0 {
		return
	}
	before := r.lastImportedEpoch
	defer func() {
		if r.lastImportedEpoch != before {
			r.saveHistoryCursorLocked()
		}
	}()
	for _, h := range entries {
		action := audit.ActionEmergencyStopEngage
		actionToken := "engage"
		severity := "HIGH"
		if h.Directive.Action == emergencystop.ActionRelease {
			action = audit.ActionEmergencyStopRelease
			actionToken = "release"
			severity = "INFO"
		}
		reason := h.Directive.Reason
		if reason == "" && h.ResetStore {
			reason = "store reset"
		}
		r.recordStateChangedLocked(
			ctx, action, actionToken, h.Directive.ID, h.ReleasedIDs,
			h.Epoch, h.Directive.Mode, len(h.ReleasedIDs),
			reason, severity, observability.OutcomeApplied,
		)
		if h.Epoch > r.lastImportedEpoch {
			r.lastImportedEpoch = h.Epoch
		}
	}
}

// emergencyStopHistoryCursorFile records, in the gateway's data directory,
// the highest history epoch imported into audit.db.
const emergencyStopHistoryCursorFile = "emergency-stop-history-cursor"

// historyCursorPathLocked is the cursor file, "" without a data directory
// (the cursor then lives in memory only, as before).
func (r *EmergencyStopRuntime) historyCursorPathLocked() string {
	if r.cfgSource == nil {
		return ""
	}
	cfg := r.cfgSource()
	if cfg == nil {
		return ""
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, emergencyStopHistoryCursorFile)
}

// loadHistoryCursorLocked reads the persisted cursor. A cursor ahead of
// every epoch the store knows (state.json and history/) belongs to a store
// that was wiped and started over, so the import starts from 0 again.
func (r *EmergencyStopRuntime) loadHistoryCursorLocked(status emergencystop.LoadStatus) uint64 {
	path := r.historyCursorPathLocked()
	if path == "" {
		return 0
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64 {
		return 0
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	cursor, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	known := status.StateEpoch
	if status.LatchEpoch > known {
		known = status.LatchEpoch
	}
	if entries, herr := r.store.ReadHistoryAfter(0); herr == nil {
		for _, h := range entries {
			if h.Epoch > known {
				known = h.Epoch
			}
		}
	}
	if cursor > known {
		return 0
	}
	return cursor
}

// saveHistoryCursorLocked persists lastImportedEpoch (best effort: a
// failure only risks one re-import after a restart).
func (r *EmergencyStopRuntime) saveHistoryCursorLocked() {
	path := r.historyCursorPathLocked()
	if path == "" {
		return
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+emergencyStopHistoryCursorFile+"-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	_, werr := tmp.WriteString(strconv.FormatUint(r.lastImportedEpoch, 10) + "\n")
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmpName, path) != nil {
		_ = os.Remove(tmpName)
	}
}

func (r *EmergencyStopRuntime) recordStateChangedLocked(
	ctx context.Context,
	auditAction audit.Action,
	actionToken string,
	directiveID string,
	directiveIDs []string,
	epoch uint64,
	mode emergencystop.Mode,
	count int,
	reason string,
	severity string,
	outcome observability.Outcome,
) {
	if r.logger != nil {
		details := fmt.Sprintf("action=%s epoch=%d directive_id=%s mode=%s count=%d reason=%s",
			actionToken, epoch, directiveID, mode, count, strconv.Quote(truncate(reason, 200)))
		_ = r.logger.LogActionSeverityConnector(string(auditAction), "emergency-stop", details, severity, "")
	}
	r.emitStateChangedV8(ctx, actionToken, directiveID, directiveIDs, epoch, mode, int64(count), reason, severity, outcome)
}

func (r *EmergencyStopRuntime) emitActiveGaugeV8(ctx context.Context, val int64) {
	if r.emitter == nil {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	metricRuntime, ok := emitter.(otlpGeneratedMetricRuntime)
	if !ok {
		return
	}
	_ = recordEmergencyStopMetricV8(ctx, metricRuntime, observability.TelemetryInstrumentDefenseClawEmergencyStopActive, func(b *observability.FamilyBuilder, env observability.FamilyEnvelopeInput) (observability.Record, error) {
		return b.BuildMetricDefenseClawEmergencyStopActive(observability.MetricDefenseClawEmergencyStopActiveInput{
			Envelope: env,
			Value:    val,
		})
	})
}

// emergencyStopLayerStateValues are the defenseclaw.emergency_stop.layer_state
// values (schemas/telemetry/v8/security.yaml). Each layer the gateway reports
// gets one point per value, 1 for its state and 0 for the others, so a state
// the layer left reads 0 at once instead of staying at its last 1.
var emergencyStopLayerStateValues = []string{"active", "idle", "degraded", "unavailable", "disabled"}

// emergencyStopLayerStatePoint is one defenseclaw.emergency_stop.layer.state point.
type emergencyStopLayerStatePoint struct {
	layer, state string
	value        int64
}

// emergencyStopLayerStates is what the gateway knows of each Emergency Stop
// layer: its own gates (hook, proxy, ACP, inspect, evaluate) and the
// per-user sandbox layer are active while a stop (or the fail-closed invalid
// state) holds and idle otherwise, the sandbox layer disabled when
// emergency_stop.layers.sandbox is off; the outage latch (hook_outage) is
// degraded while a stop holds but the latch is missing or behind state.json
// (LoadStatus.NeedsLatchRepair). The process, kernel and egress layers are
// the sensor helper's and the guardian's: the gateway reports only whether
// the configuration disabled them.
func emergencyStopLayerStates(cfg *config.Config, snap *emergencystop.Snapshot, status emergencystop.LoadStatus, now time.Time) []emergencyStopLayerStatePoint {
	base := "idle"
	if snap != nil && snap.HasActiveAt(now) {
		base = "active"
	}
	var out []emergencyStopLayerStatePoint
	oneHot := func(layer, current string) {
		for _, st := range emergencyStopLayerStateValues {
			var v int64
			if st == current {
				v = 1
			}
			out = append(out, emergencyStopLayerStatePoint{layer: layer, state: st, value: v})
		}
	}
	for _, layer := range []string{
		emergencystop.LayerHook, emergencystop.LayerProxy, emergencystop.LayerACP,
		emergencystop.LayerInspect, emergencystop.LayerEvaluate,
	} {
		oneHot(layer, base)
	}
	outage := base
	if base == "active" && !status.Invalid && status.NeedsLatchRepair {
		outage = "degraded"
	}
	oneHot(emergencystop.LayerHookOutage, outage)
	sandbox := base
	if cfg != nil && cfg.EmergencyStop.EffectiveSandboxLayer() == config.EmergencyStopLayerOff {
		sandbox = "disabled"
	}
	oneHot(emergencystop.LayerSandbox, sandbox)
	if cfg != nil {
		for _, l := range []struct{ layer, mode string }{
			{emergencystop.LayerProcess, cfg.EmergencyStop.EffectiveProcessLayer()},
			{emergencystop.LayerKernel, cfg.EmergencyStop.EffectiveKernelLayer()},
			{emergencystop.LayerEgress, cfg.EmergencyStop.EffectiveEgressLayer()},
		} {
			var v int64
			if l.mode == config.EmergencyStopLayerOff {
				v = 1
			}
			out = append(out, emergencyStopLayerStatePoint{layer: l.layer, state: "disabled", value: v})
		}
	}
	return out
}

// emitLayerStatesLocked records defenseclaw.emergency_stop.layer.state for
// every layer the gateway reports (emergencyStopLayerStates): on each
// reload, and every minute with the active gauge while a stop holds, so the
// layer-degraded alert and the dashboard's layer panel read live values and
// a configuration change shows within a minute.
func (r *EmergencyStopRuntime) emitLayerStatesLocked(ctx context.Context, snap *emergencystop.Snapshot, status emergencystop.LoadStatus, now time.Time) {
	if r.emitter == nil {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	metricRuntime, ok := emitter.(otlpGeneratedMetricRuntime)
	if !ok {
		return
	}
	var cfg *config.Config
	if r.cfgSource != nil {
		cfg = r.cfgSource()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, p := range emergencyStopLayerStates(cfg, snap, status, now) {
		_ = recordEmergencyStopMetricV8(ctx, metricRuntime, observability.TelemetryInstrumentDefenseClawEmergencyStopLayerState, func(b *observability.FamilyBuilder, env observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawEmergencyStopLayerState(observability.MetricDefenseClawEmergencyStopLayerStateInput{
				Envelope:                           env,
				Value:                              p.value,
				DefenseClawEmergencyStopLayer:      p.layer,
				DefenseClawEmergencyStopLayerState: p.state,
			})
		})
	}
}

func (r *EmergencyStopRuntime) emitEnforcementMetricV8(ctx context.Context, layer, connectorName string, mode emergencystop.Mode, outcome string, delta int64) {
	if r == nil || r.emitter == nil || delta <= 0 {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	metricRuntime, ok := emitter.(otlpGeneratedMetricRuntime)
	if !ok {
		return
	}
	if mode == "" {
		mode = emergencystop.ModeDeny
	}
	connOpt := observability.Absent[string]()
	if strings.TrimSpace(connectorName) != "" {
		connOpt = observability.Present(strings.ToLower(strings.TrimSpace(connectorName)))
	}
	_ = recordEmergencyStopMetricV8(ctx, metricRuntime, observability.TelemetryInstrumentDefenseClawEmergencyStopEnforcements, func(b *observability.FamilyBuilder, env observability.FamilyEnvelopeInput) (observability.Record, error) {
		return b.BuildMetricDefenseClawEmergencyStopEnforcements(observability.MetricDefenseClawEmergencyStopEnforcementsInput{
			Envelope:                      env,
			Value:                         delta,
			DefenseClawEmergencyStopLayer: layer,
			DefenseClawConnectorSource:    connOpt,
			DefenseClawEmergencyStopMode:  string(mode),
			DefenseClawOutcome:            outcome,
		})
	})
}

func (r *EmergencyStopRuntime) emitStateChangedV8(
	ctx context.Context,
	actionToken, directiveID string,
	directiveIDs []string,
	epoch uint64,
	mode emergencystop.Mode,
	count int64,
	reason, severity string,
	outcome observability.Outcome,
) {
	if r == nil || r.emitter == nil {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerAuditAction,
		observability.ProducerKey("emergency-stop-"+actionToken),
		observability.ClassificationContext{
			Bucket:      observability.BucketComplianceActivity,
			EventName:   observability.EventName(observability.TelemetryEventEmergencyStopStateChanged),
			RawSeverity: severity,
		},
		emergencyStopV8Producer,
		"",
		observability.ProducerKey("emergency_stop"),
	)
	if err != nil {
		return
	}
	_, _ = emitter.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		env := emergencyStopEmitEnvelope(ctx, snapshot, actionToken)
		sev := observability.SeverityInfo
		lvl := observability.LogLevelInfo
		if strings.EqualFold(severity, "HIGH") || strings.EqualFold(severity, "CRITICAL") {
			sev = observability.SeverityHigh
			lvl = observability.LogLevelError
		}
		dirOpt := observability.Absent[string]()
		if directiveID != "" {
			dirOpt = observability.Present(directiveID)
		}
		idsOpt := observability.Absent[[]string]()
		if len(directiveIDs) > 0 {
			if len(directiveIDs) > emergencystop.MaxCorrelationDirectiveIDs {
				directiveIDs = directiveIDs[:emergencystop.MaxCorrelationDirectiveIDs]
			}
			idsOpt = observability.Present(directiveIDs)
		}
		modeOpt := observability.Absent[string]()
		if mode != "" {
			modeOpt = observability.Present(string(mode))
		}
		reasonOpt := observability.Absent[string]()
		if reason != "" {
			reasonOpt = observability.Present(truncate(reason, 256))
		}
		return builder.BuildLogEmergencyStopStateChanged(observability.LogEmergencyStopStateChangedInput{
			Envelope:                             env,
			Severity:                             observability.Present(sev),
			LogLevel:                             observability.Present(lvl),
			Outcome:                              outcome,
			DefenseClawAdminOperation:            "emergency-stop-" + actionToken,
			DefenseClawAdminReason:               reasonOpt,
			DefenseClawEmergencyStopAction:       actionToken,
			DefenseClawEmergencyStopDirectiveID:  dirOpt,
			DefenseClawEmergencyStopDirectiveIds: idsOpt,
			DefenseClawEmergencyStopEpoch:        int64(epoch),
			DefenseClawEmergencyStopMode:         modeOpt,
			DefenseClawEmergencyStopCount:        observability.Present(count),
			MandatoryControlPlaneMutation:        true,
		})
	})
}

func (r *EmergencyStopRuntime) emitEnforcementSummaryV8(ctx context.Context, rep EmergencyStopEnforcementReport) {
	if r == nil || r.emitter == nil {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerAuditAction,
		observability.ProducerKey(string(audit.ActionEmergencyStopEnforced)),
		observability.ClassificationContext{
			Bucket:      observability.BucketEnforcementAction,
			EventName:   observability.EventName(observability.TelemetryEventEmergencyStopEnforcementSummary),
			RawSeverity: "HIGH",
		},
		emergencyStopV8Producer,
		rep.Connector,
		observability.ProducerKey("emergency_stop"),
	)
	if err != nil {
		return
	}
	_, _ = emitter.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		env := emergencyStopEmitEnvelope(ctx, snapshot, rep.Layer)
		outcome := observability.OutcomeApplied
		switch rep.Outcome {
		case "blocked":
			outcome = observability.OutcomeBlocked
		case "failed":
			outcome = observability.OutcomeFailed
		case "completed":
			outcome = observability.OutcomeCompleted
		}
		dirOpt := observability.Absent[string]()
		if rep.DirectiveID != "" {
			dirOpt = observability.Present(rep.DirectiveID)
		}
		idsOpt := observability.Absent[[]string]()
		if len(rep.DirectiveIDs) > 0 {
			ids := rep.DirectiveIDs
			if len(ids) > emergencystop.MaxCorrelationDirectiveIDs {
				ids = ids[:emergencystop.MaxCorrelationDirectiveIDs]
			}
			idsOpt = observability.Present(ids)
		}
		connOpt := observability.Absent[string]()
		if rep.Connector != "" {
			connOpt = observability.Present(rep.Connector)
		}
		mode := rep.Mode
		if mode == "" {
			mode = string(emergencystop.ModeDeny)
		}
		return builder.BuildLogEmergencyStopEnforcementSummary(observability.LogEmergencyStopEnforcementSummaryInput{
			Envelope:                              env,
			Severity:                              observability.Present(observability.SeverityHigh),
			LogLevel:                              observability.Present(observability.LogLevelWarn),
			Outcome:                               outcome,
			DefenseClawEnforcementID:              fmt.Sprintf("es-%d-%s", rep.Epoch, rep.Layer),
			DefenseClawEnforcementEffectiveAction: "block",
			DefenseClawEmergencyStopDirectiveID:   dirOpt,
			DefenseClawEmergencyStopDirectiveIds:  idsOpt,
			DefenseClawEmergencyStopEpoch:         int64(rep.Epoch),
			DefenseClawEmergencyStopMode:          mode,
			DefenseClawEmergencyStopLayer:         rep.Layer,
			DefenseClawEmergencyStopCount:         observability.Present(rep.Count),
			DefenseClawConnectorSource:            connOpt,
			MandatoryEnforcedOutcome:              true,
		})
	})
}

func recordEmergencyStopMetricV8(
	ctx context.Context,
	metricRuntime otlpGeneratedMetricRuntime,
	instrument string,
	build func(*observability.FamilyBuilder, observability.FamilyEnvelopeInput) (observability.Record, error),
) error {
	if metricRuntime == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := metricRuntime.RecordGeneratedMetric(ctx, observability.EventName(instrument), func(snapshot observabilityruntime.EmitContext) (observability.Record, error) {
		if snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		return build(builder, emergencyStopEmitEnvelope(ctx, snapshot, "metrics"))
	})
	return err
}

func emergencyStopEmitEnvelope(ctx context.Context, snapshot observabilityruntime.EmitContext, phase string) observability.FamilyEnvelopeInput {
	return observability.FamilyEnvelopeInput{
		Source: observability.SourceGateway,
		Action: "emergency_stop",
		Phase:  phase,
		Correlation: observability.Correlation{
			RunID:             gatewaylog.ProcessRunID(),
			RequestID:         RequestIDFromContext(ctx),
			SidecarInstanceID: gatewaylog.SidecarInstanceID(),
		},
		Provenance: observability.FamilyProvenanceInput{
			Producer:         emergencyStopV8Producer,
			BinaryVersion:    version.Current().BinaryVersion,
			ConfigGeneration: int64(snapshot.Generation()),
			ConfigDigest:     snapshot.Digest(),
		},
	}
}

// --- Retry-storm audit coalescer (512 entries, 1 min window) ---

type emergencyStopCoalesceKey struct {
	layer, connector, directiveID, subject string
}

type emergencyStopCoalesceEntry struct {
	windowStart time.Time
	suppressed  int64
}

type emergencyStopAuditCoalescer struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[emergencyStopCoalesceKey]*emergencyStopCoalesceEntry
}

func newEmergencyStopAuditCoalescer(now func() time.Time) *emergencyStopAuditCoalescer {
	if now == nil {
		now = time.Now
	}
	return &emergencyStopAuditCoalescer{
		now:     now,
		entries: make(map[emergencyStopCoalesceKey]*emergencyStopCoalesceEntry),
	}
}

// allow reports whether an immediate audit row should be persisted now, plus
// any suppressed count flushed from an expired window.
func (c *emergencyStopAuditCoalescer) allow(key emergencyStopCoalesceKey) (emitNow bool, flushedSuppressed int64) {
	if c == nil {
		return true, 0
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		if now.Sub(e.windowStart) < emergencyStopCoalesceWindow {
			e.suppressed++
			return false, 0
		}
		flushedSuppressed = e.suppressed
		e.windowStart = now
		e.suppressed = 0
		return true, flushedSuppressed
	}
	if len(c.entries) >= emergencyStopCoalesceMaxEntries {
		for k, v := range c.entries {
			if now.Sub(v.windowStart) >= emergencyStopCoalesceWindow {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= emergencyStopCoalesceMaxEntries {
			// Still at cap: suppress rather than blow up memory/WAL.
			return false, 0
		}
	}
	c.entries[key] = &emergencyStopCoalesceEntry{windowStart: now}
	return true, 0
}

// --- RequestContext extraction (verified identity, never claimed headers) ---

func buildEmergencyStopRequestContext(
	ctx context.Context,
	surface, connectorName string,
	tools, mcpServers, skills []string,
	sessionID, sandboxID string,
	toolCallUnparsed bool,
) emergencystop.RequestContext {
	req := emergencystop.RequestContext{
		Surface:          surface,
		Connector:        connectorName,
		SessionID:        sessionID,
		SandboxID:        sandboxID,
		Tools:            tools,
		MCPServers:       mcpServers,
		Skills:           skills,
		ToolCallUnparsed: toolCallUnparsed,
	}
	if ctx == nil {
		// No verified subject: user- and group-scoped stops fail closed.
		req.UnverifiedUser, req.GroupsUnresolved = true, true
		return req
	}
	if ctx.Value(unverifiedProxyCallerKey{}) == true {
		req.UnverifiedUser = true
	}
	subject, _ := profileRequestSubject(ctx)
	if subject == nil {
		// A request no verified subject vouches for (an OSS sandbox hook, a
		// caller the profile layer did not resolve) cannot prove it is not
		// the stopped user or group: user- and group-scoped stops match it
		// (fail closed), never let it through.
		req.UnverifiedUser, req.GroupsUnresolved = true, true
	} else {
		switch strings.ToLower(strings.TrimSpace(subject.IDKind)) {
		case "uid", "posix_uid":
			if parsed, err := strconv.ParseUint(strings.TrimSpace(subject.UserID), 10, 32); err == nil {
				u := uint32(parsed)
				req.UID = &u
			}
		case "sid", "windows_sid":
			req.SID = strings.TrimSpace(subject.UserID)
		}
		switch {
		case strings.TrimSpace(subject.UserName) != "":
			req.Username = strings.TrimSpace(subject.UserName)
		case strings.TrimSpace(subject.Principal) != "":
			req.Username = strings.TrimSpace(subject.Principal)
		case strings.TrimSpace(subject.UPN) != "":
			req.Username = strings.TrimSpace(subject.UPN)
		}
		req.Groups = subject.Groups
		req.GroupsUnresolved = subject.GroupsUnknown || subject.LookupFailed || len(subject.unconfirmedGroups) > 0
	}
	if resolved := resolvedGuardrailProfileFrom(ctx); resolved != nil {
		req.Profile = resolved.decision.Name
		req.ProfileUnresolved = resolved.decision.Refused != ""
	}
	return req
}

func extractHookEmergencyAssets(ctx context.Context, req agentHookRequest, nativeCalls []copilotargs.NativeCall) (tools, mcpServers, skills []string) {
	seenTools := map[string]struct{}{}
	seenMCP := map[string]struct{}{}
	addTool := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, dup := seenTools[name]; !dup {
			seenTools[name] = struct{}{}
			tools = append(tools, name)
		}
		if ctx != nil && ctx.Value(trustedToolResourceContextKey{}) != nil {
			if srv, _, ok := exactPrefixedMCPTool(name); ok && srv != "" {
				if _, dup := seenMCP[srv]; !dup {
					seenMCP[srv] = struct{}{}
					mcpServers = append(mcpServers, srv)
				}
			}
		}
	}
	addTool(req.ToolName)
	for _, nc := range nativeCalls {
		addTool(nc.Name)
	}
	if ctx != nil {
		facts := claimedAssetFactsFromContext(ctx)
		if facts.MCP != nil && strings.TrimSpace(facts.MCP.Name) != "" {
			srv := strings.TrimSpace(facts.MCP.Name)
			if _, dup := seenMCP[srv]; !dup {
				seenMCP[srv] = struct{}{}
				mcpServers = append(mcpServers, srv)
			}
		}
		for _, sd := range facts.SkillDirs {
			if base := filepath.Base(strings.TrimSpace(sd)); base != "" && base != "." && base != "/" {
				skills = append(skills, base)
			}
		}
	}
	return tools, mcpServers, skills
}

// --- APIServer Layer 1 Gate Methods ---

// SetEmergencyStop attaches the shared EmergencyStopRuntime to the APIServer.
func (a *APIServer) SetEmergencyStop(rt *EmergencyStopRuntime) {
	if a == nil {
		return
	}
	a.emergencyStop = rt
}

func (a *APIServer) emergencyStopEpoch() uint64 {
	if a == nil || a.emergencyStop == nil {
		return 0
	}
	return a.emergencyStop.Epoch()
}

func (a *APIServer) evaluateEmergencyStop(ctx context.Context, req emergencystop.RequestContext) emergencystop.Decision {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() {
		return emergencystop.Decision{}
	}
	return a.emergencyStop.Evaluate(req)
}

func isEmergencyLifecycleEvent(connectorName, eventName string) bool {
	if hookexec.LifecycleEvent(connectorName, eventName) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(eventName)) {
	case "sessionend", "session_end", "agentend", "agent_end", "stop", "subagentstop", "subagent_stop":
		return true
	default:
		return false
	}
}

func emergencyStopReasonText(dec emergencystop.Decision) string {
	if dec.Invalid {
		return dec.Reason
	}
	if strings.TrimSpace(dec.Reason) == "" {
		return fmt.Sprintf("EMERGENCY_STOP (%s): blocked by local Emergency Stop directive %s", dec.Mode, dec.DirectiveID)
	}
	return fmt.Sprintf("EMERGENCY_STOP (%s): %s [%s]", dec.Mode, dec.Reason, dec.DirectiveID)
}

// emergencyStopHook evaluates the Layer 1 hook pre-gate right before refuseProfileHook.
func (a *APIServer) emergencyStopHook(
	ctx context.Context,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	nativeCalls []copilotargs.NativeCall,
) (agentHookResponse, bool) {
	if a == nil || a.emergencyStop == nil || hookSideRefusal(ctx) || a.managedAIDOnly() {
		return agentHookResponse{}, false
	}
	if a.emergencyStop.Snapshot() == nil {
		return agentHookResponse{}, false
	}
	tools, mcpServers, skills := extractHookEmergencyAssets(ctx, req, nativeCalls)
	esReq := buildEmergencyStopRequestContext(
		ctx, emergencystop.SurfaceHook, connectorName,
		tools, mcpServers, skills,
		req.SessionID, "", req.ToolCallUnparsed,
	)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return agentHookResponse{}, false
	}

	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	if req.Payload == nil {
		req.Payload = payload
	}
	reason := emergencyStopReasonText(dec)
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerHook, connectorName, dec.Mode, "blocked", 1)

	resp := agentHookResponse{
		Action:       "block",
		RawAction:    "block",
		Severity:     "HIGH",
		Mode:         "action",
		WouldBlock:   false,
		Reason:       reason,
		SourceReason: reason,
		Findings:     []string{emergencystop.RuleID},
		RuleIDs:      []string{emergencystop.RuleID},
	}

	lifecycle := isEmergencyLifecycleEvent(connectorName, req.HookEventName)
	if lifecycle && dec.Mode == emergencystop.ModeDeny {
		// Neutral allow on lifecycle/Stop events in deny mode prevents Stop
		// loops and sessionStartVerdictBlocks post-release poisoning.
		resp.Action = "allow"
		resp.WouldBlock = true
		resp.HookOutput = neutralLifecycleHookOutput(ctx, profile, req, rawBody, payload, resp)
		return resp, true
	}

	if emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(emergencystop.ModeHalt) &&
		emergencyStopSupportsHaltContinue(connectorName, req.HookEventName) {
		resp.HookOutput = map[string]interface{}{
			"continue":   false,
			"stopReason": reason,
		}
		if lifecycle {
			// On Stop/SessionEnd in halt mode, never emit decision:"block"
			// (which would force the agent to keep running and loop!).
			resp.Action = "allow"
			resp.WouldBlock = true
		}
		return resp, true
	}

	if lifecycle {
		resp.Action = "allow"
		resp.WouldBlock = true
		resp.HookOutput = neutralLifecycleHookOutput(ctx, profile, req, rawBody, payload, resp)
		return resp, true
	}

	resp.Action, resp.WouldBlock = failedCheckNativeAction(ctx, profile, connectorName, req, true)
	resp = a.renderSandboxVerdict(ctx, profile, req, rawBody, payload, resp, reason)
	return resp, true
}

func emergencyStopSupportsHaltContinue(connectorName, eventName string) bool {
	switch strings.ToLower(strings.TrimSpace(connectorName)) {
	case "claudecode", "codex", "copilot", "cursor":
		ev := strings.ToLower(strings.TrimSpace(eventName))
		// Do NOT emit continue:false on SessionStart (avoids poisoning session start gate)
		// or Stop/SubagentStop if unsupported; PreToolUse/UserPromptSubmit/PermissionRequest support it cleanly.
		return ev == "pretooluse" || ev == "userpromptsubmit" || ev == "permissionrequest" ||
			ev == "before_tool_call" || ev == "beforeshellexecution" || ev == "beforemcpexecution"
	default:
		return false
	}
}

// emergencyStopDisabledConnectorHook handles disabled-connector calls when an
// emergency stop matches (or state is invalid): returns an HTTP 200 native block
// immediately with a content-free audit row without falling through to
// codexStartRegistrationRefusal (GAP-0325 r2).
func (a *APIServer) emergencyStopDisabledConnectorHook(
	ctx context.Context,
	w http.ResponseWriter,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceHook, connectorName, nil, nil, nil, req.SessionID, "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	action := "block"
	if isEmergencyLifecycleEvent(connectorName, req.HookEventName) {
		action = "allow"
	}
	if action == "block" {
		a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerHook, connectorName, dec.Mode, "blocked", 1)
	}
	if a.logger != nil {
		if emit, suppressed := a.emergencyStop.coalescer.allow(emergencyStopCoalesceKey{
			layer: emergencystop.LayerHook, connector: connectorName, directiveID: dec.DirectiveID, subject: esReq.Username,
		}); emit {
			details := fmt.Sprintf("connector=%s event=%s action=%s mode=action rule_id=%s directive_id=%s epoch=%d disabled_connector=true suppressed=%d",
				connectorName, req.HookEventName, action, emergencystop.RuleID, dec.DirectiveID, dec.Epoch, suppressed)
			_ = a.logger.LogActionSeverityConnector(string(audit.ActionGuardrailBlock), connectorName, details, "HIGH", connectorName)
		}
	}
	resp := agentHookResponseForProfile(profile, req, action, "block", "HIGH", reason,
		[]string{emergencystop.RuleID}, "action", action == "allow", profile.Capabilities)
	resp.Reason = reason
	resp.RuleIDs = []string{emergencystop.RuleID}
	a.writeHookAnswer(w, a.hookAnswerBody(ctx, profile, connectorName, req, resp, ""))
	return true
}

// emergencyStopInspect evaluates the Layer 1 direct inspect gate (/api/v1/inspect/*).
func (a *APIServer) emergencyStopInspect(
	w http.ResponseWriter,
	r *http.Request,
	route, action, target, toolName string,
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	conn := authenticatedInspectConnector(r.Context())
	if conn == "" {
		conn = canonicalConnectorRulePackKey(a.connectorName())
	}
	var tools []string
	if strings.TrimSpace(toolName) != "" {
		tools = []string{toolName}
	}
	esReq := buildEmergencyStopRequestContext(r.Context(), emergencystop.SurfaceInspect, conn, tools, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	a.emergencyStop.emitEnforcementMetricV8(r.Context(), emergencystop.LayerInspect, conn, dec.Mode, "blocked", 1)
	if a.logger != nil {
		if emit, suppressed := a.emergencyStop.coalescer.allow(emergencyStopCoalesceKey{
			layer: emergencystop.LayerInspect, connector: conn, directiveID: dec.DirectiveID, subject: esReq.Username,
		}); emit {
			details := fmt.Sprintf("severity=HIGH mode=action rule_id=%s directive_id=%s epoch=%d suppressed=%d",
				emergencystop.RuleID, dec.DirectiveID, dec.Epoch, suppressed)
			_ = a.logger.LogEventCtx(r.Context(), a.inspectAuditEvent(r, route, action, target, details))
		}
	}
	a.writeJSON(w, http.StatusOK, &ToolInspectVerdict{
		Action:     "block",
		RawAction:  "block",
		Severity:   "HIGH",
		Confidence: 1,
		Findings:   []string{emergencystop.RuleID},
		Reason:     reason,
		Mode:       "action",
	})
	return true
}

// emergencyStopGuardrailEvaluate evaluates POST /v1/guardrail/evaluate outside Secure Client,
// returning the exact 4-field policy.GuardrailOutput so facts.complete stays satisfied.
func (a *APIServer) emergencyStopGuardrailEvaluate(ctx context.Context) (*policy.GuardrailOutput, bool) {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return nil, false
	}
	conn := profileRequestConnector(ctx)
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceEvaluate, conn, nil, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return nil, false
	}
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerEvaluate, conn, dec.Mode, "blocked", 1)
	return &policy.GuardrailOutput{
		Action:         "block",
		Severity:       "CRITICAL",
		Reason:         emergencyStopReasonText(dec),
		ScannerSources: []string{"emergency-stop"},
	}, true
}

// --- GuardrailProxy Layer 1 Gate ---

// SetEmergencyStop attaches the shared EmergencyStopRuntime to GuardrailProxy.
func (p *GuardrailProxy) SetEmergencyStop(rt *EmergencyStopRuntime) {
	if p == nil {
		return
	}
	p.emergencyStop = rt
}

// emergencyStopProxy evaluates the LLM proxy gate (handlePassthrough + handleChatCompletion)
// and answers via native HTTP 200 block responses (never HTTP 403, which SDKs retry).
func (p *GuardrailProxy) emergencyStopProxy(
	ctx context.Context,
	w http.ResponseWriter,
	label, provider, model string,
	stream bool,
	reqPath string,
	passthrough bool,
) bool {
	if p == nil || p.emergencyStop == nil || p.secureClient.Load() || p.emergencyStop.Snapshot() == nil {
		return false
	}
	conn := profileRequestConnector(ctx)
	if conn == "" && p.connector != nil {
		conn = p.connector.Name()
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceProxy, conn, nil, nil, nil, "", "", false)
	dec := p.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	p.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerProxy, conn, dec.Mode, "blocked", 1)
	v := &ScanVerdict{
		Action:   "block",
		Severity: "HIGH",
		Reason:   reason,
		Findings: []string{emergencystop.RuleID},
		RuleIDs:  []string{emergencystop.RuleID},
	}
	p.recordTelemetry(ctx, "prompt", label, v, 0, "action", true)
	msg := blockMessage("", "prompt", reason)
	if passthrough {
		p.writeBlockedPassthrough(w, reqPath, provider, model, stream, msg)
	} else if stream {
		p.writeBlockedStream(w, model, msg)
	} else {
		p.writeBlockedResponse(w, model, msg)
	}
	return true
}

// emergencyStopReadOnlyProxy gates the GET and HEAD calls the fetch
// interceptor redirects (handleReadOnlyPassthrough: model lists, pricing,
// Ollama /api/tags). They carry no prompt and have no completion to answer
// natively, so a covered call gets an OpenAI-shaped 403 that names the
// stop, with X-DefenseClaw-Blocked, and is never forwarded upstream.
func (p *GuardrailProxy) emergencyStopReadOnlyProxy(w http.ResponseWriter, r *http.Request) bool {
	if p == nil || p.emergencyStop == nil || p.secureClient.Load() || p.emergencyStop.Snapshot() == nil {
		return false
	}
	ctx := p.withProxyAgent(r).Context()
	conn := profileRequestConnector(ctx)
	if conn == "" && p.connector != nil {
		conn = p.connector.Name()
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceProxy, conn, nil, nil, nil, "", "", false)
	dec := p.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	p.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerProxy, conn, dec.Mode, "blocked", 1)
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	writeOpenAIError(w, http.StatusForbidden, emergencyStopReasonText(dec))
	return true
}

// --- ACP Layer 1 Gate ---

func isExemptACPMethod(method string) bool {
	switch strings.TrimSpace(method) {
	case "session/cancel", "$/cancelRequest", "shutdown", "exit":
		return true
	default:
		return false
	}
}

func (a *APIServer) emergencyStopACP(
	ctx context.Context,
	w http.ResponseWriter,
	req acp.Evaluation,
	connectorID, profileName, mode string,
	profile config.ACPProfile,
	frameAction acpFrameAction,
	isAction bool,
	started time.Time,
	refuse func(message, code string, extra map[string]string),
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	if isExemptACPMethod(req.Method) {
		return false
	}
	var tools []string
	if isAction {
		for _, tc := range frameAction.calls {
			if strings.TrimSpace(tc.tool) != "" {
				tools = append(tools, tc.tool)
			}
		}
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceACP, connectorID, tools, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerACP, connectorID, dec.Mode, "blocked", 1)

	if emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(emergencystop.ModeHalt) {
		refuse(reason, acp.RefusalEmergencyStop, nil)
		return true
	}

	// deny mode: HTTP 200 Verdict with Enforced: true and ZERO new JSON fields
	// so older guards decoding with DisallowUnknownFields never break.
	verdict := acp.Verdict{
		Action:    "block",
		RawAction: "block",
		Severity:  "HIGH",
		Reason:    reason,
		FailMode:  acpProfileFailMode(profile, mode),
		Enforced:  true,
	}
	a.traceACPDecisionV8(ctx, connectorID, req, &ToolInspectVerdict{
		Action: verdict.Action, RawAction: verdict.RawAction, Severity: verdict.Severity,
		Reason: verdict.Reason, Mode: "action",
		Findings: []string{emergencystop.RuleID},
	}, started, func(traceCtx context.Context) hookEvaluationContext {
		a.recordACPEvaluationV8(traceCtx, req, verdict, nil, nil, connectorID, profileName, time.Since(started))
		return hookEvaluationContext{}
	})
	a.writeJSON(w, http.StatusOK, verdict)
	return true
}

// --- Loopback HTTP & Managed Guardian API Handlers ---

func (a *APIServer) handleEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback_only"})
		return
	}
	if authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "gateway_token_required"})
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.handleEmergencyStopGet(w, r)
	case http.MethodPost:
		a.handleEmergencyStopPost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *APIServer) handleEmergencyStopGet(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	resp := map[string]interface{}{
		"active":            false,
		"invalid":           false,
		"epoch":             uint64(0),
		"active_directives": []emergencystop.ActiveDirective{},
		"floors":            map[string]uint64{},
	}
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		resp["enabled"] = cfg.EmergencyStop.IsEnabled()
		resp["signed_inbox"] = cfg.EmergencyStop.SignedInbox
		resp["layers"] = map[string]string{
			"gateway": "active",
			"latch":   "active",
			"sandbox": cfg.EmergencyStop.EffectiveSandboxLayer(),
			"process": cfg.EmergencyStop.EffectiveProcessLayer(),
			"kernel":  cfg.EmergencyStop.EffectiveKernelLayer(),
			"egress":  cfg.EmergencyStop.EffectiveEgressLayer(),
		}
	}
	if a.emergencyStop != nil {
		snap := a.emergencyStop.Snapshot()
		if snap != nil {
			resp["epoch"] = snap.Epoch
			resp["invalid"] = snap.Invalid
			if snap.Invalid {
				resp["active"] = true
				resp["invalid_reason"] = snap.InvalidReason
				resp["strictest_mode"] = string(emergencystop.ModeDeny)
			} else {
				active := snap.ActiveDirectives(now)
				resp["active"] = len(active) > 0
				resp["active_directives"] = active
				if m, ok := snap.StrictestMode(now); ok {
					resp["strictest_mode"] = string(m)
				}
				if snap.Floors != nil {
					resp["floors"] = snap.Floors
				}
			}
		} else if a.emergencyStop.Store() != nil {
			if st, ok, err := a.emergencyStop.Store().LoadState(); err == nil && ok && st != nil {
				resp["epoch"] = st.Epoch
				resp["floors"] = st.Floors
			}
		}
		if a.emergencyStop.Store() != nil {
			if rec, ok, err := a.emergencyStop.Store().ReadReceipt(); err == nil && ok {
				resp["receipt"] = rec
			}
		}
	}
	a.writeJSON(w, http.StatusOK, resp)
}

func (a *APIServer) handleEmergencyStopPost(w http.ResponseWriter, r *http.Request) {
	// On managed hosts, the gateway (Z2) is strictly read-only and can never
	// engage or release an emergency stop.
	if a.refuseManagedPolicyWrite(w, r, audit.ActionEmergencyStopRefuse) {
		return
	}
	if a.emergencyStop == nil || a.emergencyStop.Store() == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "emergency stop store unavailable"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, emergencystop.MaxDirectiveBytes+1))
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}
	dir, err := emergencystop.DecodeDirective(raw)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var enabled *bool
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		e := cfg.EmergencyStop.IsEnabled()
		enabled = &e
	}
	res, err := emergencystop.Apply(r.Context(), dir, emergencystop.ApplyOptions{
		Store:   a.emergencyStop.Store(),
		Actor:   apiConfigActor(r.Context()),
		Enabled: enabled,
		PokeGateway: func(ctx context.Context) error {
			a.emergencyStop.Reload(ctx, "api-write")
			return nil
		},
	})
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, emergencystop.ErrDisabled):
			status = http.StatusForbidden
		case errors.Is(err, emergencystop.ErrReplay), errors.Is(err, emergencystop.ErrChainGap), errors.Is(err, emergencystop.ErrDuplicateDirectiveID):
			status = http.StatusConflict
		case errors.Is(err, emergencystop.ErrStateInvalid):
			status = http.StatusInternalServerError
		}
		a.writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *APIServer) handleEmergencyStopReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback_only"})
		return
	}
	if authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "gateway_token_required"})
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	if a.emergencyStop == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "emergency stop runtime unavailable"})
		return
	}
	status := a.emergencyStop.Reload(r.Context(), "admin-reload")
	a.writeJSON(w, http.StatusOK, map[string]interface{}{
		"reloaded":       true,
		"epoch":          status.StateEpoch,
		"active_count":   status.ActiveCount,
		"invalid":        status.Invalid,
		"invalid_reason": status.InvalidReason,
	})
}

func (a *APIServer) handleManagedEmergencyStopEnforcement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	// On Unix managed hook socket, enforce kernel-verified peer UID 0.
	// On Windows loopback (where there is no UDS peer cred), require loopback + gateway token.
	if peer, ok := managedHookPeerFromContext(r.Context()); ok {
		if peer.UID != 0 {
			writeManagedHookRefusal(w, http.StatusForbidden, managedHookReasonGuardianOnly)
			return
		}
	} else if !connector.IsLoopback(r) || authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": managedHookReasonGuardianOnly})
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, emergencyStopEnforcementBodyMaxBytes))
	dec.DisallowUnknownFields()
	var rep EmergencyStopEnforcementReport
	if err := dec.Decode(&rep); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enforcement report"})
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "trailing data"})
		return
	}
	if rep.Layer == "" || rep.Count < 0 {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "layer and non-negative count are required"})
		return
	}
	if rep.Outcome == "" {
		rep.Outcome = "applied"
	}
	if rep.Mode == "" {
		rep.Mode = string(emergencystop.ModeContain)
	}
	if a.logger != nil {
		details := fmt.Sprintf("layer=%s mode=%s outcome=%s count=%d epoch=%d directive_id=%s summary=%s",
			rep.Layer, rep.Mode, rep.Outcome, rep.Count, rep.Epoch, rep.DirectiveID, strconv.Quote(truncate(rep.Summary, 256)))
		_ = a.logger.LogActionSeverityConnector(string(audit.ActionEmergencyStopEnforced), rep.Layer, details, "HIGH", rep.Connector)
	}
	if a.emergencyStop != nil {
		a.emergencyStop.emitEnforcementSummaryV8(r.Context(), rep)
		if rep.Count > 0 {
			a.emergencyStop.emitEnforcementMetricV8(r.Context(), rep.Layer, rep.Connector, emergencystop.Mode(rep.Mode), rep.Outcome, rep.Count)
		}
	}
	a.writeJSON(w, http.StatusOK, map[string]bool{"recorded": true})
}
