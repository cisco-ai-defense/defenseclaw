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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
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
	expiryTimer        *time.Timer
	knownTTLDirectives map[string]emergencystop.ActiveDirective
	expiredEmitted     map[string]struct{}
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
		store:              store,
		logger:             logger,
		health:             health,
		cfgSource:          cfgSource,
		emitter:            emitter,
		now:                time.Now,
		knownTTLDirectives: make(map[string]emergencystop.ActiveDirective),
		expiredEmitted:     make(map[string]struct{}),
		baseCtx:            context.Background(),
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
	r.lastLoadStatus = status
	r.updateHealthLocked(snap, status, now)
	r.syncActiveGaugeLocked(snap, now)
	r.emitLayerStatesLocked(ctx, snap, status, now)
	r.importMissedHistoryLocked(ctx, status, now)
	r.syncExpiryTimerLocked(ctx, snap, status, now)
	r.snap.Store(snap)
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
	if r.expiryTimer != nil {
		r.expiryTimer.Stop()
		r.expiryTimer = nil
	}
	r.mu.Unlock()
}

// syncExpiryTimerLocked tracks TTL-bounded directives, emits one
// emergency-stop-expire lifecycle row when any expires, and arms a single
// precision timer for the next upcoming expiry (zero timers when idle).
func (r *EmergencyStopRuntime) syncExpiryTimerLocked(ctx context.Context, snap *emergencystop.Snapshot, status emergencystop.LoadStatus, now time.Time) {
	if r.expiryTimer != nil {
		r.expiryTimer.Stop()
		r.expiryTimer = nil
	}
	if status.Invalid {
		return
	}
	// Remember currently active TTL directives so we can emit exact expire rows
	// once their TTL elapses, even if LoadSnapshot drops them first.
	if snap != nil {
		for _, ad := range snap.ActiveDirectives(now) {
			if ad.ExpiresAtUnix > 0 && ad.Directive.ID != "" {
				r.knownTTLDirectives[ad.Directive.ID] = ad
			}
		}
	}
	// Emit expire rows for any tracked TTL directives that have reached expiry
	// (only once the v8 emitter is bound, if an emitter factory is configured).
	emitterReady := r.emitter == nil || r.emitter() != nil
	if emitterReady && len(r.knownTTLDirectives) > 0 {
		nowUnix := now.Unix()
		for id, ad := range r.knownTTLDirectives {
			if ad.ExpiresAtUnix <= 0 || nowUnix < ad.ExpiresAtUnix {
				continue
			}
			delete(r.knownTTLDirectives, id)
			if _, seen := r.expiredEmitted[id]; seen {
				continue
			}
			r.expiredEmitted[id] = struct{}{}
			r.recordStateChangedLocked(
				ctx, audit.ActionEmergencyStopExpire, "expire",
				ad.Directive.ID, []string{ad.Directive.ID},
				status.StateEpoch, ad.Directive.Mode, 1,
				ad.Directive.Reason, "INFO", observability.OutcomeCompleted,
			)
		}
	}
	if snap == nil {
		return
	}
	if nextExp, ok := snap.NextExpiry(now); ok {
		wait := nextExp.Sub(now) + 25*time.Millisecond
		if wait < 25*time.Millisecond {
			wait = 25 * time.Millisecond
		}
		r.expiryTimer = time.AfterFunc(wait, r.onTTLExpired)
	}
}

func (r *EmergencyStopRuntime) onTTLExpired() {
	r.mu.Lock()
	base := r.baseCtx
	store := r.store
	r.mu.Unlock()
	if base == nil {
		base = context.Background()
	}
	if base.Err() != nil {
		return
	}
	// On OSS per-user installs the gateway shares the user's state directory,
	// so prune expired directives and remove stale .emergency-stop latches
	// immediately upon TTL expiry without waiting for a manual CLI command.
	if store != nil && !store.Layout().Managed {
		_, _, _ = emergencystop.PruneExpired(base, store, r.now().UTC())
	}
	r.Reload(base, "ttl-expire")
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
func (r *EmergencyStopRuntime) importMissedHistoryLocked(ctx context.Context, status emergencystop.LoadStatus, now time.Time) {
	if r.emitter != nil && r.emitter() == nil {
		// Early startup Reload runs before the observability v8 runtime is
		// reconciled; defer history import until v8-ready Reload so no
		// offline engage/release audit rows are skipped.
		return
	}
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
	nowUnix := now.Unix()
	for _, h := range entries {
		action := audit.ActionEmergencyStopEngage
		actionToken := "engage"
		severity := "HIGH"
		if h.Directive.Action == emergencystop.ActionRelease {
			action = audit.ActionEmergencyStopRelease
			actionToken = "release"
			severity = "INFO"
			for _, relID := range h.ReleasedIDs {
				if ad, ok := r.knownTTLDirectives[relID]; ok && (ad.ExpiresAtUnix == 0 || nowUnix < ad.ExpiresAtUnix) {
					delete(r.knownTTLDirectives, relID)
				}
			}
			if h.Directive.Scope.All {
				for id, ad := range r.knownTTLDirectives {
					if ad.ExpiresAtUnix == 0 || nowUnix < ad.ExpiresAtUnix {
						delete(r.knownTTLDirectives, id)
					}
				}
			}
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
	r.emitStateChangedV8(ctx, auditAction, actionToken, directiveID, directiveIDs, epoch, mode, int64(count), reason, severity, outcome)
}
