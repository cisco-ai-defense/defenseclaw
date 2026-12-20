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
	"math"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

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
	auditAction audit.Action,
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
	actionKey := strings.TrimSpace(string(auditAction))
	if actionKey == "" {
		actionKey = "emergency-stop-" + actionToken
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerAuditAction,
		observability.ProducerKey(actionKey),
		observability.ClassificationContext{
			Bucket:         observability.BucketComplianceActivity,
			EventName:      observability.EventName(observability.TelemetryEventEmergencyStopStateChanged),
			RawSeverity:    severity,
			MandatoryFacts: observability.MandatoryFacts{ControlPlaneMutation: true},
		},
		observability.SourceGateway,
		"",
		observability.ProducerKey(actionKey),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] v8 state_changed metadata error (%s): %v\n", actionKey, err)
		return
	}
	if _, emitErr := emitter.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		env := emergencyStopEmitEnvelope(ctx, snapshot, actionKey, actionToken)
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
			DefenseClawAdminOperation:            actionKey,
			DefenseClawAdminReason:               reasonOpt,
			DefenseClawEmergencyStopAction:       actionToken,
			DefenseClawEmergencyStopDirectiveID:  dirOpt,
			DefenseClawEmergencyStopDirectiveIds: idsOpt,
			DefenseClawEmergencyStopEpoch:        int64(epoch),
			DefenseClawEmergencyStopMode:         modeOpt,
			DefenseClawEmergencyStopCount:        observability.Present(count),
			MandatoryControlPlaneMutation:        true,
		})
	}); emitErr != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] v8 state_changed emit error (%s): %v\n", actionKey, emitErr)
	}
}

func (r *EmergencyStopRuntime) emitEnforcementSummaryV8(ctx context.Context, rep EmergencyStopEnforcementReport) {
	if r == nil || r.emitter == nil {
		return
	}
	emitter := r.emitter()
	if emitter == nil {
		return
	}
	actionKey := string(audit.ActionEmergencyStopEnforced)
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerAuditAction,
		observability.ProducerKey(actionKey),
		observability.ClassificationContext{
			Bucket:         observability.BucketEnforcementAction,
			EventName:      observability.EventName(observability.TelemetryEventEmergencyStopEnforcementSummary),
			RawSeverity:    "HIGH",
			MandatoryFacts: observability.MandatoryFacts{EnforcedOutcome: true},
			Enforced:       true,
		},
		observability.SourceGateway,
		rep.Connector,
		observability.ProducerKey(actionKey),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] v8 enforcement_summary metadata error: %v\n", err)
		return
	}
	if _, emitErr := emitter.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		env := emergencyStopEmitEnvelope(ctx, snapshot, actionKey, rep.Layer)
		env.Connector = rep.Connector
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
	}); emitErr != nil {
		fmt.Fprintf(os.Stderr, "[emergency-stop] v8 enforcement_summary emit error: %v\n", emitErr)
	}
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
		return build(builder, emergencyStopEmitEnvelope(ctx, snapshot, "emergency_stop", "metrics"))
	})
	return err
}

func emergencyStopEmitEnvelope(ctx context.Context, snapshot observabilityruntime.EmitContext, action, phase string) observability.FamilyEnvelopeInput {
	if strings.TrimSpace(action) == "" {
		action = "emergency_stop"
	}
	return observability.FamilyEnvelopeInput{
		Source: observability.SourceGateway,
		Action: action,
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
