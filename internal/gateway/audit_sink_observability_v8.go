// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
)

const maxEvictedLatencyObservations = 256

type auditSinkSourceCounters struct {
	failed             uint64
	batchesDelivered   uint64
	batchesDropped     uint64
	deliveredByOutcome map[delivery.BatchOutcomeKey]uint64
	droppedByOutcome   map[delivery.BatchOutcomeKey]uint64
	latencyNanosSum    uint64
	latencySamples     uint64
	lastLatencySeq     uint64
}

type auditSinkDestinationBaselines struct {
	queueDepth       int64
	queueDepthSeen   bool
	circuitState     int64
	circuitStateSeen bool
}

// recordAuditSinkHealthMetricsV8 projects the active destination-health
// snapshot into the six defenseclaw.audit.sink.* metric families (#1532) so
// OTLP, Prometheus, Grafana, and Splunk O11y alerts/dashboards receive live
// delivery, drop, failure, latency, queue-depth, and circuit-state telemetry.
func (s *Sidecar) recordAuditSinkHealthMetricsV8(
	ctx context.Context,
	observedAt time.Time,
	runtime exporterHealthMetricV8Runtime,
	health observabilityruntime.DestinationHealthSnapshot,
) {
	if s == nil || ctx == nil || observedAt.IsZero() || runtime == nil {
		return
	}
	// Secure Client keeps its pinned origin/main record contract (#1092).
	if ManagedEnterpriseActive() {
		return
	}

	failuresEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkFailures)
	deliveredEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDelivered)
	droppedEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDropped)
	latencyEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkDeliveryLatency)
	queueDepthEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkQueueDepth)
	circuitStateEnabled := metricFamilyEnabled(ctx, runtime, observability.TelemetryInstrumentDefenseClawAuditSinkCircuitState)
	if !failuresEnabled && !deliveredEnabled && !droppedEnabled &&
		!latencyEnabled && !queueDepthEnabled && !circuitStateEnabled {
		return
	}

	s.auditSinkMetricMu.Lock()
	defer s.auditSinkMetricMu.Unlock()
	if s.auditSinkMetricGeneration != health.Generation {
		s.auditSinkMetricGeneration = health.Generation
		s.auditSinkSourceCounters = make(map[exporterHealthMetricKey]auditSinkSourceCounters)
		s.auditSinkDestBaselines = make(map[string]auditSinkDestinationBaselines)
	}
	if s.auditSinkSourceCounters == nil {
		s.auditSinkSourceCounters = make(map[exporterHealthMetricKey]auditSinkSourceCounters)
	}
	if s.auditSinkDestBaselines == nil {
		s.auditSinkDestBaselines = make(map[string]auditSinkDestinationBaselines)
	}

	for _, destination := range health.Destinations {
		if !destination.Enabled || !observability.IsStableToken(destination.Name) {
			continue
		}
		if destination.Kind == config.ObservabilityV8DestinationLocalSQLite {
			continue
		}
		sinkKind := string(destination.Kind)
		if sinkKind == "" {
			sinkKind = "unknown"
		}

		// Per-destination UpDownCounters: emit deltas so cumulative OTel
		// UpDownCounter sums always match the live queue depth and circuit state.
		base := s.auditSinkDestBaselines[destination.Name]
		if queueDepthEnabled && destination.Queue != nil {
			current := int64(destination.Queue.Items)
			delta := current - base.queueDepth
			if !base.queueDepthSeen || delta != 0 {
				item := auditSinkQueueDepthMetricItem(
					ctx, observedAt, health.Generation, sinkKind, destination.Name, delta,
				)
				if _, err := runtime.RecordGeneratedMetricBatch(
					ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
				); err == nil {
					base.queueDepth = current
					base.queueDepthSeen = true
				}
			}
		}
		if circuitStateEnabled {
			current := auditSinkCircuitStateNumber(destination.CircuitState)
			delta := current - base.circuitState
			if !base.circuitStateSeen || delta != 0 {
				item := auditSinkCircuitStateMetricItem(
					ctx, observedAt, health.Generation, sinkKind, destination.Name, delta,
				)
				if _, err := runtime.RecordGeneratedMetricBatch(
					ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
				); err == nil {
					base.circuitState = current
					base.circuitStateSeen = true
				}
			}
		}
		s.auditSinkDestBaselines[destination.Name] = base

		// Per-source counters and per-batch latency histogram.
		for _, source := range destination.Sources {
			signal := observability.Signal(source.Signal)
			if source.Generation != health.Generation || source.Destination != destination.Name ||
				!observability.IsSignal(signal) {
				continue
			}
			key := exporterHealthMetricKey{destination: destination.Name, signal: signal}
			prev := s.auditSinkSourceCounters[key]

			if failuresEnabled {
				prevFailed := prev.failed
				curFailed := source.Counters.Failed
				if curFailed < prevFailed {
					prevFailed = 0
				}
				if delta := curFailed - prevFailed; delta > 0 {
					reason := source.Reason
					if reason == "" && source.LastFailureCode != "" {
						reason = string(source.LastFailureCode)
					}
					if reason == "" {
						reason = "delivery_failed"
					}
					item := auditSinkFailuresMetricItem(
						ctx, observedAt, health.Generation, sinkKind, destination.Name, reason, clampInt64Uint(delta),
					)
					if _, err := runtime.RecordGeneratedMetricBatch(
						ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
					); err == nil {
						prev.failed = prevFailed + delta
					}
				} else {
					prev.failed = curFailed
				}
			}

			// Only emit batch-level counters and batch latency when the source
			// explicitly supports batch metrics; never fall back to record
			// counters when batch counts are zero.
			if source.BatchMetrics.Supported {
				if deliveredEnabled {
					recordAuditSinkBatchOutcomes(
						ctx, observedAt, runtime, health.Generation, sinkKind, destination.Name,
						source.BatchMetrics.BatchesDelivered, source.BatchMetrics.DeliveredOutcomes,
						&prev.batchesDelivered, &prev.deliveredByOutcome,
						auditSinkBatchesDeliveredMetricItem,
					)
				}

				if droppedEnabled {
					recordAuditSinkBatchOutcomes(
						ctx, observedAt, runtime, health.Generation, sinkKind, destination.Name,
						source.BatchMetrics.BatchesDropped, source.BatchMetrics.DroppedOutcomes,
						&prev.batchesDropped, &prev.droppedByOutcome,
						auditSinkBatchesDroppedMetricItem,
					)
				}

				if latencyEnabled {
					recordAuditSinkLatencyObservations(
						ctx, observedAt, runtime, health.Generation, sinkKind, destination.Name,
						source.BatchMetrics, &prev,
					)
				}
			}

			s.auditSinkSourceCounters[key] = prev
		}
	}
}

type auditSinkBatchMetricItemFunc func(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	hasRetry bool, retryCount int64,
	hasStatus bool, statusCode int64,
	value int64,
) observabilityruntime.GeneratedMetricBatchItem

func recordAuditSinkBatchOutcomes(
	ctx context.Context,
	observedAt time.Time,
	runtime exporterHealthMetricV8Runtime,
	generation uint64,
	sinkKind, sinkName string,
	curTotal uint64,
	outcomes []delivery.BatchOutcomeCount,
	prevTotal *uint64,
	prevByOutcome *map[delivery.BatchOutcomeKey]uint64,
	buildItem auditSinkBatchMetricItemFunc,
) {
	if len(outcomes) > 0 {
		if *prevByOutcome == nil {
			*prevByOutcome = make(map[delivery.BatchOutcomeKey]uint64, len(outcomes))
		}
		if curTotal < *prevTotal {
			*prevByOutcome = make(map[delivery.BatchOutcomeKey]uint64, len(outcomes))
			*prevTotal = 0
		}
		allOK := true
		for _, entry := range outcomes {
			k := delivery.BatchOutcomeKey{RetryCount: entry.RetryCount, StatusCode: entry.StatusCode}
			prevCount := (*prevByOutcome)[k]
			if entry.Count < prevCount {
				prevCount = 0
			}
			if delta := entry.Count - prevCount; delta > 0 {
				item := buildItem(
					ctx, observedAt, generation, sinkKind, sinkName,
					true, clampInt64Uint(entry.RetryCount),
					entry.StatusCode > 0, clampStatusCode(entry.StatusCode),
					clampInt64Uint(delta),
				)
				if _, err := runtime.RecordGeneratedMetricBatch(
					ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
				); err == nil {
					(*prevByOutcome)[k] = prevCount + delta
				} else {
					allOK = false
				}
			} else {
				(*prevByOutcome)[k] = entry.Count
			}
		}
		if allOK {
			*prevTotal = curTotal
		}
		return
	}

	// Without per-outcome breakdowns, omit optional retry_count/status_code
	// attributes rather than attributing batches to a potentially stale status.
	prev := *prevTotal
	if curTotal < prev {
		prev = 0
	}
	if delta := curTotal - prev; delta > 0 {
		item := buildItem(
			ctx, observedAt, generation, sinkKind, sinkName,
			false, 0, false, 0, clampInt64Uint(delta),
		)
		if _, err := runtime.RecordGeneratedMetricBatch(
			ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
		); err == nil {
			*prevTotal = prev + delta
		}
	} else {
		*prevTotal = curTotal
	}
}

func recordAuditSinkLatencyObservations(
	ctx context.Context,
	observedAt time.Time,
	runtime exporterHealthMetricV8Runtime,
	generation uint64,
	sinkKind, sinkName string,
	bm delivery.BatchMetricsSnapshot,
	prev *auditSinkSourceCounters,
) {
	curSamples := bm.LatencySamples
	curNanos := bm.LatencyNanosSum
	if curSamples < prev.latencySamples || curNanos < prev.latencyNanosSum {
		prev.latencySamples = 0
		prev.latencyNanosSum = 0
		prev.lastLatencySeq = 0
	}

	if len(bm.LatencyObservations) > 0 {
		var newObs []delivery.BatchLatencySample
		for _, obs := range bm.LatencyObservations {
			if obs.Seq > prev.lastLatencySeq {
				newObs = append(newObs, obs)
			}
		}
		if len(newObs) == 0 {
			prev.latencySamples = curSamples
			prev.latencyNanosSum = curNanos
			return
		}

		items := make([]observabilityruntime.GeneratedMetricBatchItem, 0, len(newObs))

		// If more batches completed than the ring buffer capacity between polls,
		// account for the evicted prefix using the atomic snapshot sum/count delta
		// before emitting every retained per-batch observation individually.
		if newObs[0].Seq > prev.lastLatencySeq+1 {
			evictedCount := newObs[0].Seq - 1 - prev.lastLatencySeq
			var keptNanos uint64
			for _, obs := range newObs {
				keptNanos += obs.DurationNanos
			}
			deltaNanos := curNanos - prev.latencyNanosSum
			if deltaNanos >= keptNanos && evictedCount > 0 {
				emitCount := evictedCount
				if emitCount > maxEvictedLatencyObservations {
					emitCount = maxEvictedLatencyObservations
				}
				evictedMs := float64(deltaNanos-keptNanos) / float64(emitCount) / float64(time.Millisecond)
				if evictedMs < 0 {
					evictedMs = 0
				}
				for i := uint64(0); i < emitCount; i++ {
					items = append(items, auditSinkDeliveryLatencyMetricItem(
						ctx, observedAt, generation, sinkKind, sinkName,
						false, 0, false, 0, evictedMs,
					))
				}
			}
		}

		for _, obs := range newObs {
			ms := float64(obs.DurationNanos) / float64(time.Millisecond)
			if ms < 0 {
				ms = 0
			}
			items = append(items, auditSinkDeliveryLatencyMetricItem(
				ctx, observedAt, generation, sinkKind, sinkName,
				true, clampInt64Uint(obs.RetryCount),
				obs.StatusCode > 0, clampStatusCode(obs.StatusCode),
				ms,
			))
		}

		if _, err := runtime.RecordGeneratedMetricBatch(ctx, items); err == nil {
			prev.lastLatencySeq = newObs[len(newObs)-1].Seq
			prev.latencySamples = curSamples
			prev.latencyNanosSum = curNanos
		}
		return
	}

	// Only emit from cumulative counters when exactly one batch completed
	// (no multi-batch averaging that would distort the histogram distribution).
	deltaSamples := curSamples - prev.latencySamples
	deltaNanos := curNanos - prev.latencyNanosSum
	switch deltaSamples {
	case 1:
		ms := float64(deltaNanos) / float64(time.Millisecond)
		if ms < 0 {
			ms = 0
		}
		item := auditSinkDeliveryLatencyMetricItem(
			ctx, observedAt, generation, sinkKind, sinkName,
			false, 0, false, 0, ms,
		)
		if _, err := runtime.RecordGeneratedMetricBatch(
			ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
		); err == nil {
			prev.latencySamples = curSamples
			prev.latencyNanosSum = curNanos
		}
	case 0:
		prev.latencySamples = curSamples
		prev.latencyNanosSum = curNanos
	}
}

func metricFamilyEnabled(
	ctx context.Context,
	runtime exporterHealthMetricV8Runtime,
	family string,
) bool {
	enabled, err := runtime.GeneratedMetricFamilyEnabled(ctx, observability.EventName(family))
	return err == nil && enabled
}

func auditSinkCircuitStateNumber(state delivery.CircuitState) int64 {
	switch state {
	case delivery.CircuitOpen:
		return 1
	case delivery.CircuitHalfOpen:
		return 2
	default:
		return 0
	}
}

func clampInt64Uint(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func clampStatusCode(code int) int64 {
	if code < 0 || code > 999 {
		return 0
	}
	return int64(code)
}

func optionalInt64(present bool, v int64) observability.Optional[int64] {
	if !present {
		return observability.Absent[int64]()
	}
	return observability.Present(v)
}

func auditSinkFailuresMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName, reason string,
	value int64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkFailures),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkFailures(
				observability.MetricDefenseClawAuditSinkFailuresInput{
					Envelope:                    envelope,
					Value:                       value,
					DefenseClawMetricSinkKind:   observability.Present(sinkKind),
					DefenseClawMetricSinkName:   observability.Present(sinkName),
					DefenseClawMetricSinkReason: observability.Present(reason),
				},
			)
		},
	)
}

func auditSinkBatchesDeliveredMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	hasRetry bool, retryCount int64,
	hasStatus bool, statusCode int64,
	value int64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDelivered),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkBatchesDelivered(
				observability.MetricDefenseClawAuditSinkBatchesDeliveredInput{
					Envelope:                    envelope,
					Value:                       value,
					DefenseClawMetricKind:       observability.Present(sinkKind),
					DefenseClawMetricSink:       observability.Present(sinkName),
					DefenseClawMetricRetryCount: optionalInt64(hasRetry, retryCount),
					DefenseClawMetricStatusCode: optionalInt64(hasStatus, statusCode),
				},
			)
		},
	)
}

func auditSinkBatchesDroppedMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	hasRetry bool, retryCount int64,
	hasStatus bool, statusCode int64,
	value int64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDropped),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkBatchesDropped(
				observability.MetricDefenseClawAuditSinkBatchesDroppedInput{
					Envelope:                    envelope,
					Value:                       value,
					DefenseClawMetricKind:       observability.Present(sinkKind),
					DefenseClawMetricSink:       observability.Present(sinkName),
					DefenseClawMetricRetryCount: optionalInt64(hasRetry, retryCount),
					DefenseClawMetricStatusCode: optionalInt64(hasStatus, statusCode),
				},
			)
		},
	)
}

func auditSinkDeliveryLatencyMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	hasRetry bool, retryCount int64,
	hasStatus bool, statusCode int64,
	valueMs float64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkDeliveryLatency),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkDeliveryLatency(
				observability.MetricDefenseClawAuditSinkDeliveryLatencyInput{
					Envelope:                    envelope,
					Value:                       valueMs,
					DefenseClawMetricKind:       observability.Present(sinkKind),
					DefenseClawMetricSink:       observability.Present(sinkName),
					DefenseClawMetricRetryCount: optionalInt64(hasRetry, retryCount),
					DefenseClawMetricStatusCode: optionalInt64(hasStatus, statusCode),
				},
			)
		},
	)
}

func auditSinkQueueDepthMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	delta int64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkQueueDepth),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkQueueDepth(
				observability.MetricDefenseClawAuditSinkQueueDepthInput{
					Envelope:                  envelope,
					Value:                     delta,
					DefenseClawMetricSinkKind: observability.Present(sinkKind),
					DefenseClawMetricSinkName: observability.Present(sinkName),
				},
			)
		},
	)
}

func auditSinkCircuitStateMetricItem(
	ctx context.Context,
	observedAt time.Time,
	generation uint64,
	sinkKind, sinkName string,
	delta int64,
) observabilityruntime.GeneratedMetricBatchItem {
	return newGatewayGeneratedMetricItem(
		ctx, observedAt, observability.SourceSystem, "", sidecarCapacityV8Producer,
		observability.EventName(observability.TelemetryInstrumentDefenseClawAuditSinkCircuitState),
		func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			if envelope.Provenance.ConfigGeneration < 0 ||
				uint64(envelope.Provenance.ConfigGeneration) != generation {
				return observability.Record{}, fmt.Errorf("gateway: audit sink metric generation changed")
			}
			return builder.BuildMetricDefenseClawAuditSinkCircuitState(
				observability.MetricDefenseClawAuditSinkCircuitStateInput{
					Envelope:                  envelope,
					Value:                     delta,
					DefenseClawMetricSinkKind: observability.Present(sinkKind),
					DefenseClawMetricSinkName: observability.Present(sinkName),
				},
			)
		},
	)
}
