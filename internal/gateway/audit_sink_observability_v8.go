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

type auditSinkSourceCounters struct {
	failed           uint64
	batchesDelivered uint64
	batchesDropped   uint64
	latencyNanosSum  uint64
	latencySamples   uint64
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

		// Per-source counters and latency histogram.
		for _, source := range destination.Sources {
			signal := observability.Signal(source.Signal)
			if source.Generation != health.Generation || source.Destination != destination.Name ||
				!observability.IsSignal(signal) {
				continue
			}
			key := exporterHealthMetricKey{destination: destination.Name, signal: signal}
			prev := s.auditSinkSourceCounters[key]
			retryCount := clampInt64Uint(source.BatchMetrics.LastRetryCount)
			statusCode := clampStatusCode(source.BatchMetrics.LastStatusCode)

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

			if deliveredEnabled {
				curDelivered := source.BatchMetrics.BatchesDelivered
				if curDelivered == 0 && source.Counters.Delivered > 0 {
					curDelivered = source.Counters.Delivered
				}
				prevDelivered := prev.batchesDelivered
				if curDelivered < prevDelivered {
					prevDelivered = 0
				}
				if delta := curDelivered - prevDelivered; delta > 0 {
					item := auditSinkBatchesDeliveredMetricItem(
						ctx, observedAt, health.Generation, sinkKind, destination.Name,
						retryCount, statusCode, clampInt64Uint(delta),
					)
					if _, err := runtime.RecordGeneratedMetricBatch(
						ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
					); err == nil {
						prev.batchesDelivered = prevDelivered + delta
					}
				} else {
					prev.batchesDelivered = curDelivered
				}
			}

			if droppedEnabled {
				curDropped := source.BatchMetrics.BatchesDropped
				if curDropped == 0 {
					curDropped = source.Counters.Dropped + source.Counters.Rejected
				}
				prevDropped := prev.batchesDropped
				if curDropped < prevDropped {
					prevDropped = 0
				}
				if delta := curDropped - prevDropped; delta > 0 {
					item := auditSinkBatchesDroppedMetricItem(
						ctx, observedAt, health.Generation, sinkKind, destination.Name,
						retryCount, statusCode, clampInt64Uint(delta),
					)
					if _, err := runtime.RecordGeneratedMetricBatch(
						ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
					); err == nil {
						prev.batchesDropped = prevDropped + delta
					}
				} else {
					prev.batchesDropped = curDropped
				}
			}

			if latencyEnabled {
				curSamples := source.BatchMetrics.LatencySamples
				curNanos := source.BatchMetrics.LatencyNanosSum
				prevSamples := prev.latencySamples
				prevNanos := prev.latencyNanosSum
				if curSamples < prevSamples || curNanos < prevNanos {
					prevSamples = 0
					prevNanos = 0
				}
				if sampleDelta := curSamples - prevSamples; sampleDelta > 0 {
					avgMs := float64(curNanos-prevNanos) / float64(sampleDelta) / float64(time.Millisecond)
					if math.IsNaN(avgMs) || math.IsInf(avgMs, 0) || avgMs < 0 {
						avgMs = 0
					}
					item := auditSinkDeliveryLatencyMetricItem(
						ctx, observedAt, health.Generation, sinkKind, destination.Name,
						retryCount, statusCode, avgMs,
					)
					if _, err := runtime.RecordGeneratedMetricBatch(
						ctx, []observabilityruntime.GeneratedMetricBatchItem{item},
					); err == nil {
						prev.latencySamples = curSamples
						prev.latencyNanosSum = curNanos
					}
				}
			}

			s.auditSinkSourceCounters[key] = prev
		}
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
	retryCount, statusCode, value int64,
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
					DefenseClawMetricRetryCount: observability.Present(retryCount),
					DefenseClawMetricStatusCode: observability.Present(statusCode),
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
	retryCount, statusCode, value int64,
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
					DefenseClawMetricRetryCount: observability.Present(retryCount),
					DefenseClawMetricStatusCode: observability.Present(statusCode),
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
	retryCount, statusCode int64,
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
					DefenseClawMetricRetryCount: observability.Present(retryCount),
					DefenseClawMetricStatusCode: observability.Present(statusCode),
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
