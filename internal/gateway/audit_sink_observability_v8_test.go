// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
)

func TestAuditSinkMetricsRecordAllSixInstrumentsAcrossLifecycle(t *testing.T) {
	runtime, capture := newProxyGeneratedMetricRuntime(t)
	graph := runtime.Active()
	wrapper := &capacityHealthRuntime{Runtime: runtime}
	sidecar := &Sidecar{}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// Tick 1: healthy Splunk HEC sink delivers 2 batches (1 retry, HTTP 200, avg 12.5ms) with queue depth 3, circuit closed.
	// Local SQLite is also present and must be ignored (not a remote audit sink).
	snap1 := observabilityruntime.DestinationHealthSnapshot{
		Generation: graph.Generation(),
		PlanDigest: graph.Digest(),
		Destinations: []observabilityruntime.DestinationHealth{
			{
				Name:    "local-sqlite",
				Kind:    config.ObservabilityV8DestinationLocalSQLite,
				Enabled: true,
			},
			{
				Name:         "hecsink",
				Kind:         config.ObservabilityV8DestinationSplunkHEC,
				Enabled:      true,
				Signals:      []observability.Signal{observability.SignalLogs},
				CircuitState: delivery.CircuitClosed,
				Queue:        &delivery.QueueSnapshot{Items: 3, MaxItems: 100, MaxBytes: 1024},
				Sources: []delivery.HealthSnapshot{{
					Destination:  "hecsink",
					Generation:   graph.Generation(),
					Signal:       string(observability.SignalLogs),
					State:        delivery.HealthHealthy,
					CircuitState: delivery.CircuitClosed,
					Counters:     delivery.Counters{Accepted: 10, Delivered: 10},
					BatchMetrics: delivery.BatchMetricsSnapshot{
						BatchesDelivered: 2,
						LatencyNanosSum:  uint64(25 * time.Millisecond),
						LatencySamples:   2,
						LastRetryCount:   1,
						LastStatusCode:   200,
					},
				}},
			},
		},
	}
	sidecar.recordAuditSinkHealthMetricsV8(t.Context(), now, wrapper, snap1)

	// Tick 2: sink fails 3 times, drops 1 batch (HTTP 503), queue grows to 7 (+4), circuit opens (0 -> 1 = +1).
	snap2 := snap1
	snap2.Destinations = []observabilityruntime.DestinationHealth{{
		Name:         "hecsink",
		Kind:         config.ObservabilityV8DestinationSplunkHEC,
		Enabled:      true,
		Signals:      []observability.Signal{observability.SignalLogs},
		CircuitState: delivery.CircuitOpen,
		Queue:        &delivery.QueueSnapshot{Items: 7, MaxItems: 100, MaxBytes: 1024},
		Sources: []delivery.HealthSnapshot{{
			Destination:     "hecsink",
			Generation:      graph.Generation(),
			Signal:          string(observability.SignalLogs),
			State:           delivery.HealthFailing,
			Reason:          string(delivery.HealthReasonCircuitOpen),
			CircuitState:    delivery.CircuitOpen,
			LastFailureCode: delivery.FailureCodeConnectionFailed,
			Counters:        delivery.Counters{Accepted: 15, Delivered: 10, Failed: 3, Dropped: 5},
			BatchMetrics: delivery.BatchMetricsSnapshot{
				BatchesDelivered: 2,
				BatchesDropped:   1,
				LatencyNanosSum:  uint64(25 * time.Millisecond),
				LatencySamples:   2,
				LastRetryCount:   2,
				LastStatusCode:   503,
			},
		}},
	}}
	sidecar.recordAuditSinkHealthMetricsV8(t.Context(), now.Add(15*time.Second), wrapper, snap2)

	// Tick 3: circuit enters half-open (1 -> 2 = +1), queue drains to 2 (-5).
	snap3 := snap2
	snap3.Destinations = []observabilityruntime.DestinationHealth{{
		Name:         "hecsink",
		Kind:         config.ObservabilityV8DestinationSplunkHEC,
		Enabled:      true,
		Signals:      []observability.Signal{observability.SignalLogs},
		CircuitState: delivery.CircuitHalfOpen,
		Queue:        &delivery.QueueSnapshot{Items: 2, MaxItems: 100, MaxBytes: 1024},
		Sources: []delivery.HealthSnapshot{{
			Destination:  "hecsink",
			Generation:   graph.Generation(),
			Signal:       string(observability.SignalLogs),
			State:        delivery.HealthDegraded,
			CircuitState: delivery.CircuitHalfOpen,
			Counters:     delivery.Counters{Accepted: 15, Delivered: 10, Failed: 3, Dropped: 5},
			BatchMetrics: snap2.Destinations[0].Sources[0].BatchMetrics,
		}},
	}}
	sidecar.recordAuditSinkHealthMetricsV8(t.Context(), now.Add(30*time.Second), wrapper, snap3)

	// Tick 4: recovery — circuit closes (2 -> 0 = -2), queue drains to 0 (-2), 1 more batch delivered (4ms, HTTP 200).
	snap4 := snap3
	snap4.Destinations = []observabilityruntime.DestinationHealth{{
		Name:         "hecsink",
		Kind:         config.ObservabilityV8DestinationSplunkHEC,
		Enabled:      true,
		Signals:      []observability.Signal{observability.SignalLogs},
		CircuitState: delivery.CircuitClosed,
		Queue:        &delivery.QueueSnapshot{Items: 0, MaxItems: 100, MaxBytes: 1024},
		Sources: []delivery.HealthSnapshot{{
			Destination:  "hecsink",
			Generation:   graph.Generation(),
			Signal:       string(observability.SignalLogs),
			State:        delivery.HealthHealthy,
			CircuitState: delivery.CircuitClosed,
			Counters:     delivery.Counters{Accepted: 17, Delivered: 12, Failed: 3, Dropped: 5},
			BatchMetrics: delivery.BatchMetricsSnapshot{
				BatchesDelivered: 3,
				BatchesDropped:   1,
				LatencyNanosSum:  uint64(29 * time.Millisecond),
				LatencySamples:   3,
				LastRetryCount:   0,
				LastStatusCode:   200,
			},
		}},
	}}
	sidecar.recordAuditSinkHealthMetricsV8(t.Context(), now.Add(45*time.Second), wrapper, snap4)

	metrics := capture.metricSnapshot()

	// Verify local-sqlite never appeared in any audit.sink metric.
	for _, m := range metrics {
		attrs := m.Attributes()
		if attrs["defenseclaw.metric.sink"] == "local-sqlite" || attrs["defenseclaw.metric.sink.name"] == "local-sqlite" {
			t.Fatalf("local-sqlite must not be recorded as a remote audit sink: %s %v", m.Descriptor().Name, attrs)
		}
	}

	// 1. defenseclaw.audit.sink.batches.delivered: deltas [2, 1]
	delivered := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDelivered)
	if len(delivered) != 2 {
		t.Fatalf("batches.delivered points=%d want=2", len(delivered))
	}
	for i, want := range []int64{2, 1} {
		if v, ok := delivered[i].Value().Int64(); !ok || v != want {
			t.Fatalf("batches.delivered[%d]=%d/%v want=%d", i, v, ok, want)
		}
		attrs := delivered[i].Attributes()
		if attrs["defenseclaw.metric.kind"] != "splunk_hec" || attrs["defenseclaw.metric.sink"] != "hecsink" {
			t.Fatalf("batches.delivered[%d] attrs=%v", i, attrs)
		}
	}

	// 2. defenseclaw.audit.sink.batches.dropped: delta [1] with status 503, retry 2
	dropped := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDropped)
	if len(dropped) != 1 {
		t.Fatalf("batches.dropped points=%d want=1", len(dropped))
	}
	if v, ok := dropped[0].Value().Int64(); !ok || v != 1 {
		t.Fatalf("batches.dropped=%d/%v want=1", v, ok)
	}
	if attrs := dropped[0].Attributes(); attrs["defenseclaw.metric.kind"] != "splunk_hec" ||
		attrs["defenseclaw.metric.sink"] != "hecsink" ||
		attrs["defenseclaw.metric.status_code"] != json.Number("503") ||
		attrs["defenseclaw.metric.retry_count"] != json.Number("2") {
		t.Fatalf("batches.dropped attrs=%v", attrs)
	}

	// 3. defenseclaw.audit.sink.failures: delta [3] with reason circuit_open
	failures := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkFailures)
	if len(failures) != 1 {
		t.Fatalf("sink.failures points=%d want=1", len(failures))
	}
	if v, ok := failures[0].Value().Int64(); !ok || v != 3 {
		t.Fatalf("sink.failures=%d/%v want=3", v, ok)
	}
	if attrs := failures[0].Attributes(); attrs["defenseclaw.metric.sink.kind"] != "splunk_hec" ||
		attrs["defenseclaw.metric.sink.name"] != "hecsink" ||
		attrs["defenseclaw.metric.sink.reason"] != string(delivery.HealthReasonCircuitOpen) {
		t.Fatalf("sink.failures attrs=%v", attrs)
	}

	// 4. defenseclaw.audit.sink.delivery.latency: [12.5, 4.0] ms
	latency := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkDeliveryLatency)
	if len(latency) != 2 {
		t.Fatalf("delivery.latency points=%d want=2", len(latency))
	}
	for i, want := range []float64{12.5, 4.0} {
		if v, ok := latency[i].Value().Double(); !ok || v != want {
			t.Fatalf("delivery.latency[%d]=%f/%v want=%f", i, v, ok, want)
		}
	}

	// 5. defenseclaw.audit.sink.queue.depth: UpDownCounter deltas [+3, +4, -5, -2] -> net sum 0
	qdepth := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkQueueDepth)
	wantQDeltas := []int64{3, 4, -5, -2}
	if len(qdepth) != len(wantQDeltas) {
		t.Fatalf("queue.depth points=%d want=%d", len(qdepth), len(wantQDeltas))
	}
	var qSum int64
	for i, want := range wantQDeltas {
		v, ok := qdepth[i].Value().Int64()
		if !ok || v != want {
			t.Fatalf("queue.depth[%d]=%d/%v want=%d", i, v, ok, want)
		}
		qSum += v
	}
	if qSum != 0 {
		t.Fatalf("queue.depth net UpDownCounter sum=%d want=0", qSum)
	}

	// 6. defenseclaw.audit.sink.circuit.state: UpDownCounter deltas [0, +1, +1, -2] -> net sum 0
	circuit := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkCircuitState)
	wantCDeltas := []int64{0, 1, 1, -2}
	if len(circuit) != len(wantCDeltas) {
		t.Fatalf("circuit.state points=%d want=%d", len(circuit), len(wantCDeltas))
	}
	var cSum int64
	for i, want := range wantCDeltas {
		v, ok := circuit[i].Value().Int64()
		if !ok || v != want {
			t.Fatalf("circuit.state[%d]=%d/%v want=%d", i, v, ok, want)
		}
		cSum += v
	}
	if cSum != 0 {
		t.Fatalf("circuit.state net UpDownCounter sum=%d want=0", cSum)
	}
}

func TestAuditSinkMetricsRespectSecureClientAndDisabledBucket(t *testing.T) {
	// 1. Secure Client invariance: emit nothing when ManagedEnterpriseActive is true.
	old := ManagedEnterpriseActive()
	SetManagedEnterpriseActive(true)
	t.Cleanup(func() { SetManagedEnterpriseActive(old) })

	runtime, capture := newProxyGeneratedMetricRuntime(t)
	graph := runtime.Active()
	wrapper := &capacityHealthRuntime{Runtime: runtime}
	snap := observabilityruntime.DestinationHealthSnapshot{
		Generation: graph.Generation(),
		PlanDigest: graph.Digest(),
		Destinations: []observabilityruntime.DestinationHealth{{
			Name:         "hecsink",
			Kind:         config.ObservabilityV8DestinationSplunkHEC,
			Enabled:      true,
			CircuitState: delivery.CircuitOpen,
			Queue:        &delivery.QueueSnapshot{Items: 2, MaxItems: 10, MaxBytes: 1024},
			Sources: []delivery.HealthSnapshot{{
				Destination: "hecsink", Generation: graph.Generation(), Signal: string(observability.SignalLogs),
				Counters: delivery.Counters{Failed: 1, Dropped: 1},
			}},
		}},
	}
	(&Sidecar{}).recordAuditSinkHealthMetricsV8(t.Context(), time.Now().UTC(), wrapper, snap)
	if got := capture.metricSnapshot(); len(got) != 0 {
		t.Fatalf("Secure Client recorded %d audit sink metrics, want 0", len(got))
	}

	// 2. Disabled platform.health metrics: emit nothing (cost=0 when off).
	SetManagedEnterpriseActive(false)
	disabled := false
	disabledRuntime, disabledCapture := newProxyGeneratedTraceRuntimeWithPolicies(
		t, "always_on", config.ObservabilityV8BucketPolicySource{},
		map[observability.Bucket]config.ObservabilityV8BucketPolicySource{
			observability.BucketPlatformHealth: {
				Collect: config.ObservabilityV8CollectSource{Metrics: &disabled},
			},
		},
	)
	(&Sidecar{}).recordAuditSinkHealthMetricsV8(t.Context(), time.Now().UTC(), &capacityHealthRuntime{Runtime: disabledRuntime}, snap)
	if got := disabledCapture.metricSnapshot(); len(got) != 0 {
		t.Fatalf("disabled platform.health recorded %d audit sink metrics, want 0", len(got))
	}
}

type stubDeliveryAdapter struct {
	fn func(context.Context, delivery.Batch) delivery.DeliveryResult
}

func (a stubDeliveryAdapter) EncodedSize(sizes []int) (int, bool) {
	total := 0
	for _, s := range sizes {
		total += s
	}
	return total, true
}

func (a stubDeliveryAdapter) Deliver(ctx context.Context, batch delivery.Batch) delivery.DeliveryResult {
	return a.fn(ctx, batch)
}

func TestAuditSinkMetricsEndToEndWithRealDispatcher(t *testing.T) {
	runtime, capture := newProxyGeneratedMetricRuntime(t)
	graph := runtime.Active()

	disp, err := delivery.NewDispatcher(delivery.Config{
		Destination:    "hecsink",
		Generation:     graph.Generation(),
		Signal:         string(observability.SignalLogs),
		Enabled:        true,
		MaxQueueItems:  16,
		MaxQueueBytes:  65536,
		MaxBatchItems:  4,
		MaxBatchBytes:  65536,
		ScheduledDelay: time.Millisecond,
		AttemptTimeout: time.Second,
		Retry:          delivery.RetryPolicy{MaxAttempts: 1},
	}, stubDeliveryAdapter{fn: func(context.Context, delivery.Batch) delivery.DeliveryResult {
		time.Sleep(2 * time.Millisecond)
		return delivery.DeliveryResult{Outcome: delivery.OutcomeDelivered, StatusCode: 200}
	}})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	disp.Activate()
	defer func() { _ = disp.Close(context.Background()) }()

	payload, err := delivery.NewPayload([]byte(`{"ok":true}`), delivery.RoutingIdentity{
		RecordID: "rec-1", Bucket: "model.io",
		Signal: string(observability.SignalLogs), EventName: "model.response",
	})
	if err != nil {
		t.Fatalf("NewPayload: %v", err)
	}
	if res := disp.Enqueue(payload); res.Disposition != delivery.EnqueueAccepted {
		t.Fatalf("Enqueue=%+v", res)
	}
	if err := disp.Flush(t.Context()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	srcSnap := disp.DeliveryHealthSnapshot()
	if srcSnap.BatchMetrics.BatchesDelivered != 1 || srcSnap.BatchMetrics.LatencySamples != 1 || srcSnap.BatchMetrics.LastStatusCode != 200 {
		t.Fatalf("unexpected dispatcher BatchMetrics: %+v", srcSnap.BatchMetrics)
	}

	wrapper := &capacityHealthRuntime{Runtime: runtime}
	health := observabilityruntime.DestinationHealthSnapshot{
		Generation: graph.Generation(),
		PlanDigest: graph.Digest(),
		Destinations: []observabilityruntime.DestinationHealth{{
			Name:         "hecsink",
			Kind:         config.ObservabilityV8DestinationSplunkHEC,
			Enabled:      true,
			Signals:      []observability.Signal{observability.SignalLogs},
			CircuitState: srcSnap.CircuitState,
			Queue:        srcSnap.Queue,
			Sources:      []delivery.HealthSnapshot{srcSnap},
		}},
	}
	(&Sidecar{}).recordAuditSinkHealthMetricsV8(t.Context(), time.Now().UTC(), wrapper, health)

	metrics := capture.metricSnapshot()
	if got := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkBatchesDelivered); len(got) != 1 {
		t.Fatalf("batches.delivered=%d want=1", len(got))
	}
	lat := generatedMetricByName(metrics, observability.TelemetryInstrumentDefenseClawAuditSinkDeliveryLatency)
	if len(lat) != 1 {
		t.Fatalf("delivery.latency=%d want=1", len(lat))
	}
	if ms, ok := lat[0].Value().Double(); !ok || ms <= 0 {
		t.Fatalf("delivery.latency=%f/%v want > 0ms", ms, ok)
	}
}
