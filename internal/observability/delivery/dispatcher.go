// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package delivery

import (
	"cmp"
	"context"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/observability"
)

const (
	maxQueueItems          = 65_536
	maxQueueBytes          = 256 * 1024 * 1024
	maxBatchItems          = 8_192
	maxBatchBytes          = 64 * 1024 * 1024
	maxAttempts            = 32
	maxBatchLatencySamples = 256
	maxBatchOutcomeKeys    = 64
)

type atomicCounters struct {
	accepted  atomic.Uint64
	delivered atomic.Uint64
	retried   atomic.Uint64
	dropped   atomic.Uint64
	rejected  atomic.Uint64
	failed    atomic.Uint64
}

type dispatcherBatchStats struct {
	batchesDelivered   uint64
	batchesDropped     uint64
	latencyNanosSum    uint64
	latencySamples     uint64
	lastRetryCount     uint64
	lastStatusCode     int
	deliveredByOutcome map[BatchOutcomeKey]uint64
	droppedByOutcome   map[BatchOutcomeKey]uint64
	latencyRing        [maxBatchLatencySamples]BatchLatencySample
	latencyHead        int
	latencyCount       int
}

// Dispatcher is one destination's generation-owned queue and worker. NewDispatcher
// performs no I/O and starts no goroutine; Activate publishes intake and starts
// the worker after the containing runtime graph becomes active.
type Dispatcher struct {
	config  Config
	adapter Adapter

	rootContext context.Context
	cancelRoot  context.CancelFunc

	lifecycleMu     sync.Mutex
	activated       bool
	accepting       bool
	intakeStopped   bool
	closeStarted    bool
	workerStarted   bool
	observerStarted bool

	queueMu       sync.Mutex
	pending       []Payload
	chargedItems  int
	chargedBytes  int
	inFlightItems int
	inFlightBytes int
	wake          chan struct{}
	flushNotify   chan struct{}

	workerDone     chan struct{}
	workerDoneOnce sync.Once

	healthMu            sync.Mutex
	health              HealthState
	healthReason        HealthReason
	circuitState        CircuitState
	consecutiveFailures uint64
	circuitOpenUntil    time.Time
	lastFailureClass    FailureClass
	lastFailureCode     FailureCode
	lastSuccess         time.Time
	lastFailure         time.Time
	healthSequence      uint64
	pendingTransition   *HealthTransition
	healthNotify        chan struct{}
	observerStop        chan struct{}
	observerDone        chan struct{}
	observerStopOnce    sync.Once
	observerDoneOnce    sync.Once

	batchMu    sync.Mutex
	batchStats dispatcherBatchStats

	counters  atomicCounters
	completed atomic.Uint64
	// flushTarget is the highest accepted count a pending Flush waits for.
	// While completed is below it the worker skips the scheduled batch delay,
	// so a flush (and the gateway's bounded shutdown flush) does not sit out
	// a 5 s batch window behind a just-enqueued record (GAP-2538).
	flushTarget atomic.Uint64
	now         func() time.Time
}

// NewDispatcher validates limits and snapshots configuration without touching
// the destination. Enabled dispatchers begin in initializing; disabled ones
// remain disabled and own no worker.
func NewDispatcher(config Config, adapter Adapter) (*Dispatcher, error) {
	if !observability.IsStableToken(config.Destination) || config.ObserverInterval < 0 ||
		(config.Signal != "" && !observability.IsSignal(observability.Signal(config.Signal))) {
		return nil, newError(ErrorInvalidConfig)
	}
	circuit, ok := normalizedCircuitPolicy(config.Circuit)
	if !ok {
		return nil, newError(ErrorInvalidConfig)
	}
	config.Circuit = circuit
	if nilDeliveryDependency(config.Observer) {
		config.Observer = nil
	}
	if config.Enabled && !validEnabledConfig(config, adapter) {
		return nil, newError(ErrorInvalidConfig)
	}
	rootContext, cancelRoot := context.WithCancel(context.Background())
	health := HealthDisabled
	if config.Enabled {
		health = HealthInitializing
	}
	return &Dispatcher{
		config: config, adapter: adapter,
		rootContext: rootContext, cancelRoot: cancelRoot,
		wake: make(chan struct{}, 1), flushNotify: make(chan struct{}, 1),
		workerDone: make(chan struct{}),
		health:     health, circuitState: CircuitClosed, healthNotify: make(chan struct{}, 1),
		observerStop: make(chan struct{}), observerDone: make(chan struct{}),
		now: time.Now,
	}, nil
}

func validEnabledConfig(config Config, adapter Adapter) bool {
	return !nilDeliveryDependency(adapter) &&
		config.MaxQueueItems > 0 && config.MaxQueueItems <= maxQueueItems &&
		config.MaxQueueBytes > 0 && config.MaxQueueBytes <= maxQueueBytes &&
		config.MaxBatchItems > 0 && config.MaxBatchItems <= maxBatchItems &&
		config.MaxBatchItems <= config.MaxQueueItems &&
		config.MaxBatchBytes > 0 && config.MaxBatchBytes <= maxBatchBytes &&
		config.ScheduledDelay >= 0 && config.AttemptTimeout > 0 &&
		config.Retry.MaxAttempts > 0 && config.Retry.MaxAttempts <= maxAttempts &&
		config.Retry.InitialBackoff >= 0 && config.Retry.MaxBackoff >= 0 &&
		config.Retry.InitialBackoff <= config.Retry.MaxBackoff
}

func nilDeliveryDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

// Activate implements runtimegraph.Component. It is infallible, nonblocking,
// and idempotent. All adapter initialization belongs in its factory/Prepare.
func (dispatcher *Dispatcher) Activate() {
	if dispatcher == nil {
		return
	}
	dispatcher.lifecycleMu.Lock()
	if dispatcher.activated || dispatcher.closeStarted {
		dispatcher.lifecycleMu.Unlock()
		return
	}
	dispatcher.activated = true
	if !dispatcher.config.Enabled {
		dispatcher.lifecycleMu.Unlock()
		return
	}
	dispatcher.accepting = !dispatcher.intakeStopped
	dispatcher.workerStarted = true
	dispatcher.observerStarted = true
	dispatcher.lifecycleMu.Unlock()
	if activated, ok := dispatcher.adapter.(ActivatedAdapter); ok {
		activated.AdapterActivated()
	}

	// Publish the initial state before either worker can observe queued work.
	// Otherwise an immediate delivery failure can transition to failing and then
	// be overwritten by the later activated transition.
	if dispatcher.intakeIsStopped() {
		dispatcher.setHealth(HealthDraining, HealthReasonIntakeStopped)
	} else {
		dispatcher.setOperationalHealth(HealthHealthy, HealthReasonActivated)
	}
	go dispatcher.observeHealth()
	go dispatcher.run()
}

// Enqueue snapshots no producer object and performs no destination I/O. It
// accepts or rejects under a short queue lock, then wakes the destination-owned
// worker through a nonblocking signal.
func (dispatcher *Dispatcher) Enqueue(payload Payload) EnqueueResult {
	if dispatcher == nil || !payload.valid() {
		if dispatcher != nil {
			dispatcher.counters.rejected.Add(1)
			dispatcher.recordFailure(dispatcher.nowUTC(), FailureCodeAdapterInputInvalid)
		}
		payload.complete(false)
		return EnqueueResult{Disposition: EnqueueRejected, Reason: ReasonInvalidPayload}
	}
	identity := payload.identity
	if identity.OriginDestination != "" && identity.OriginDestination == dispatcher.config.Destination {
		dispatcher.counters.rejected.Add(1)
		dispatcher.recordFailure(dispatcher.nowUTC(), FailureCodeOriginLoop)
		dispatcher.setOperationalHealth(HealthDegraded, HealthReasonOriginLoop)
		payload.complete(false)
		return EnqueueResult{Disposition: EnqueueRejected, Reason: ReasonOriginLoop}
	}

	dispatcher.lifecycleMu.Lock()
	active := dispatcher.activated && dispatcher.config.Enabled && !dispatcher.closeStarted
	accepting := dispatcher.accepting
	if !active || !accepting {
		dispatcher.lifecycleMu.Unlock()
		dispatcher.counters.rejected.Add(1)
		reason := ReasonInactive
		if active || dispatcher.intakeIsStopped() {
			reason = ReasonIntakeStopped
		}
		payload.complete(false)
		return EnqueueResult{Disposition: EnqueueRejected, Reason: reason}
	}

	dispatcher.queueMu.Lock()
	countFull := dispatcher.chargedItems >= dispatcher.config.MaxQueueItems
	byteFull := payload.Size() > dispatcher.config.MaxQueueBytes-dispatcher.chargedBytes
	if countFull || byteFull {
		dispatcher.queueMu.Unlock()
		dispatcher.lifecycleMu.Unlock()
		dispatcher.counters.dropped.Add(1)
		dispatcher.recordBatchDropped(0, 0)
		dispatcher.recordFailure(dispatcher.nowUTC(), FailureCodeQueueFull)
		dispatcher.setOperationalHealth(HealthDegraded, HealthReasonQueueFull)
		reason := ReasonCountLimit
		if countFull && byteFull {
			reason = ReasonCountAndByteLimit
		} else if byteFull {
			reason = ReasonByteLimit
		}
		payload.complete(false)
		return EnqueueResult{Disposition: EnqueueDropped, Reason: reason}
	}
	if dispatcher.config.LegacyCircuit {
		admitted, halfOpen := dispatcher.admitCircuit(dispatcher.nowUTC())
		if !admitted {
			dispatcher.queueMu.Unlock()
			dispatcher.lifecycleMu.Unlock()
			dispatcher.counters.rejected.Add(1)
			dispatcher.recordBatchDropped(0, 0)
			payload.complete(false)
			return EnqueueResult{Disposition: EnqueueRejected, Reason: ReasonCircuitOpen}
		}
		if halfOpen {
			dispatcher.setOperationalHealth(HealthDegraded, HealthReasonCircuitHalfOpen)
		}
	}
	dispatcher.pending = append(dispatcher.pending, payload)
	dispatcher.chargedItems++
	dispatcher.chargedBytes += payload.Size()
	dispatcher.counters.accepted.Add(1)
	dispatcher.queueMu.Unlock()
	dispatcher.lifecycleMu.Unlock()
	dispatcher.signalWorker()
	return EnqueueResult{Disposition: EnqueueAccepted, Reason: ReasonNone}
}

// StopIntake closes producer admission without waiting for delivery.
func (dispatcher *Dispatcher) StopIntake(context.Context) error {
	if dispatcher == nil {
		return nil
	}
	dispatcher.lifecycleMu.Lock()
	dispatcher.intakeStopped = true
	dispatcher.accepting = false
	activated := dispatcher.activated
	enabled := dispatcher.config.Enabled
	closed := dispatcher.closeStarted
	dispatcher.lifecycleMu.Unlock()
	if activated && enabled && !closed {
		dispatcher.setHealth(HealthDraining, HealthReasonIntakeStopped)
	}
	dispatcher.signalWorker()
	return nil
}

// Flush waits until every payload accepted before this call reaches a terminal
// delivery, rejection, or drop disposition. Unlike Drain it keeps intake open,
// so generation-owned trace processors can implement ForceFlush without making
// the destination unusable for subsequent spans.
func (dispatcher *Dispatcher) Flush(ctx context.Context) error {
	if dispatcher == nil {
		return nil
	}
	if ctx == nil {
		return newError(ErrorInvalidContext)
	}
	target := dispatcher.counters.accepted.Load()
	if dispatcher.completed.Load() < target {
		for {
			current := dispatcher.flushTarget.Load()
			if current >= target || dispatcher.flushTarget.CompareAndSwap(current, target) {
				break
			}
		}
		dispatcher.signalWorker()
	}
	for dispatcher.completed.Load() < target {
		select {
		case <-dispatcher.flushNotify:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Drain stops intake and waits for accepted records and bounded retries. A
// deadline does not silently discard work: callers may retry Drain or call
// Close, which cancels the active attempt and releases retained memory.
func (dispatcher *Dispatcher) Drain(ctx context.Context) error {
	if dispatcher == nil {
		return nil
	}
	if ctx == nil {
		return newError(ErrorInvalidContext)
	}
	_ = dispatcher.StopIntake(ctx)
	dispatcher.lifecycleMu.Lock()
	started := dispatcher.workerStarted
	dispatcher.lifecycleMu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-dispatcher.workerDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close is bounded by ctx, idempotent, and retryable. Its first call cancels
// destination work; a timed-out caller can invoke Close again to observe the
// same worker and observer reaching stopped.
func (dispatcher *Dispatcher) Close(ctx context.Context) error {
	if dispatcher == nil {
		return nil
	}
	if ctx == nil {
		return newError(ErrorInvalidContext)
	}
	_ = dispatcher.StopIntake(ctx)
	dispatcher.lifecycleMu.Lock()
	first := !dispatcher.closeStarted
	dispatcher.closeStarted = true
	dispatcher.accepting = false
	started := dispatcher.workerStarted
	observerStarted := dispatcher.observerStarted
	dispatcher.lifecycleMu.Unlock()
	if first {
		dispatcher.cancelRoot()
		dispatcher.signalWorker()
	}
	if !started {
		dispatcher.finishWorker()
	}
	select {
	case <-dispatcher.workerDone:
	case <-ctx.Done():
		return ctx.Err()
	}

	dispatcher.setHealth(HealthStopped, HealthReasonClosed)
	if observerStarted {
		dispatcher.observerStopOnce.Do(func() { close(dispatcher.observerStop) })
	} else {
		dispatcher.finishObserver()
	}
	select {
	case <-dispatcher.observerDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health returns the current exact destination state.
func (dispatcher *Dispatcher) Health() HealthState {
	if dispatcher == nil {
		return HealthStopped
	}
	dispatcher.healthMu.Lock()
	defer dispatcher.healthMu.Unlock()
	return dispatcher.health
}

// Counters returns an atomic content-free snapshot.
func (dispatcher *Dispatcher) Counters() Counters {
	if dispatcher == nil {
		return Counters{}
	}
	return Counters{
		Accepted: dispatcher.counters.accepted.Load(), Delivered: dispatcher.counters.delivered.Load(),
		Retried: dispatcher.counters.retried.Load(), Dropped: dispatcher.counters.dropped.Load(),
		Rejected: dispatcher.counters.rejected.Load(), Failed: dispatcher.counters.failed.Load(),
	}
}

// QueueUsage includes the in-flight batch because its immutable bytes remain
// charged until a terminal disposition.
func (dispatcher *Dispatcher) QueueUsage() (items, projectedBytes, inFlightItems, inFlightBytes int) {
	if dispatcher == nil {
		return 0, 0, 0, 0
	}
	dispatcher.queueMu.Lock()
	defer dispatcher.queueMu.Unlock()
	return dispatcher.chargedItems, dispatcher.chargedBytes,
		dispatcher.inFlightItems, dispatcher.inFlightBytes
}

// DeliveryHealthSnapshot returns a detached, generation-bound view. It never
// exposes queued payloads or the adapter. Sequential locks avoid coupling the
// queue hot path to health observation while still returning values that were
// all actually observed by this dispatcher.
func (dispatcher *Dispatcher) DeliveryHealthSnapshot() HealthSnapshot {
	if dispatcher == nil {
		return HealthSnapshot{State: HealthStopped}
	}
	dispatcher.healthMu.Lock()
	state := dispatcher.health
	reason := dispatcher.healthReason
	circuitState := dispatcher.circuitState
	consecutiveFailures := dispatcher.consecutiveFailures
	circuitOpenUntil := dispatcher.circuitOpenUntil
	lastFailureClass := dispatcher.lastFailureClass
	lastFailureCode := dispatcher.lastFailureCode
	lastSuccess := dispatcher.lastSuccess
	lastFailure := dispatcher.lastFailure
	dispatcher.healthMu.Unlock()
	if !dispatcher.config.LegacyCircuit && state != HealthStopped && circuitState == CircuitOpen &&
		!dispatcher.nowUTC().Before(circuitOpenUntil) {
		// The cooldown expired, but no producer has supplied a recovery batch.
		// Surface the pending half-open state rather than a stale failed check.
		circuitState = CircuitHalfOpen
		state = HealthDegraded
		reason = HealthReasonCircuitHalfOpen
	}
	// The queue charge and the counters are read in one queueMu section:
	// releaseDropped and abandonPending move a record from the charge to the
	// dropped counter under that lock, so the shutdown loss count, which adds
	// the two, counts each abandoned record once (GAP-1234).
	dispatcher.queueMu.Lock()
	items, bytes := dispatcher.chargedItems, dispatcher.chargedBytes
	inFlightItems, inFlightBytes := dispatcher.inFlightItems, dispatcher.inFlightBytes
	counters := dispatcher.Counters()
	dispatcher.queueMu.Unlock()
	return HealthSnapshot{
		Destination:         dispatcher.config.Destination,
		Generation:          dispatcher.config.Generation,
		Signal:              dispatcher.config.Signal,
		State:               state,
		Reason:              string(reason),
		CircuitState:        circuitState,
		ConsecutiveFailures: consecutiveFailures,
		CircuitOpenUntil:    circuitOpenUntil,
		LastFailureClass:    lastFailureClass,
		LastFailureCode:     lastFailureCode,
		Queue: &QueueSnapshot{
			Items: items, Bytes: bytes,
			InFlightItems: inFlightItems, InFlightBytes: inFlightBytes,
			MaxItems: dispatcher.config.MaxQueueItems, MaxBytes: dispatcher.config.MaxQueueBytes,
		},
		Counters:     counters,
		BatchMetrics: dispatcher.batchMetricsSnapshot(),
		LastSuccess:  lastSuccess, LastFailure: lastFailure,
	}
}

func (dispatcher *Dispatcher) nowUTC() time.Time {
	if dispatcher == nil || dispatcher.now == nil {
		return time.Now().UTC()
	}
	return dispatcher.now().UTC()
}

func (dispatcher *Dispatcher) recordSuccess(at time.Time) {
	if dispatcher == nil || at.IsZero() {
		return
	}
	dispatcher.healthMu.Lock()
	dispatcher.lastSuccess = at.UTC()
	dispatcher.healthMu.Unlock()
}

func (dispatcher *Dispatcher) recordFailure(at time.Time, code FailureCode) {
	if dispatcher == nil || at.IsZero() {
		return
	}
	dispatcher.healthMu.Lock()
	dispatcher.lastFailure = at.UTC()
	dispatcher.lastFailureCode = normalizedFailureCode(code)
	dispatcher.healthMu.Unlock()
}

type circuitDeliveryMode uint8

const (
	circuitDeliveryNormal circuitDeliveryMode = iota
	circuitDeliveryBlocked
	circuitDeliveryProbe
)

// admitCircuit preserves the pre-1.0 producer admission rule for Secure Client.
func (dispatcher *Dispatcher) admitCircuit(now time.Time) (admitted, halfOpen bool) {
	dispatcher.healthMu.Lock()
	defer dispatcher.healthMu.Unlock()
	switch dispatcher.circuitState {
	case CircuitClosed:
		return true, false
	case CircuitOpen:
		if now.Before(dispatcher.circuitOpenUntil) {
			return false, false
		}
		dispatcher.circuitState = CircuitHalfOpen
		return true, true
	case CircuitHalfOpen:
		return false, false
	default:
		return false, false
	}
}

func (dispatcher *Dispatcher) circuitMode(now time.Time) (circuitDeliveryMode, bool) {
	dispatcher.healthMu.Lock()
	defer dispatcher.healthMu.Unlock()
	switch dispatcher.circuitState {
	case CircuitClosed:
		return circuitDeliveryNormal, false
	case CircuitOpen:
		if now.Before(dispatcher.circuitOpenUntil) {
			return circuitDeliveryBlocked, false
		}
		dispatcher.circuitState = CircuitHalfOpen
		return circuitDeliveryProbe, true
	case CircuitHalfOpen:
		return circuitDeliveryProbe, false
	default:
		return circuitDeliveryBlocked, false
	}
}

func (dispatcher *Dispatcher) recordCircuitSuccess() {
	dispatcher.healthMu.Lock()
	dispatcher.circuitState = CircuitClosed
	dispatcher.consecutiveFailures = 0
	dispatcher.circuitOpenUntil = time.Time{}
	dispatcher.healthMu.Unlock()
}

func (dispatcher *Dispatcher) abortCircuitProbe() bool {
	dispatcher.healthMu.Lock()
	defer dispatcher.healthMu.Unlock()
	if dispatcher.circuitState != CircuitHalfOpen {
		return false
	}
	dispatcher.circuitState = CircuitOpen
	return true
}

func (dispatcher *Dispatcher) recordCircuitFailure(class FailureClass, at time.Time) bool {
	dispatcher.healthMu.Lock()
	defer dispatcher.healthMu.Unlock()
	if dispatcher.consecutiveFailures < ^uint64(0) {
		dispatcher.consecutiveFailures++
	}
	dispatcher.lastFailureClass = class
	immediateFailure := class == FailureClassAuthentication ||
		class == FailureClassUnsafeEndpoint
	shouldOpen := dispatcher.circuitState == CircuitHalfOpen ||
		immediateFailure ||
		dispatcher.consecutiveFailures >= uint64(dispatcher.config.Circuit.TransientFailureThreshold)
	if !shouldOpen {
		return false
	}
	dispatcher.circuitState = CircuitOpen
	openDuration := dispatcher.config.Circuit.OpenDuration
	if immediateFailure {
		openDuration = immediateCircuitOpenDurationFor(class)
	}
	dispatcher.circuitOpenUntil = at.UTC().Add(openDuration)
	return true
}

func (dispatcher *Dispatcher) run() {
	defer dispatcher.finishWorker()
	// laneBacklog is set when the previous batch ended at a lane boundary, so
	// the rest of its candidate window has already waited the scheduled delay.
	laneBacklog := false
	for {
		if dispatcher.rootContext.Err() != nil {
			dispatcher.abortCircuitProbe()
			dispatcher.abandonPending()
			return
		}
		if !dispatcher.waitForPending() {
			return
		}
		mode, enteredHalfOpen := dispatcher.circuitMode(dispatcher.nowUTC())
		if enteredHalfOpen {
			dispatcher.setOperationalHealth(HealthDegraded, HealthReasonCircuitHalfOpen)
		}
		if mode == circuitDeliveryBlocked && dispatcher.config.LegacyCircuit {
			payloads := dispatcher.takeCircuitRejectedBatch()
			if len(payloads) > 0 {
				dispatcher.counters.rejected.Add(uint64(len(payloads)))
				dispatcher.release(payloads)
			}
			continue
		}
		if mode == circuitDeliveryBlocked {
			if !dispatcher.waitCircuitCooldown() {
				dispatcher.abandonPending()
				return
			}
			continue
		}
		if mode == circuitDeliveryNormal && !laneBacklog && !dispatcher.waitScheduledDelay() {
			dispatcher.abandonPending()
			return
		}
		var payloads []Payload
		var encodedSize int
		var oversized bool
		var sizeFailure FailureCode
		payloads, encodedSize, oversized, sizeFailure, laneBacklog = dispatcher.takeBatch()
		if len(payloads) == 0 {
			if mode == circuitDeliveryProbe {
				dispatcher.abortCircuitProbe()
			}
			continue
		}
		if oversized {
			dispatcher.counters.failed.Add(1)
			dispatcher.counters.rejected.Add(uint64(len(payloads)))
			now := dispatcher.nowUTC()
			dispatcher.recordFailure(now, sizeFailure)
			reason := HealthReasonDeliveryFailed
			if dispatcher.recordCircuitFailure(FailureClassPermanentPayload, now) {
				reason = HealthReasonCircuitOpen
			}
			dispatcher.setOperationalHealth(HealthFailing, reason)
			dispatcher.release(payloads)
			continue
		}
		if !dispatcher.deliver(payloads, encodedSize, mode == circuitDeliveryProbe) {
			dispatcher.abortCircuitProbe()
			dispatcher.abandonPending()
			return
		}
	}
}

func (dispatcher *Dispatcher) waitForPending() bool {
	for {
		dispatcher.lifecycleMu.Lock()
		dispatcher.queueMu.Lock()
		hasPending := len(dispatcher.pending) > 0
		stopped := dispatcher.intakeStopped || dispatcher.closeStarted
		dispatcher.queueMu.Unlock()
		dispatcher.lifecycleMu.Unlock()
		if hasPending {
			return true
		}
		if stopped {
			return false
		}
		select {
		case <-dispatcher.rootContext.Done():
			return false
		case <-dispatcher.wake:
		}
	}
}

func (dispatcher *Dispatcher) waitScheduledDelay() bool {
	delay := dispatcher.config.ScheduledDelay
	if delay <= 0 || dispatcher.intakeIsStopped() || dispatcher.flushPending() {
		return dispatcher.rootContext.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-dispatcher.rootContext.Done():
			return false
		case <-timer.C:
			return true
		case <-dispatcher.wake:
			if dispatcher.intakeIsStopped() || dispatcher.flushPending() {
				return true
			}
		}
	}
}

// flushPending reports whether a Flush is still waiting for work accepted
// before it was called.
func (dispatcher *Dispatcher) flushPending() bool {
	return dispatcher.completed.Load() < dispatcher.flushTarget.Load()
}

// waitCircuitCooldown keeps accepted work charged and queued until the route
// may probe again. New records can fill the bounded queue; capacity drops are
// counted while mandatory local persistence continues.
// takeCircuitRejectedBatch releases accepted work while the legacy circuit is open.
func (dispatcher *Dispatcher) takeCircuitRejectedBatch() []Payload {
	dispatcher.queueMu.Lock()
	defer dispatcher.queueMu.Unlock()
	limit := len(dispatcher.pending)
	if limit > dispatcher.config.MaxBatchItems {
		limit = dispatcher.config.MaxBatchItems
	}
	if limit == 0 {
		return nil
	}
	payloads := append([]Payload(nil), dispatcher.pending[:limit]...)
	remaining := copy(dispatcher.pending, dispatcher.pending[limit:])
	clear(dispatcher.pending[remaining:])
	dispatcher.pending = dispatcher.pending[:remaining]
	if remaining == 0 {
		dispatcher.pending = nil
	}
	dispatcher.inFlightItems = len(payloads)
	dispatcher.inFlightBytes = 0
	for _, payload := range payloads {
		dispatcher.inFlightBytes += payload.Size()
	}
	return payloads
}

func (dispatcher *Dispatcher) waitCircuitCooldown() bool {
	dispatcher.healthMu.Lock()
	until := dispatcher.circuitOpenUntil
	dispatcher.healthMu.Unlock()
	delay := until.Sub(dispatcher.nowUTC())
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-dispatcher.rootContext.Done():
		return false
	case <-dispatcher.wake:
		return true
	case <-timer.C:
		return true
	}
}

func (dispatcher *Dispatcher) takeBatch() (
	payloads []Payload,
	encodedSize int,
	oversized bool,
	failureCode FailureCode,
	laneBacklog bool,
) {
	dispatcher.queueMu.Lock()
	limit := len(dispatcher.pending)
	if limit > dispatcher.config.MaxBatchItems {
		limit = dispatcher.config.MaxBatchItems
	}
	candidates := append([]Payload(nil), dispatcher.pending[:limit]...)
	dispatcher.queueMu.Unlock()
	candidates = dispatcher.sameLane(candidates)
	laneBacklog = len(candidates) < limit
	limit = len(candidates)

	sizes := make([]int, 0, limit)
	selected := 0
	projectedSize := 0
	for selected < limit {
		nextSize := candidates[selected].Size()
		if projectedSize > intMax-nextSize {
			if selected == 0 {
				selected = 1
				oversized = true
			}
			break
		}
		projectedSize += nextSize
		sizes = append(sizes, nextSize)
		estimate, ok, panicked := dispatcher.encodedSize(sizes)
		if !ok || estimate < projectedSize || estimate > dispatcher.config.MaxBatchBytes {
			failureCode = FailureCodeSizeEstimateRejected
			if panicked {
				failureCode = FailureCodeSizeEstimatorPanic
			}
			sizes = sizes[:len(sizes)-1]
			if selected == 0 {
				selected = 1
				oversized = true
			}
			break
		}
		encodedSize = estimate
		selected++
	}
	if selected == 0 {
		return nil, 0, false, "", false
	}
	payloads = append([]Payload(nil), candidates[:selected]...)
	dispatcher.queueMu.Lock()
	remaining := copy(dispatcher.pending, dispatcher.pending[selected:])
	clear(dispatcher.pending[remaining:])
	dispatcher.pending = dispatcher.pending[:remaining]
	if remaining == 0 {
		dispatcher.pending = nil
	}
	dispatcher.inFlightItems = selected
	dispatcher.inFlightBytes = 0
	for _, payload := range payloads {
		dispatcher.inFlightBytes += payload.Size()
	}
	dispatcher.queueMu.Unlock()
	return payloads, encodedSize, oversized, failureCode, laneBacklog
}

func (dispatcher *Dispatcher) deliver(payloads []Payload, encodedSize int, halfOpen bool) bool {
	items := make([]BatchItem, len(payloads))
	for index := range payloads {
		items[index] = BatchItem{payload: payloads[index]}
	}
	batch := Batch{destination: dispatcher.config.Destination, items: items, encodedSize: encodedSize}
	maxAttempts := dispatcher.config.Retry.MaxAttempts
	if halfOpen {
		maxAttempts = 1
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		attemptContext, cancelAttempt := context.WithTimeout(dispatcher.rootContext, dispatcher.config.AttemptTimeout)
		attemptStart := time.Now()
		result := dispatcher.callAdapter(attemptContext, batch)
		attemptElapsed := time.Since(attemptStart)
		cancelAttempt()
		if dispatcher.rootContext.Err() != nil {
			dispatcher.releaseDropped(payloads)
			return false
		}
		failureCode, validResult := deliveryFailureCode(result)
		if !validResult {
			dispatcher.rejectMalformedResult(payloads, FailureCodeAdapterResultInvalid)
			return true
		}
		switch result.Outcome {
		case OutcomeDelivered:
			if result.DeliveredItems != 0 || result.RejectedItems != 0 {
				dispatcher.rejectMalformedResult(payloads, FailureCodeAdapterResultInvalid)
				return true
			}
			dispatcher.counters.delivered.Add(uint64(len(payloads)))
			dispatcher.recordBatchDelivered(attempt-1, result.StatusCode, attemptElapsed)
			dispatcher.recordSuccess(dispatcher.nowUTC())
			dispatcher.recordCircuitSuccess()
			dispatcher.releaseDelivered(payloads)
			dispatcher.setOperationalHealth(HealthHealthy, HealthReasonRecovered)
			return true
		case OutcomePartial:
			if !validPartialResult(result, len(payloads)) {
				dispatcher.rejectMalformedResult(payloads, FailureCodeAdapterResultInvalid)
				return true
			}
			dispatcher.counters.delivered.Add(uint64(result.DeliveredItems))
			dispatcher.counters.rejected.Add(uint64(result.RejectedItems))
			dispatcher.counters.failed.Add(1)
			dispatcher.recordBatchDelivered(attempt-1, result.StatusCode, attemptElapsed)
			now := dispatcher.nowUTC()
			dispatcher.recordSuccess(now)
			dispatcher.recordFailure(now, failureCode)
			dispatcher.recordCircuitSuccess()
			dispatcher.setOperationalHealth(HealthDegraded, HealthReasonPartial)
			dispatcher.release(payloads)
			return true
		case OutcomeTransient, OutcomeAmbiguous:
			if result.DeliveredItems != 0 || result.RejectedItems != 0 {
				dispatcher.rejectMalformedResult(payloads, FailureCodeAdapterResultInvalid)
				return true
			}
			dispatcher.counters.failed.Add(1)
			now := dispatcher.nowUTC()
			dispatcher.recordFailure(now, failureCode)
			if attempt == maxAttempts {
				reason := HealthReasonDeliveryFailed
				if dispatcher.recordCircuitFailure(FailureClassTransient, now) {
					reason = HealthReasonCircuitOpen
				}
				dispatcher.setOperationalHealth(HealthFailing, reason)
				if dispatcher.config.LegacyCircuit {
					dispatcher.counters.rejected.Add(uint64(len(payloads)))
					dispatcher.recordBatchDropped(attempt-1, result.StatusCode)
					dispatcher.release(payloads)
				} else if dispatcher.config.RetryUntilClosed {
					// Keep the same immutable batch charged while the destination
					// is unavailable. The queue limits bound new intake.
					dispatcher.counters.retried.Add(uint64(len(payloads)))
					if !dispatcher.waitBackoff(attempt) {
						dispatcher.releaseDropped(payloads)
						return false
					}
					for {
						if !dispatcher.waitCircuitCooldown() {
							dispatcher.releaseDropped(payloads)
							return false
						}
						mode, entered := dispatcher.circuitMode(dispatcher.nowUTC())
						if mode == circuitDeliveryBlocked {
							continue
						}
						if mode == circuitDeliveryProbe && entered {
							dispatcher.setOperationalHealth(HealthDegraded, HealthReasonCircuitHalfOpen)
						}
						if mode == circuitDeliveryProbe {
							maxAttempts = 1
						}
						break
					}
					attempt = 0
					continue
				} else {
					dispatcher.releaseDroppedWithMeta(payloads, attempt-1, result.StatusCode)
				}
				return true
			}
			dispatcher.counters.retried.Add(uint64(len(payloads)))
			dispatcher.setOperationalHealth(HealthDegraded, HealthReasonRetryable)
			if !dispatcher.waitBackoff(attempt) {
				dispatcher.releaseDropped(payloads)
				return false
			}
		case OutcomeAuthentication, OutcomePermanentPayload, OutcomeUnsafeEndpoint:
			if result.DeliveredItems != 0 || result.RejectedItems != 0 {
				dispatcher.rejectMalformedResult(payloads, FailureCodeAdapterResultInvalid)
				return true
			}
			dispatcher.counters.rejected.Add(uint64(len(payloads)))
			dispatcher.counters.failed.Add(1)
			dispatcher.recordBatchDropped(attempt-1, result.StatusCode)
			now := dispatcher.nowUTC()
			dispatcher.recordFailure(now, failureCode)
			reason := HealthReasonDeliveryFailed
			if dispatcher.recordCircuitFailure(failureClassForOutcome(result.Outcome), now) {
				reason = HealthReasonCircuitOpen
			}
			dispatcher.setOperationalHealth(HealthFailing, reason)
			dispatcher.release(payloads)
			return true
		default:
			dispatcher.counters.rejected.Add(uint64(len(payloads)))
			dispatcher.counters.failed.Add(1)
			now := dispatcher.nowUTC()
			dispatcher.recordFailure(now, FailureCodeAdapterResultInvalid)
			reason := HealthReasonDeliveryFailed
			if dispatcher.recordCircuitFailure(FailureClassPermanentPayload, now) {
				reason = HealthReasonCircuitOpen
			}
			dispatcher.setOperationalHealth(HealthFailing, reason)
			dispatcher.release(payloads)
			return true
		}
	}
	return true
}

func failureClassForOutcome(outcome DeliveryOutcome) FailureClass {
	switch outcome {
	case OutcomeTransient, OutcomeAmbiguous:
		return FailureClassTransient
	case OutcomeAuthentication:
		return FailureClassAuthentication
	case OutcomeUnsafeEndpoint:
		return FailureClassUnsafeEndpoint
	default:
		return FailureClassPermanentPayload
	}
}

func deliveryFailureCode(result DeliveryResult) (FailureCode, bool) {
	if result.Outcome == OutcomeDelivered {
		return "", result.FailureCode == ""
	}
	switch result.Outcome {
	case OutcomePartial, OutcomeTransient, OutcomeAuthentication,
		OutcomePermanentPayload, OutcomeUnsafeEndpoint, OutcomeAmbiguous:
		if result.FailureCode == "" {
			return FailureCodeUnspecified, true
		}
		return result.FailureCode, IsFailureCode(result.FailureCode)
	default:
		return FailureCodeAdapterResultInvalid, false
	}
}

func normalizedFailureCode(code FailureCode) FailureCode {
	if IsFailureCode(code) {
		return code
	}
	return FailureCodeUnspecified
}

func validPartialResult(result DeliveryResult, batchItems int) bool {
	return batchItems > 1 && result.DeliveredItems > 0 && result.RejectedItems > 0 &&
		result.DeliveredItems <= batchItems && result.RejectedItems <= batchItems-result.DeliveredItems &&
		result.DeliveredItems+result.RejectedItems == batchItems
}

func (dispatcher *Dispatcher) rejectMalformedResult(payloads []Payload, code FailureCode) {
	dispatcher.counters.failed.Add(1)
	dispatcher.counters.rejected.Add(uint64(len(payloads)))
	now := dispatcher.nowUTC()
	dispatcher.recordFailure(now, code)
	reason := HealthReasonDeliveryFailed
	if dispatcher.recordCircuitFailure(FailureClassPermanentPayload, now) {
		reason = HealthReasonCircuitOpen
	}
	dispatcher.setOperationalHealth(HealthFailing, reason)
	dispatcher.release(payloads)
}

func (dispatcher *Dispatcher) encodedSize(sizes []int) (size int, ok bool, panicked bool) {
	defer func() {
		if recover() != nil {
			size, ok, panicked = 0, false, true
		}
	}()
	size, ok = dispatcher.adapter.EncodedSize(sizes)
	return size, ok, false
}

// sameLane keeps the leading candidates in the first candidate's lane. An
// adapter whose lane function panics delivers one payload per batch.
func (dispatcher *Dispatcher) sameLane(candidates []Payload) (lane []Payload) {
	laner, ok := dispatcher.adapter.(BatchLaner)
	if !ok || len(candidates) < 2 {
		return candidates
	}
	defer func() {
		if recover() != nil {
			lane = candidates[:1]
		}
	}()
	first := laner.BatchLane(candidates[0].Identity())
	for index := 1; index < len(candidates); index++ {
		if laner.BatchLane(candidates[index].Identity()) != first {
			return candidates[:index]
		}
	}
	return candidates
}

func (dispatcher *Dispatcher) callAdapter(ctx context.Context, batch Batch) (result DeliveryResult) {
	result = DeliveryResult{Outcome: OutcomePermanentPayload, FailureCode: FailureCodeAdapterPanic}
	defer func() {
		if recover() != nil {
			result = DeliveryResult{
				Outcome: OutcomePermanentPayload, FailureCode: FailureCodeAdapterPanic,
			}
		}
	}()
	return dispatcher.adapter.Deliver(ctx, batch)
}

func (dispatcher *Dispatcher) waitBackoff(attempt int) bool {
	delay := boundedBackoff(dispatcher.config.Retry, attempt)
	if delay <= 0 {
		return dispatcher.rootContext.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-dispatcher.rootContext.Done():
		return false
	case <-timer.C:
		return true
	}
}

func boundedBackoff(policy RetryPolicy, attempt int) time.Duration {
	delay := policy.InitialBackoff
	for current := 1; current < attempt; current++ {
		if delay > policy.MaxBackoff/2 {
			delay = policy.MaxBackoff
			break
		}
		delay *= 2
	}
	if delay > policy.MaxBackoff {
		delay = policy.MaxBackoff
	}
	if policy.Jitter != nil {
		delay = safeJitter(policy.Jitter, delay, attempt)
	} else if delay > 0 && policy.LegacyJitter {
		delay = time.Duration(rand.Float64() * float64(delay))
	} else if delay > 0 {
		// Keep at least half the exponential delay. Full jitter could retry a
		// busy collector immediately and amplify an outage.
		delay = delay/2 + time.Duration(rand.Float64()*float64(delay-delay/2))
	}
	if delay < 0 {
		return 0
	}
	if delay > policy.MaxBackoff {
		return policy.MaxBackoff
	}
	return delay
}

func safeJitter(function func(time.Duration, int) time.Duration, delay time.Duration, attempt int) (result time.Duration) {
	result = delay
	defer func() { _ = recover() }()
	return function(delay, attempt)
}

// release marks payloads complete and may wake Flush. Callers must publish the
// terminal counters and health state before calling it.
func (dispatcher *Dispatcher) release(payloads []Payload) {
	dispatcher.releaseWithOutcome(payloads, false)
}

// releaseDelivered releases payloads the destination acknowledged in full.
// Every other release reports them not delivered.
func (dispatcher *Dispatcher) releaseDelivered(payloads []Payload) {
	dispatcher.releaseWithOutcome(payloads, true)
}

func (dispatcher *Dispatcher) releaseWithOutcome(payloads []Payload, delivered bool) {
	dispatcher.queueMu.Lock()
	dispatcher.releaseLocked(payloads)
	dispatcher.queueMu.Unlock()
	completePayloads(payloads, delivered)
	dispatcher.completed.Add(uint64(len(payloads)))
	dispatcher.signalFlush()
}

// completePayloads reports the terminal outcome of payloads before Flush
// can observe them complete.
func completePayloads(payloads []Payload, delivered bool) {
	for _, payload := range payloads {
		payload.complete(delivered)
	}
}

func normalizeBatchOutcomeKey(retries, statusCode int) BatchOutcomeKey {
	var r uint64
	if retries > 0 {
		r = uint64(retries)
	}
	sc := 0
	if statusCode > 0 && statusCode <= 999 {
		sc = statusCode
	}
	return BatchOutcomeKey{RetryCount: r, StatusCode: sc}
}

func incrementBatchOutcomeLocked(m *map[BatchOutcomeKey]uint64, key BatchOutcomeKey) {
	if *m == nil {
		*m = make(map[BatchOutcomeKey]uint64)
	}
	if _, exists := (*m)[key]; !exists && len(*m) >= maxBatchOutcomeKeys {
		key = BatchOutcomeKey{}
	}
	(*m)[key]++
}

func snapshotBatchOutcomesLocked(m map[BatchOutcomeKey]uint64) []BatchOutcomeCount {
	if len(m) == 0 {
		return nil
	}
	out := make([]BatchOutcomeCount, 0, len(m))
	for k, count := range m {
		out = append(out, BatchOutcomeCount{
			RetryCount: k.RetryCount,
			StatusCode: k.StatusCode,
			Count:      count,
		})
	}
	slices.SortFunc(out, func(a, b BatchOutcomeCount) int {
		if c := cmp.Compare(a.StatusCode, b.StatusCode); c != 0 {
			return c
		}
		return cmp.Compare(a.RetryCount, b.RetryCount)
	})
	return out
}

func (dispatcher *Dispatcher) batchMetricsSnapshot() BatchMetricsSnapshot {
	dispatcher.batchMu.Lock()
	defer dispatcher.batchMu.Unlock()

	s := &dispatcher.batchStats
	var obs []BatchLatencySample
	if s.latencyCount > 0 {
		obs = make([]BatchLatencySample, s.latencyCount)
		start := (s.latencyHead - s.latencyCount + maxBatchLatencySamples) % maxBatchLatencySamples
		for i := 0; i < s.latencyCount; i++ {
			obs[i] = s.latencyRing[(start+i)%maxBatchLatencySamples]
		}
	}
	return BatchMetricsSnapshot{
		Supported:           true,
		BatchesDelivered:    s.batchesDelivered,
		BatchesDropped:      s.batchesDropped,
		LatencyNanosSum:     s.latencyNanosSum,
		LatencySamples:      s.latencySamples,
		LastRetryCount:      s.lastRetryCount,
		LastStatusCode:      s.lastStatusCode,
		DeliveredOutcomes:   snapshotBatchOutcomesLocked(s.deliveredByOutcome),
		DroppedOutcomes:     snapshotBatchOutcomesLocked(s.droppedByOutcome),
		LatencyObservations: obs,
	}
}

func (dispatcher *Dispatcher) recordBatchDelivered(retries, statusCode int, elapsed time.Duration) {
	key := normalizeBatchOutcomeKey(retries, statusCode)
	var nanos uint64
	if elapsed > 0 {
		nanos = uint64(elapsed.Nanoseconds())
	}
	dispatcher.batchMu.Lock()
	s := &dispatcher.batchStats
	s.batchesDelivered++
	s.lastRetryCount = key.RetryCount
	s.lastStatusCode = key.StatusCode
	incrementBatchOutcomeLocked(&s.deliveredByOutcome, key)
	s.latencyNanosSum += nanos
	s.latencySamples++
	s.latencyRing[s.latencyHead] = BatchLatencySample{
		Seq:           s.latencySamples,
		DurationNanos: nanos,
		RetryCount:    key.RetryCount,
		StatusCode:    key.StatusCode,
	}
	s.latencyHead = (s.latencyHead + 1) % maxBatchLatencySamples
	if s.latencyCount < maxBatchLatencySamples {
		s.latencyCount++
	}
	dispatcher.batchMu.Unlock()
}

func (dispatcher *Dispatcher) recordBatchDropped(retries, statusCode int) {
	key := normalizeBatchOutcomeKey(retries, statusCode)
	dispatcher.batchMu.Lock()
	s := &dispatcher.batchStats
	s.batchesDropped++
	s.lastRetryCount = key.RetryCount
	s.lastStatusCode = key.StatusCode
	incrementBatchOutcomeLocked(&s.droppedByOutcome, key)
	dispatcher.batchMu.Unlock()
}

// releaseDropped counts payloads as dropped and releases their queue charge
// in one queueMu section. DeliveryHealthSnapshot reads the queue and the
// counters under the same lock, so a reader sees each dropped record either
// still queued or in the dropped counter, never in both (GAP-1234).
func (dispatcher *Dispatcher) releaseDropped(payloads []Payload) {
	dispatcher.releaseDroppedWithMeta(payloads, 0, 0)
}

func (dispatcher *Dispatcher) releaseDroppedWithMeta(payloads []Payload, retries, statusCode int) {
	dispatcher.queueMu.Lock()
	dispatcher.counters.dropped.Add(uint64(len(payloads)))
	dispatcher.releaseLocked(payloads)
	dispatcher.queueMu.Unlock()
	if len(payloads) > 0 {
		dispatcher.recordBatchDropped(retries, statusCode)
	}
	completePayloads(payloads, false)
	dispatcher.completed.Add(uint64(len(payloads)))
	dispatcher.signalFlush()
}

func (dispatcher *Dispatcher) releaseLocked(payloads []Payload) {
	for _, payload := range payloads {
		dispatcher.chargedItems--
		dispatcher.chargedBytes -= payload.Size()
	}
	dispatcher.inFlightItems = 0
	dispatcher.inFlightBytes = 0
}

func (dispatcher *Dispatcher) abandonPending() {
	dispatcher.queueMu.Lock()
	dropped := len(dispatcher.pending)
	// Count the drop before the queue charge falls, as release requires: a
	// reader that finds the queue empty then also finds every abandoned record
	// counted, which the shutdown loss count relies on (GAP-1096).
	dispatcher.counters.dropped.Add(uint64(dropped))
	for _, payload := range dispatcher.pending {
		dispatcher.chargedItems--
		dispatcher.chargedBytes -= payload.Size()
	}
	abandoned := dispatcher.pending
	dispatcher.pending = nil
	dispatcher.queueMu.Unlock()
	completePayloads(abandoned, false)
	if dropped > 0 {
		dispatcher.completed.Add(uint64(dropped))
		dispatcher.signalFlush()
	}
}

func (dispatcher *Dispatcher) signalWorker() {
	select {
	case dispatcher.wake <- struct{}{}:
	default:
	}
}

func (dispatcher *Dispatcher) signalFlush() {
	select {
	case dispatcher.flushNotify <- struct{}{}:
	default:
	}
}

func (dispatcher *Dispatcher) intakeIsStopped() bool {
	dispatcher.lifecycleMu.Lock()
	defer dispatcher.lifecycleMu.Unlock()
	return dispatcher.intakeStopped || dispatcher.closeStarted
}

func (dispatcher *Dispatcher) finishWorker() {
	dispatcher.workerDoneOnce.Do(func() { close(dispatcher.workerDone) })
}

func (dispatcher *Dispatcher) finishObserver() {
	dispatcher.observerDoneOnce.Do(func() { close(dispatcher.observerDone) })
}
