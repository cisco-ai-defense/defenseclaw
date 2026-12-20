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

package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	legacyredaction "github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

const (
	// ProjectionHashAlgorithm is the v8 event-history projection-hash
	// algorithm. The stored value is this prefix followed by lower-case hex.
	ProjectionHashAlgorithm = "sha256"
	// ProjectionIntegrityAlgorithm identifies a full HMAC-SHA-256 digest over
	// the domain-separated final projected envelope.
	ProjectionIntegrityAlgorithm = "hmac-sha256"

	projectionIntegrityDomain = "defenseclaw-observability-projection-integrity-v1"
)

const maxCanonicalLogCorrelationIdentifierBytes = 256

// EventHistoryVerificationStatus is a bounded, machine-readable local
// integrity result. No status embeds persisted record content or database
// diagnostics.
type EventHistoryVerificationStatus string

const (
	EventHistoryVerified         EventHistoryVerificationStatus = "verified"
	EventHistoryUnsigned         EventHistoryVerificationStatus = "unsigned"
	EventHistoryKeyUnavailable   EventHistoryVerificationStatus = "key_unavailable"
	EventHistoryNotProjected     EventHistoryVerificationStatus = "not_projected"
	EventHistoryHashMismatch     EventHistoryVerificationStatus = "hash_mismatch"
	EventHistoryHMACMismatch     EventHistoryVerificationStatus = "hmac_mismatch"
	EventHistoryInvalidIntegrity EventHistoryVerificationStatus = "invalid_integrity_metadata"
)

// EventHistoryVerification deliberately contains identifiers and bounded
// status only. Verification APIs never return projected or raw record bytes.
type EventHistoryVerification struct {
	RecordID            string                         `json:"record_id"`
	Status              EventHistoryVerificationStatus `json:"status"`
	ProjectionHashValid bool                           `json:"projection_hash_valid"`
	IntegrityVerified   bool                           `json:"integrity_verified"`
	IntegrityKeyID      string                         `json:"integrity_key_id,omitempty"`
}

// ErrIntegrityKeyUnavailable lets a signer report expected boot-order or key
// custody unavailability. V8 writes the projection as unsigned in this case;
// every other signing error aborts the write.
var ErrIntegrityKeyUnavailable = errors.New("projection integrity key unavailable")

// ProjectionIntegritySigner owns integrity key material. The writer supplies a
// domain-separated message and requires a full 32-byte HMAC-SHA-256 result;
// neither key material nor signer errors enter the stored event.
type ProjectionIntegritySigner interface {
	KeyID() string
	HMACSHA256(context.Context, []byte) ([]byte, error)
}

// EventHistoryHealthCode is a bounded failure/degraded-state vocabulary. It is
// safe to bridge into a mandatory platform.health event because it contains no
// record values, JSON pointers, signer error strings, or database diagnostics.
type EventHistoryHealthCode string

const (
	EventHistoryHealthProjectionRejected EventHistoryHealthCode = "projection_rejected"
	EventHistoryHealthUnsigned           EventHistoryHealthCode = "integrity_unsigned"
	EventHistoryHealthSigningFailed      EventHistoryHealthCode = "integrity_signing_failed"
	EventHistoryHealthWriteFailed        EventHistoryHealthCode = "sqlite_write_failed"
)

// EventHistoryHealthState distinguishes a bounded failure observation from a
// later proof that the same persistence rail recovered.
type EventHistoryHealthState string

const (
	EventHistoryHealthFailed    EventHistoryHealthState = "failed"
	EventHistoryHealthRecovered EventHistoryHealthState = "recovered"
)

// EventHistorySQLiteClass is a deliberately coarse SQLite diagnostic. It is
// safe to expose in health output; arbitrary driver text and extended result
// codes never cross this boundary.
type EventHistorySQLiteClass string

const (
	EventHistorySQLiteBusyLocked        EventHistorySQLiteClass = "busy_locked"
	EventHistorySQLiteDeadline          EventHistorySQLiteClass = "deadline"
	EventHistorySQLiteFull              EventHistorySQLiteClass = "full"
	EventHistorySQLiteIO                EventHistorySQLiteClass = "io"
	EventHistorySQLiteReadOnlyCantOpen  EventHistorySQLiteClass = "readonly_cantopen"
	EventHistorySQLiteConstraintCorrupt EventHistorySQLiteClass = "constraint_corrupt"
	EventHistorySQLiteUnavailable       EventHistorySQLiteClass = "unavailable"
	EventHistorySQLiteOther             EventHistorySQLiteClass = "other"
)

// EventHistoryHealthTransition is immutable, bounded health state. Generation
// identifies its runtime writer; Sequence is the writer-local outcome
// linearization order assigned when a failure is staged or a commit succeeds,
// independently of callback arrival.
type EventHistoryHealthTransition struct {
	Generation        uint64
	Sequence          uint64
	State             EventHistoryHealthState
	Code              EventHistoryHealthCode
	OccurredAt        time.Time
	SQLiteClass       EventHistorySQLiteClass
	SQLitePrimaryCode uint8
}

type EventHistoryHealthReporter interface {
	ReportEventHistoryHealth(EventHistoryHealthTransition)
}

// EventHistoryHealthGenerationBinder is an optional runtime integration hook.
// It is invoked only from the new graph component's Activate path, after the
// graph has been published; candidate preparation never advances health state.
type EventHistoryHealthGenerationBinder interface {
	BindEventHistoryHealthGeneration(uint64)
}

type eventHistoryWriteError struct{ cause error }

func (*eventHistoryWriteError) Error() string { return "audit: insert v8 event-history row failed" }
func (err *eventHistoryWriteError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.cause
}

type eventHistoryHealthError struct {
	code  EventHistoryHealthCode
	cause error
}

func (err *eventHistoryHealthError) Error() string {
	if err == nil || err.cause == nil {
		return "audit: event-history operation failed"
	}
	return err.cause.Error()
}

func (err *eventHistoryHealthError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.cause
}

type eventHistoryAppendOutcome struct {
	mandatory bool
	signed    bool
	unsigned  bool
}

func eventHistoryFailure(code EventHistoryHealthCode, err error) error {
	if err == nil {
		return nil
	}
	return &eventHistoryHealthError{code: code, cause: err}
}

// LocalProjectionBinding is a sealed immutable runtime-graph binding. External
// packages obtain one through NewTrustedLocalProjectionBinding; the unexported
// snapshot method prevents an arbitrary resolver from weakening event-history
// validation to profile-name equality.
type LocalProjectionBinding interface {
	eventHistoryProjectionBinding() localProjectionBindingSnapshot
}

type localProjectionBindingSnapshot struct {
	graphDigest string
	profiles    map[observability.Bucket]observabilityredaction.Profile
	engine      *observabilityredaction.Engine
}

// TrustedLocalProjectionBinding captures one compiled graph's digest, exact
// resolved profile values, and exact redaction engine. Profiles are immutable
// values and both construction and writer initialization clone the bucket map.
type TrustedLocalProjectionBinding struct {
	snapshot localProjectionBindingSnapshot
}

// NewTrustedLocalProjectionBinding constructs the only production-capable
// EventHistoryWriter binding. The writer later uses Engine.Reproject to prove
// every projection came from this exact engine/profile/key/catalog tuple.
func NewTrustedLocalProjectionBinding(
	graphDigest string,
	engine *observabilityredaction.Engine,
	profiles map[observability.Bucket]observabilityredaction.Profile,
) (*TrustedLocalProjectionBinding, error) {
	if !observability.IsStableToken(graphDigest) || engine == nil ||
		len(profiles) != len(observability.Buckets()) {
		return nil, fmt.Errorf("audit: local projection graph binding is invalid")
	}
	snapshot := localProjectionBindingSnapshot{
		graphDigest: graphDigest,
		profiles:    make(map[observability.Bucket]observabilityredaction.Profile, len(profiles)),
		engine:      engine,
	}
	for _, bucket := range observability.Buckets() {
		profile, ok := profiles[bucket]
		if !ok || !observability.IsStableToken(string(profile.Name())) {
			return nil, fmt.Errorf("audit: local projection profile binding for bucket %s is invalid", bucket)
		}
		snapshot.profiles[bucket] = profile
	}
	return &TrustedLocalProjectionBinding{snapshot: snapshot}, nil
}

func (binding *TrustedLocalProjectionBinding) eventHistoryProjectionBinding() localProjectionBindingSnapshot {
	if binding == nil {
		return localProjectionBindingSnapshot{}
	}
	snapshot := binding.snapshot
	snapshot.profiles = cloneLocalProjectionProfiles(snapshot.profiles)
	return snapshot
}

// GraphDigest identifies the compiled graph snapshotted by this binding.
func (binding *TrustedLocalProjectionBinding) GraphDigest() string {
	if binding == nil {
		return ""
	}
	return binding.snapshot.graphDigest
}

func cloneLocalProjectionProfiles(
	profiles map[observability.Bucket]observabilityredaction.Profile,
) map[observability.Bucket]observabilityredaction.Profile {
	result := make(map[observability.Bucket]observabilityredaction.Profile, len(profiles))
	for bucket, profile := range profiles {
		result[bucket] = profile
	}
	return result
}

// EventHistoryWriter appends immutable v8 log projections to audit_events. A
// nil signer is valid and produces an explicitly unsigned row.
type EventHistoryWriter struct {
	store              *Store
	signer             ProjectionIntegritySigner
	healthReporter     EventHistoryHealthReporter
	localProfiles      map[observability.Bucket]observabilityredaction.Profile
	projectionEngine   *observabilityredaction.Engine
	graphDigest        string
	generation         uint64
	healthSequence     atomic.Uint64
	appendCommitMu     sync.Mutex
	group              writeGroup
	healthMu           sync.Mutex
	healthQueue        []EventHistoryHealthTransition
	healthDraining     bool
	writeHealthKnown   bool
	writeHealthState   EventHistoryHealthState
	writeHealthSeq     uint64
	writeHealthClass   EventHistorySQLiteClass
	writeHealthPrimary uint8
	unsignedReported   bool
}

// NewEventHistoryWriter snapshots the compiled runtime graph's complete local
// profile binding. Append callers can therefore never attest or override the
// profile used by mandatory SQLite persistence.
func NewEventHistoryWriter(
	store *Store,
	signer ProjectionIntegritySigner,
	healthReporter EventHistoryHealthReporter,
	binding LocalProjectionBinding,
) (*EventHistoryWriter, error) {
	return NewEventHistoryWriterForGeneration(store, signer, healthReporter, binding, 1)
}

// NewEventHistoryWriterForGeneration binds health transitions to the same
// immutable runtime generation that owns this writer.
func NewEventHistoryWriterForGeneration(
	store *Store,
	signer ProjectionIntegritySigner,
	healthReporter EventHistoryHealthReporter,
	binding LocalProjectionBinding,
	generation uint64,
) (*EventHistoryWriter, error) {
	if store == nil || store.db == nil || !store.Ready() {
		return nil, fmt.Errorf("audit: ready v8 event-history store is required")
	}
	if binding == nil {
		return nil, fmt.Errorf("audit: local projection binding is required")
	}
	if generation == 0 {
		return nil, fmt.Errorf("audit: event-history writer generation is required")
	}
	snapshot := binding.eventHistoryProjectionBinding()
	if !observability.IsStableToken(snapshot.graphDigest) || snapshot.engine == nil ||
		len(snapshot.profiles) != len(observability.Buckets()) {
		return nil, fmt.Errorf("audit: local projection graph binding is invalid")
	}
	profiles := make(map[observability.Bucket]observabilityredaction.Profile, len(observability.Buckets()))
	for _, bucket := range observability.Buckets() {
		profile, ok := snapshot.profiles[bucket]
		if !ok || !observability.IsStableToken(string(profile.Name())) {
			return nil, fmt.Errorf("audit: local redaction profile binding for bucket %s is invalid", bucket)
		}
		profiles[bucket] = profile
	}
	return &EventHistoryWriter{
		store: store, signer: signer, healthReporter: healthReporter, localProfiles: profiles,
		projectionEngine: snapshot.engine, graphDigest: snapshot.graphDigest, generation: generation,
	}, nil
}

// GraphDigest identifies the immutable compiled graph that owns this writer.
// Runtime assembly rejects evaluators and factories from any other generation.
func (writer *EventHistoryWriter) GraphDigest() string {
	if writer == nil {
		return ""
	}
	return writer.graphDigest
}

// ActivateHealthGeneration binds the reporter to this published writer's
// generation before its component begins accepting records.
func (writer *EventHistoryWriter) ActivateHealthGeneration() {
	if writer == nil || writer.healthReporter == nil {
		return
	}
	if binder, ok := writer.healthReporter.(EventHistoryHealthGenerationBinder); ok {
		binder.BindEventHistoryHealthGeneration(writer.generation)
	}
}

// Append persists exactly one local event-history row using a background
// context. Call AppendContext when cancellation must be propagated.
func (writer *EventHistoryWriter) Append(
	record observability.Record,
	projection observabilityredaction.Projection,
) error {
	return writer.AppendContext(context.Background(), record, projection)
}

// AppendContext validates that projection is the immutable local projection of
// record, hashes and optionally signs its final serialization, then commits one
// row atomically. It never falls back to record.Body or record.Bytes for
// stored payload data. Concurrent appends share one transaction (group
// commit, writeGroup); each returns after its own row is
// committed.
func (writer *EventHistoryWriter) AppendContext(
	ctx context.Context,
	record observability.Record,
	projection observabilityredaction.Projection,
) error {
	if writer == nil || writer.store == nil || writer.store.db == nil {
		return fmt.Errorf("audit: v8 event-history writer is not initialized")
	}
	if ctx == nil {
		return fmt.Errorf("audit: v8 event-history context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A hook call commits its appends together (CallWriteBatch).
	if writer.deferAppend(ctx, []observability.Record{record}, []observabilityredaction.Projection{projection}) {
		return nil
	}
	return writer.appendGrouped(ctx, record, projection)
}

// AppendBatchContext commits records in one transaction, all or none, with
// the validation AppendContext applies to each. A producer that writes a
// group of related rows per occurrence (the correlation relationship rows of
// one hook) pays one commit and one write-ahead-log sync instead of one per
// row (GAP-0246). Every record is persisted when it returns nil, or, inside
// a hook call's open CallWriteBatch, when the call flushes it.
func (writer *EventHistoryWriter) AppendBatchContext(
	ctx context.Context,
	records []observability.Record,
	projections []observabilityredaction.Projection,
) error {
	if len(records) == 0 || len(records) != len(projections) {
		return fmt.Errorf("audit: v8 event-history batch needs one projection per record")
	}
	if len(records) == 1 {
		return writer.AppendContext(ctx, records[0], projections[0])
	}
	if writer == nil || writer.store == nil || writer.store.db == nil {
		return fmt.Errorf("audit: v8 event-history writer is not initialized")
	}
	if ctx == nil {
		return fmt.Errorf("audit: v8 event-history context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if writer.deferAppend(ctx, append([]observability.Record(nil), records...),
		append([]observabilityredaction.Projection(nil), projections...)) {
		return nil
	}
	return writer.appendBatchDirect(ctx, records, projections)
}

// appendBatchDirect is AppendBatchContext's own transaction.
func (writer *EventHistoryWriter) appendBatchDirect(
	ctx context.Context,
	records []observability.Record,
	projections []observabilityredaction.Projection,
) error {
	release, err := writer.store.acquireReady()
	if err != nil {
		writer.reportHealthFailure(EventHistoryHealthWriteFailed, err, EventHistorySQLiteUnavailable)
		return err
	}
	released := false
	releaseReady := func() {
		if !released {
			release()
			released = true
		}
	}
	defer releaseReady()
	err = retryBusyObserved(
		ctx,
		"v8_event_history_transaction",
		writer.store.sqliteBusyObservabilityV8(),
		func() error {
			tx, beginErr := writer.store.db.BeginTx(ctx, nil)
			if beginErr != nil {
				return eventHistoryFailure(
					EventHistoryHealthWriteFailed,
					&eventHistoryWriteError{cause: beginErr},
				)
			}
			outcomes := make([]eventHistoryAppendOutcome, 0, len(records))
			for index := range records {
				outcome, appendErr := writer.appendContextTx(ctx, tx, records[index], projections[index])
				if appendErr != nil {
					_ = tx.Rollback()
					return appendErr
				}
				outcomes = append(outcomes, outcome)
			}
			if commitErr := writer.commitAppendTransactionContext(ctx, tx, outcomes...); commitErr != nil {
				_ = tx.Rollback()
				return eventHistoryFailure(
					EventHistoryHealthWriteFailed,
					&eventHistoryWriteError{cause: commitErr},
				)
			}
			return nil
		},
	)
	if err != nil {
		writer.stageAppendErrorClass(err, eventHistoryCallerGaveUpClass(ctx, err))
		releaseReady()
		writer.flushHealth()
		return err
	}
	releaseReady()
	writer.flushHealth()
	return nil
}

// appendContextTx is the one authoritative prepare-and-insert path for both
// ordinary event-history appends and storage operations that require the event
// plus a normalized projection to commit atomically. Callers own tx commit or
// rollback; this method performs the same canonical-record correspondence,
// local-profile, projection hash, and HMAC validation as AppendContext.
func (writer *EventHistoryWriter) appendContextTx(
	ctx context.Context,
	tx *sql.Tx,
	record observability.Record,
	projection observabilityredaction.Projection,
) (eventHistoryAppendOutcome, error) {
	if writer == nil || writer.store == nil || !writer.store.Ready() || writer.localProfiles == nil ||
		writer.projectionEngine == nil || writer.graphDigest == "" {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthWriteFailed,
			fmt.Errorf("audit: trusted local event-history writer is not ready"),
		)
	}
	expectedProfile, ok := writer.localProfiles[record.Bucket()]
	if !ok {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthProjectionRejected,
			fmt.Errorf("audit: no effective local redaction profile for bucket %s", record.Bucket()),
		)
	}
	expectedProfile, ok = observabilityredaction.ResolveSinkPolicyProfile(
		expectedProfile, legacyredaction.SinkPolicyFromContext(ctx),
	)
	if !ok {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthProjectionRejected,
			fmt.Errorf("audit: effective local redaction profile is invalid"),
		)
	}
	trustedProjection, _, err := writer.projectionEngine.Reproject(projection, expectedProfile)
	if err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthProjectionRejected,
			fmt.Errorf("audit: local log projection does not belong to the active graph"),
		)
	}
	return writer.appendContextTxResolvedProfile(ctx, tx, record, trustedProjection, expectedProfile.Name(), nil)
}

// preparedEventHistoryAppend is the part of an event-history append that
// reads no store state: the effective local profile, the trusted
// projection, its check against the record and its decoded payload. A hook
// call computes it before its write batch waits for the store's one
// connection (deferAppend), so the transaction that holds the connection
// for every queued call no longer spends that CPU (rel-1-0-6 GAP-0381: about
// half of the event-history time inside the hook-call transaction).
type preparedEventHistoryAppend struct {
	projection        observabilityredaction.Projection
	profile           observabilityredaction.ProfileName
	projectedEnvelope []byte
	payloadJSON       []byte
	projectedPayload  map[string]any
	err               error
}

// prepareAppend is the store-free part of appendContextTx for record.
func (writer *EventHistoryWriter) prepareAppend(
	ctx context.Context,
	record observability.Record,
	projection observabilityredaction.Projection,
) *preparedEventHistoryAppend {
	if writer == nil || writer.store == nil || !writer.store.Ready() || writer.localProfiles == nil ||
		writer.projectionEngine == nil || writer.graphDigest == "" {
		return nil // appendContextTx reports it inside the transaction
	}
	prepared := &preparedEventHistoryAppend{}
	expectedProfile, ok := writer.localProfiles[record.Bucket()]
	if !ok {
		return nil
	}
	expectedProfile, ok = observabilityredaction.ResolveSinkPolicyProfile(
		expectedProfile, legacyredaction.SinkPolicyFromContext(ctx),
	)
	if !ok {
		return nil
	}
	trustedProjection, _, err := writer.projectionEngine.Reproject(projection, expectedProfile)
	if err != nil {
		return nil
	}
	prepared.projection, prepared.profile = trustedProjection, expectedProfile.Name()
	prepared.projectedEnvelope, prepared.payloadJSON, prepared.err =
		validateLocalProjection(record, trustedProjection, prepared.profile)
	if prepared.err == nil {
		prepared.projectedPayload, _ = trustedProjection.Payload().Object()
	}
	return prepared
}

// appendPreparedTx is appendContextTx for a record prepared by
// prepareAppend; a nil prepared append takes the whole path in tx.
func (writer *EventHistoryWriter) appendPreparedTx(
	ctx context.Context,
	tx *sql.Tx,
	record observability.Record,
	projection observabilityredaction.Projection,
	prepared *preparedEventHistoryAppend,
) (eventHistoryAppendOutcome, error) {
	if prepared == nil || writer == nil || writer.store == nil || !writer.store.Ready() {
		return writer.appendContextTx(ctx, tx, record, projection)
	}
	return writer.appendContextTxResolvedProfile(ctx, tx, record, prepared.projection, prepared.profile, prepared)
}

func (writer *EventHistoryWriter) appendContextTxResolvedProfile(
	ctx context.Context,
	tx *sql.Tx,
	record observability.Record,
	projection observabilityredaction.Projection,
	expectedProfile observabilityredaction.ProfileName,
	prepared *preparedEventHistoryAppend,
) (eventHistoryAppendOutcome, error) {
	if writer == nil || writer.store == nil || writer.store.db == nil || tx == nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthWriteFailed,
			fmt.Errorf("audit: v8 event-history transaction writer is not initialized"),
		)
	}
	if ctx == nil {
		return eventHistoryAppendOutcome{}, fmt.Errorf("audit: v8 event-history context is required")
	}
	if err := ctx.Err(); err != nil {
		return eventHistoryAppendOutcome{}, err
	}
	if record.Signal() != observability.SignalLogs {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthProjectionRejected,
			fmt.Errorf("audit: v8 event history accepts log records only"),
		)
	}

	var projectedEnvelope, payloadJSON []byte
	var projectedPayload map[string]any
	var err error
	if prepared != nil {
		projectedEnvelope, payloadJSON, projectedPayload, err =
			prepared.projectedEnvelope, prepared.payloadJSON, prepared.projectedPayload, prepared.err
	} else {
		projectedEnvelope, payloadJSON, err = validateLocalProjection(record, projection, expectedProfile)
		if err == nil {
			// The projected payload is decoded once for every compatibility
			// column below; each lookup decoded the whole payload again (nine
			// times a row, r106 performance audit). A payload that does not
			// decode reads as empty, as each lookup did.
			projectedPayload, _ = projection.Payload().Object()
		}
	}
	if err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(EventHistoryHealthProjectionRejected, err)
	}
	// The row keeps the projection with its field classes named by set
	// (field_class_sets.go); the hash and the signature cover those bytes.
	storedEnvelope, err := writer.store.storedProjection(ctx, tx, projectedEnvelope)
	if err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthWriteFailed,
			&eventHistoryWriteError{cause: err},
		)
	}
	contentDigest := sha256.Sum256(storedEnvelope)
	projectionHash := ProjectionHashAlgorithm + ":" + hex.EncodeToString(contentDigest[:])

	payloadHMAC, integrityAlgorithm, integrityKeyID, unsigned, err := writer.integrity(ctx, storedEnvelope)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return eventHistoryAppendOutcome{}, err
		}
		return eventHistoryAppendOutcome{}, eventHistoryFailure(EventHistoryHealthSigningFailed, err)
	}
	outcome := eventHistoryAppendOutcome{
		mandatory: record.Mandatory(), signed: !unsigned, unsigned: unsigned,
	}

	correlation := record.Correlation()
	provenance := record.Provenance()
	metadata := projection.Metadata()
	target := projectedCompatibilityTarget(projectedPayload)
	if target == "" && strings.TrimSpace(record.Connector()) != "" &&
		strings.TrimSpace(projectedCompatibilityString(projectedPayload, "defenseclaw.health.subsystem")) != "" {
		// A connector's own health record (the guardrail-degraded alert for
		// its hook calls that ran fail-open, its hook files changed) names
		// no asset: its target is the connector. `defenseclaw alerts`
		// showed an empty Target (rel-1-0-2 GAP-0446 item 8).
		target = strings.TrimSpace(record.Connector())
	}
	details := projectedCompatibilityDetails(projectedPayload, string(record.EventName()), record.Connector())
	if target == "" && details == string(record.EventName()) && correlation.EvaluationID != "" &&
		record.EventName() == observability.EventName(observability.TelemetryEventEnforcementBlockApplied) {
		if blockTarget, blockDetails := enforcementBlockCompatibility(ctx, tx, correlation.EvaluationID); blockDetails != "" {
			target, details = blockTarget, blockDetails
		}
	}
	severity, hasSeverity := record.Severity()
	var severityValue any
	if hasSeverity {
		severityValue = string(severity)
	}
	action := record.Action()
	if action == "" {
		action = string(record.EventName())
	}
	enforced := record.Outcome() == observability.OutcomeBlocked ||
		record.Outcome() == observability.OutcomeDenied ||
		record.Outcome() == observability.OutcomeQuarantined ||
		record.Outcome() == observability.OutcomeRevoked ||
		record.Outcome() == observability.OutcomeTerminated

	legacyTarget := any(nullStr(target))
	// A control-plane record names who made the change in
	// defenseclaw.admin.actor_ref (tui:operator for a TUI save); the actor
	// column says the same, as CLI rows say cli, instead of the producer
	// that wrote the record (audit_logger) (GAP-2143). A platform-health
	// record the audit logger wrote names its subsystem instead (watcher,
	// gateway, judge_bodies), as watch-start and watch-stop rows otherwise
	// said audit_logger (GAP-2204).
	legacyActor := any(provenance.Producer)
	if actorRef := strings.TrimSpace(projectedCompatibilityString(projectedPayload, "defenseclaw.admin.actor_ref")); actorRef != "" {
		legacyActor = actorRef
	} else if subsystem := strings.TrimSpace(projectedCompatibilityString(projectedPayload, "defenseclaw.health.subsystem")); subsystem != "" &&
		provenance.Producer == "audit_logger" {
		legacyActor = subsystem
	}
	legacyDetails := any(details)
	// A native v8 row keeps its fields once, in payload_json (and the signed
	// envelope). structured_json repeated the same bytes, a third copy of
	// every body: about 7 KB more audit.db per hook decision under a flood
	// (GAP-0614). Readers take payload_json when structured_json is NULL on
	// such a row (StructuredJSONReadSQL). A legacy.audit.* compatibility row
	// still writes its own structured_json below, or the payload as before.
	legacyStructured := any(nil)
	storedPayload := any(string(payloadJSON))
	if IsLegacyCompatibilityEventName(string(record.EventName())) {
		legacyStructured = string(payloadJSON)
		// A legacy.audit.* compatibility row keeps its body in its own
		// columns (details, structured_json, actor, target) and in the
		// signed envelope; payload_json repeated the same bytes once more,
		// about 2.4 KB per connector hook decision (#1384, bar H1). No
		// reader takes the body of a compatibility row from payload_json
		// (StructuredJSONReadSQL reads structured_json for them), and the
		// integrity fields cover the envelope, not this column.
		storedPayload = nil
	}
	legacySeverity := severityValue
	legacySchemaVersion := any(version.SchemaVersion)
	legacyContentHash := any(nullStr(provenance.ConfigDigest))
	legacyGeneration := any(provenance.ConfigGeneration)
	legacyBinaryVersion := any(provenance.BinaryVersion)
	legacyAgentName := any(nullStr(projectedCompatibilityString(projectedPayload, "gen_ai.agent.name")))
	legacyDestinationApp := any(nullStr(projectedCompatibilityString(projectedPayload, "defenseclaw.destination.app")))
	legacyToolName := any(nullStr(projectedCompatibilityString(projectedPayload, "gen_ai.tool.name")))
	toolID := projectedCompatibilityString(projectedPayload, "defenseclaw.tool.id")
	if toolID == "" {
		toolID = projectedCompatibilityString(projectedPayload, "gen_ai.tool.call.id")
	}
	if toolID == "" {
		toolID = correlation.ToolInvocationID
	}
	legacyToolID := any(nullStr(toolID))
	legacyStepIndex := any(sql.NullInt64{})
	legacyEnforced := any(nullBool(enforced))
	legacyRulePackDir := any(sql.NullString{})
	if legacy, present, legacyErr := legacyEventProjectionFromContext(ctx, record); legacyErr != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(EventHistoryHealthProjectionRejected, legacyErr)
	} else if present {
		structured, encodeErr := encodeStructuredPayload(legacy.Structured)
		if encodeErr != nil {
			return eventHistoryAppendOutcome{}, eventHistoryFailure(EventHistoryHealthProjectionRejected, encodeErr)
		}
		// The source values fill the historical columns only where the local
		// profile kept them unchanged; otherwise the projected value is kept,
		// so a strict store never holds the content it removed (GAP-1945).
		projected := projectedPayload
		if value, kept := keptCompatibilityValue(projected, "target", legacy.Target); kept {
			legacyTarget = nullStr(value)
		}
		legacyActor = legacy.Actor
		if value, kept := keptCompatibilityValue(projected, "details", legacy.Details); kept {
			legacyDetails = value
		} else if details == string(record.EventName()) {
			// The profile removed the details: say so rather than show the
			// internal legacy.audit.* event name as the row text (GAP-2192).
			legacyDetails = "details removed by redaction profile " + string(expectedProfile)
		}
		if len(legacy.Structured) == 0 ||
			(structured.Valid && projected["structured_json"] == structured.String) {
			legacyStructured = structured
		}
		legacySeverity = nullStr(legacy.Severity)
		legacySchemaVersion = nullInt(legacy.SchemaVersion)
		legacyContentHash = nullStr(legacy.ContentHash)
		legacyGeneration = nullUint64(legacy.Generation)
		legacyBinaryVersion = nullStr(legacy.BinaryVersion)
		legacyAgentName = nullStr(legacy.AgentName)
		legacyDestinationApp = nullStr(legacy.DestinationApp)
		legacyToolName = nullStr(legacy.ToolName)
		legacyToolID = nullStr(legacy.ToolID)
		legacyStepIndex = nullInt(legacy.StepIdx)
		legacyEnforced = nullBool(legacy.Enforced)
		// The directory is a path-class field of the projection: the column keeps
		// what the local profile kept, as target and details do, so a store that
		// hashes or removes paths never holds the raw one.
		if legacy.RulePackDirInEnvelope {
			legacyRulePackDir = nullStr(legacy.RulePackDir)
		} else if value, kept := keptCompatibilityValue(projected, "rule_pack_dir", strings.TrimSpace(legacy.RulePackDir)); kept {
			legacyRulePackDir = nullStr(value)
		}
	}

	recordDigest, err := spooledChangeFrom(ctx).recordDigest(record)
	if err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(EventHistoryHealthProjectionRejected, err)
	}
	timestamp := record.Timestamp().Format(time.RFC3339Nano)
	_, err = writer.store.txExecPrepared(ctx, tx, "v8_event_history_insert", eventHistoryInsertSQL,
		record.RecordID(), timestamp,
		action, legacyTarget, legacyActor, legacyDetails, legacyStructured, legacySeverity,
		nullStr(correlation.RunID), nullStr(correlation.TraceID), nullStr(correlation.RequestID),
		nullStr(correlation.SessionID), nullStr(correlation.TurnID), legacyAgentName,
		nullStr(correlation.AgentInstanceID), nullStr(correlation.PolicyID), legacyDestinationApp,
		legacyToolName, legacyToolID,
		legacySchemaVersion, legacyContentHash, legacyGeneration, legacyBinaryVersion,
		nullStr(correlation.AgentID), nullStr(correlation.SidecarInstanceID),
		nullStr(record.Connector()), legacyStepIndex, legacyEnforced, legacyRulePackDir,
		string(record.Bucket()), string(record.EventName()), string(record.Source()), string(record.Signal()),
		record.BucketCatalogVersion(), storedPayload, string(storedEnvelope),
		record.SchemaVersion(), projectionHash,
		metadata.RedactionProfile, boolInt(record.Mandatory()),
		nullStr(correlation.EvaluationID), nullStr(correlation.ScanID),
		nullStr(correlation.FindingOccurrenceID), nullStr(correlation.EnforcementActionID),
		nullStr(payloadHMAC), nullStr(integrityAlgorithm), nullStr(integrityKeyID), nullStr(recordDigest),
		retentionInstantOf(timestamp),
	)
	if err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthWriteFailed,
			&eventHistoryWriteError{cause: err},
		)
	}
	// rel-1-0-10:GAP-0316: the lone hook_decision rows, by key.
	if err := writer.store.trackHookRowTx(ctx, tx, action, record.RecordID(), correlation.SemanticEventID); err != nil {
		return eventHistoryAppendOutcome{}, eventHistoryFailure(
			EventHistoryHealthWriteFailed,
			&eventHistoryWriteError{cause: err},
		)
	}
	if correlation.SemanticEventID != "" {
		observationTraceID, observationSpanID := exactObservationTopology(correlation.TraceID, correlation.SpanID)
		observationLifecycleID, observationExecutionID := exactLogLifecycleAndExecution(record)
		if err := putCorrelationObservationTx(ctx, tx, writer.store, CorrelationObservation{
			RecordID:         record.RecordID(),
			SemanticEventID:  SemanticEventID(correlation.SemanticEventID),
			Signal:           CorrelationSignalLogs,
			Bucket:           string(record.Bucket()),
			EventName:        string(record.EventName()),
			ObservedAt:       record.Timestamp(),
			TraceID:          observationTraceID,
			SpanID:           observationSpanID,
			SessionID:        correlation.SessionID,
			TurnID:           correlation.TurnID,
			AgentID:          correlation.AgentID,
			LifecycleID:      observationLifecycleID,
			ExecutionID:      observationExecutionID,
			ModelRequestID:   correlation.ModelRequestID,
			ModelResponseID:  correlation.ModelResponseID,
			ToolInvocationID: correlation.ToolInvocationID,
			ProjectionHash:   projectionHash,
			Status:           CorrelationObservationExportEligible,
		}); err != nil {
			return eventHistoryAppendOutcome{}, eventHistoryFailure(
				EventHistoryHealthWriteFailed,
				&eventHistoryWriteError{cause: err},
			)
		}
	}
	return outcome, nil
}

// eventHistoryInsertSQL inserts one v8 event-history row (txExecPrepared).
const eventHistoryInsertSQL = `
		INSERT INTO audit_events (
			id, timestamp, action, target, actor, details, structured_json, severity,
			run_id, trace_id, request_id, session_id, turn_id, agent_name, agent_instance_id,
			policy_id, destination_app, tool_name, tool_id,
			schema_version, content_hash, generation, binary_version, agent_id, sidecar_instance_id,
			connector, step_idx, enforced, rule_pack_dir,
			bucket, event_name, source, signal, bucket_catalog_version, payload_json, projected_record_json,
			record_schema_version, projection_hash,
			redaction_profile, mandatory, evaluation_id, scan_id, finding_id,
			enforcement_action_id, payload_hmac, integrity_algorithm, integrity_key_id, record_sha256,
			retention_timestamp_unix_nano
		) VALUES (
			?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?,
			?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?
		)`

// exactLogLifecycleAndExecution reads only the two registered canonical
// lifecycle attributes. They are intentionally not generic Correlation fields,
// so preserving them in log observations requires an exact attribute lookup.
// No connector aliases, content fields, or contextual fallbacks are inspected.
func exactLogLifecycleAndExecution(record observability.Record) (string, string) {
	var lifecycleID, executionID string
	for _, value := range []func() (observability.Value, bool){record.InstrumentData, record.Body} {
		candidate, ok := value()
		if !ok {
			continue
		}
		object, err := candidate.Object()
		if err != nil {
			continue
		}
		candidateLifecycleID, candidateExecutionID := exactLogLifecycleAndExecutionAttributes(object)
		if lifecycleID == "" {
			lifecycleID = candidateLifecycleID
		}
		if executionID == "" {
			executionID = candidateExecutionID
		}
		if lifecycleID != "" && executionID != "" {
			break
		}
	}
	return lifecycleID, executionID
}

func exactLogLifecycleAndExecutionAttributes(object map[string]any) (string, string) {
	attributes := object
	if nested, ok := object["attributes"].(map[string]any); ok {
		attributes = nested
	}
	return exactLogCorrelationIdentifier(attributes["defenseclaw.agent.lifecycle.id"]),
		exactLogCorrelationIdentifier(attributes["defenseclaw.agent.execution.id"])
}

func exactLogCorrelationIdentifier(value any) string {
	identifier, ok := value.(string)
	// The canonical telemetry registry constrains these two log attributes to
	// 256 UTF-8 bytes. The ledger's broader 512-byte identifier ceiling covers
	// other rails and must not make an invalid canonical log record admissible.
	if !ok || identifier == "" || len(identifier) > maxCanonicalLogCorrelationIdentifierBytes || !utf8.ValidString(identifier) {
		return ""
	}
	for index := 0; index < len(identifier); index++ {
		character := identifier[index]
		alphaNumeric := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9'
		if alphaNumeric || index > 0 && (character == '.' || character == '_' ||
			character == ':' || character == '/' || character == '-') {
			continue
		}
		return ""
	}
	return identifier
}

// exactObservationTopology separates the legacy audit correlation envelope
// from the correlation ledger's exact OTLP topology. Older callers have always
// been allowed to use bounded opaque trace/request strings; those values remain
// in audit_events for compatibility but must not enter exact trace/span joins.
// A span without a valid trace anchor is also omitted.
func exactObservationTopology(traceID, spanID string) (string, string) {
	if validateTraceID(traceID) != nil {
		return "", ""
	}
	if validateSpanID(spanID) != nil {
		return traceID, ""
	}
	return traceID, spanID
}

func (writer *EventHistoryWriter) reportAppendError(err error) {
	writer.stageAppendError(err)
	writer.flushHealth()
}

func (writer *EventHistoryWriter) stageAppendError(err error) {
	writer.stageAppendErrorClass(err, "")
}

func (writer *EventHistoryWriter) stageAppendErrorClass(err error, classOverride EventHistorySQLiteClass) {
	var healthErr *eventHistoryHealthError
	if errors.As(err, &healthErr) {
		writer.stageHealthFailure(healthErr.code, err, classOverride)
	}
}

// eventHistoryCallerGaveUpClass is class deadline for a write that failed
// because its caller stopped waiting. An OTLP exporter that times out behind
// a slow write on a large audit.db cancels its request; the write then fails
// with context.Canceled or sql.ErrTxDone, which classify as other, and start
// treated that as a broken store (GAP-1790). It is a timed-out write: start
// waits it out like any deadline and the next commit clears it. A failure
// with a real SQLite class (busy, full, I/O, ...) keeps that class.
func eventHistoryCallerGaveUpClass(ctx context.Context, err error) EventHistorySQLiteClass {
	if ctx == nil || ctx.Err() == nil {
		return ""
	}
	if class, _ := classifyEventHistorySQLiteFailure(err); class != EventHistorySQLiteOther {
		return ""
	}
	return EventHistorySQLiteDeadline
}

// commitAppendTransaction serializes commit order with signed/unsigned health
// state staging. It never invokes external reporter code; callers must release
// Store lifecycle ownership before flushHealth.
func (writer *EventHistoryWriter) commitAppendTransaction(
	tx *sql.Tx,
	outcome eventHistoryAppendOutcome,
) error {
	return writer.commitAppendTransactionContext(context.Background(), tx, outcome)
}

// commitAppendTransactionContext is commitAppendTransaction for a transaction
// begun with ctx, so a commit that failed because ctx ended is reported as a
// timed-out write (GAP-1790).
func (writer *EventHistoryWriter) commitAppendTransactionContext(
	ctx context.Context,
	tx *sql.Tx,
	outcomes ...eventHistoryAppendOutcome,
) error {
	if writer == nil || tx == nil {
		return fmt.Errorf("audit: event-history commit transaction is unavailable")
	}
	writer.appendCommitMu.Lock()
	defer writer.appendCommitMu.Unlock()
	if err := tx.Commit(); err != nil {
		writer.enqueueHealthFailure(
			writer.nextHealthSequence(), EventHistoryHealthWriteFailed, err,
			eventHistoryCallerGaveUpClass(ctx, err),
		)
		return err
	}
	for _, outcome := range outcomes {
		writer.stageAppendOutcome(outcome, writer.nextHealthSequence())
	}
	return nil
}

func (writer *EventHistoryWriter) stageAppendOutcome(
	outcome eventHistoryAppendOutcome,
	sequence uint64,
) {
	if writer == nil {
		return
	}
	writer.healthMu.Lock()
	defer writer.healthMu.Unlock()
	if outcome.signed {
		writer.unsignedReported = false
		// Any signed commit after a write failure proves the SQLite write
		// path works again. Waiting for a mandatory record left the gateway
		// reporting "audit events cannot be written" long after writes
		// resumed (GAP-1537, GAP-1660).
		failed := writer.writeHealthKnown && writer.writeHealthState == EventHistoryHealthFailed
		if (outcome.mandatory || failed) && writer.enqueueHealthTransitionLocked(writer.healthTransition(
			sequence, EventHistoryHealthRecovered, EventHistoryHealthWriteFailed, "", 0,
		)) && failed {
			fmt.Fprintf(os.Stderr, "[audit] event-history writes recovered\n")
		}
		return
	}
	if outcome.unsigned && !writer.unsignedReported {
		writer.unsignedReported = true
		// A signed commit can restore health while an earlier unsigned
		// transition is still being reported. Preserve one later unsigned
		// transition behind the active callback instead of dropping it.
		writer.enqueueHealthTransitionLocked(writer.healthTransition(
			sequence, EventHistoryHealthFailed, EventHistoryHealthUnsigned, "", 0,
		))
	}
}

func (writer *EventHistoryWriter) nextHealthSequence() uint64 {
	if writer == nil {
		return 0
	}
	return writer.healthSequence.Add(1)
}

func (writer *EventHistoryWriter) healthTransition(
	sequence uint64,
	state EventHistoryHealthState,
	code EventHistoryHealthCode,
	sqliteClass EventHistorySQLiteClass,
	primary uint8,
) EventHistoryHealthTransition {
	return EventHistoryHealthTransition{
		Generation: writer.generation, Sequence: sequence, State: state, Code: code,
		OccurredAt: time.Now().UTC(), SQLiteClass: sqliteClass, SQLitePrimaryCode: primary,
	}
}

func (writer *EventHistoryWriter) reportHealthFailure(
	code EventHistoryHealthCode,
	err error,
	classOverride EventHistorySQLiteClass,
) {
	writer.stageHealthFailure(code, err, classOverride)
	writer.flushHealth()
}

func (writer *EventHistoryWriter) stageHealthFailure(
	code EventHistoryHealthCode,
	err error,
	classOverride EventHistorySQLiteClass,
) {
	if writer == nil {
		return
	}
	writer.appendCommitMu.Lock()
	writer.enqueueHealthFailure(writer.nextHealthSequence(), code, err, classOverride)
	writer.appendCommitMu.Unlock()
}

func (writer *EventHistoryWriter) enqueueHealthFailure(
	sequence uint64,
	code EventHistoryHealthCode,
	err error,
	classOverride EventHistorySQLiteClass,
) {
	if writer == nil {
		return
	}
	if code == EventHistoryHealthWriteFailed {
		// The store's one full-volume alert (substrate-1:GAP-0554); a writer
		// without a health reporter used to log nothing at all.
		writer.store.NoteWriteError("event-history write", err)
	}
	if writer.healthReporter == nil {
		return
	}
	var sqliteClass EventHistorySQLiteClass
	var primary uint8
	if code == EventHistoryHealthWriteFailed {
		sqliteClass, primary = classifyEventHistorySQLiteFailure(err)
		if classOverride != "" {
			sqliteClass = classOverride
			// An override describes a lifecycle boundary rather than the
			// driver's exact result. Do not pair it with a primary code whose
			// meaning belongs to the discarded driver-derived class.
			primary = 0
		}
	}
	transition := writer.healthTransition(
		sequence, EventHistoryHealthFailed, code, sqliteClass, primary,
	)
	writer.healthMu.Lock()
	accepted := writer.enqueueHealthTransitionLocked(transition)
	writer.healthMu.Unlock()
	if accepted && code == EventHistoryHealthWriteFailed {
		// One line per state change (not per failed write), so gateway.log
		// says which write failed and why (GAP-1660).
		fmt.Fprintln(os.Stderr, eventHistoryWriteFailureLogLine(sqliteClass, primary, err))
	}
}

// eventHistoryWriteFailureLogLine adds the driver's (or Go's) own error to the
// class and code. eventHistoryWriteError.Error() is a fixed string so health
// never carries driver text, which left a class=other code=0 failure with no
// cause in gateway.log (GAP-1831). The cause is one bounded line.
func eventHistoryWriteFailureLogLine(class EventHistorySQLiteClass, primary uint8, err error) string {
	line := fmt.Sprintf("[audit] event-history write failed (sqlite class=%s code=%d): %v", class, primary, err)
	var writeErr *eventHistoryWriteError
	if errors.As(err, &writeErr) && writeErr.cause != nil {
		cause := strings.Join(strings.Fields(writeErr.cause.Error()), " ")
		if len(cause) > 300 {
			cause = strings.ToValidUTF8(cause[:300], "") + "..."
		}
		line += ": " + cause
	}
	return line
}

// enqueueHealthTransitionLocked reports whether the transition changed the
// tracked health state (a duplicate of the current state returns false).
func (writer *EventHistoryWriter) enqueueHealthTransitionLocked(
	transition EventHistoryHealthTransition,
) bool {
	if writer.healthReporter == nil || !validEventHistoryHealthTransition(transition) {
		return false
	}
	if transition.Code == EventHistoryHealthWriteFailed {
		if transition.Sequence <= writer.writeHealthSeq {
			return false
		}
		previousState := writer.writeHealthState
		previousClass := writer.writeHealthClass
		previousPrimary := writer.writeHealthPrimary
		writer.writeHealthSeq = transition.Sequence
		writer.writeHealthState = transition.State
		writer.writeHealthClass = transition.SQLiteClass
		writer.writeHealthPrimary = transition.SQLitePrimaryCode
		if writer.writeHealthKnown && previousState == transition.State &&
			(transition.State == EventHistoryHealthRecovered ||
				previousClass == transition.SQLiteClass && previousPrimary == transition.SQLitePrimaryCode) {
			return false
		}
		writer.writeHealthKnown = true
	}
	if transition.Code == EventHistoryHealthWriteFailed {
		// Preserve the latest failed diagnostic immediately before a following
		// recovery while another callback is active. A newer failure supersedes
		// both; a newer recovery supersedes only an older recovery. The sidecar
		// therefore learns the last bounded SQLite class even when the final
		// state delivered from this drain is recovered.
		keptFailure := false
		queue := writer.healthQueue[:0]
		for _, pending := range writer.healthQueue {
			if pending.Code != EventHistoryHealthWriteFailed {
				queue = append(queue, pending)
				continue
			}
			if transition.State == EventHistoryHealthRecovered &&
				pending.State == EventHistoryHealthFailed && !keptFailure {
				queue = append(queue, pending)
				keptFailure = true
			}
		}
		writer.healthQueue = queue
		if len(writer.healthQueue) >= 5 {
			return true // the state changed even though the full queue drops this delivery
		}
		writer.healthQueue = append(writer.healthQueue, transition)
		return true
	}

	// The active callback is separate. Behind it, retain only the latest
	// failure for each non-write code. Moving the replacement to the tail
	// preserves its actual outcome order relative to other codes.
	for index := len(writer.healthQueue) - 1; index >= 0; index-- {
		pending := writer.healthQueue[index]
		if pending.Code != transition.Code {
			continue
		}
		if pending.Generation > transition.Generation ||
			pending.Generation == transition.Generation && pending.Sequence >= transition.Sequence {
			return false
		}
		writer.healthQueue = append(writer.healthQueue[:index], writer.healthQueue[index+1:]...)
	}
	if len(writer.healthQueue) >= 5 {
		return false
	}
	writer.healthQueue = append(writer.healthQueue, transition)
	return true
}

func (writer *EventHistoryWriter) flushHealth() {
	if writer == nil || writer.healthReporter == nil {
		return
	}
	writer.healthMu.Lock()
	if writer.healthDraining {
		writer.healthMu.Unlock()
		return
	}
	writer.healthDraining = true
	writer.healthMu.Unlock()

	for {
		writer.healthMu.Lock()
		if len(writer.healthQueue) == 0 {
			writer.healthDraining = false
			writer.healthMu.Unlock()
			return
		}
		transition := writer.healthQueue[0]
		writer.healthQueue = writer.healthQueue[1:]
		writer.healthMu.Unlock()

		writer.healthReporter.ReportEventHistoryHealth(transition)
	}
}

func validEventHistoryHealthTransition(transition EventHistoryHealthTransition) bool {
	if transition.Generation == 0 || transition.Sequence == 0 || transition.OccurredAt.IsZero() {
		return false
	}
	switch transition.Code {
	case EventHistoryHealthProjectionRejected, EventHistoryHealthUnsigned,
		EventHistoryHealthSigningFailed, EventHistoryHealthWriteFailed:
	default:
		return false
	}
	if transition.State == EventHistoryHealthRecovered {
		return transition.Code == EventHistoryHealthWriteFailed && transition.SQLiteClass == "" &&
			transition.SQLitePrimaryCode == 0
	}
	if transition.State != EventHistoryHealthFailed {
		return false
	}
	if transition.Code != EventHistoryHealthWriteFailed {
		return transition.SQLiteClass == "" && transition.SQLitePrimaryCode == 0
	}
	return validEventHistorySQLiteDiagnostic(transition.SQLiteClass, transition.SQLitePrimaryCode)
}

// ValidEventHistoryHealthTransition validates the complete bounded transition
// contract at package boundaries. Consumers use this instead of independently
// reconstructing class/primary-code pairings that could drift.
func ValidEventHistoryHealthTransition(transition EventHistoryHealthTransition) bool {
	return validEventHistoryHealthTransition(transition)
}

func validEventHistorySQLiteDiagnostic(class EventHistorySQLiteClass, primary uint8) bool {
	switch class {
	case EventHistorySQLiteBusyLocked:
		return primary == 5 || primary == 6
	case EventHistorySQLiteDeadline:
		return primary == 0 || primary == 9
	case EventHistorySQLiteFull:
		return primary == 13
	case EventHistorySQLiteIO:
		return primary == 10
	case EventHistorySQLiteReadOnlyCantOpen:
		return primary == 8 || primary == 14
	case EventHistorySQLiteConstraintCorrupt:
		return primary == 11 || primary == 19 || primary == 26
	case EventHistorySQLiteUnavailable:
		return primary == 0
	case EventHistorySQLiteOther:
		return primary == 0 || primary >= 1 && primary <= 28 &&
			primary != 5 && primary != 6 && primary != 8 && primary != 9 &&
			primary != 10 && primary != 11 && primary != 13 && primary != 14 &&
			primary != 19 && primary != 26
	default:
		return false
	}
}

// ClassifyEventHistoryWriteFailure is the coarse SQLite class of a failed
// event-history write, the class gateway health reports, so the local-write
// loss journal can count each lost record under its reason (GAP-1129).
func ClassifyEventHistoryWriteFailure(err error) EventHistorySQLiteClass {
	class, _ := classifyEventHistorySQLiteFailure(err)
	return class
}

func classifyEventHistorySQLiteFailure(err error) (EventHistorySQLiteClass, uint8) {
	if errors.Is(err, context.DeadlineExceeded) {
		primary := sqlitePrimaryCode(err)
		if primary != 9 {
			primary = 0
		}
		return EventHistorySQLiteDeadline, primary
	}
	primary := sqlitePrimaryCode(err)
	switch primary {
	case 5, 6:
		return EventHistorySQLiteBusyLocked, primary
	case 9:
		return EventHistorySQLiteDeadline, primary
	case 13:
		return EventHistorySQLiteFull, primary
	case 10:
		return EventHistorySQLiteIO, primary
	case 8, 14:
		return EventHistorySQLiteReadOnlyCantOpen, primary
	case 11, 19, 26:
		return EventHistorySQLiteConstraintCorrupt, primary
	default:
		return EventHistorySQLiteOther, primary
	}
}

func sqlitePrimaryCode(err error) uint8 {
	var coded sqliteCoded
	if !errors.As(err, &coded) {
		return 0
	}
	primary := coded.Code() & 0xff
	// SQLite currently defines primary result codes 1 through 28. Never
	// expose an arbitrary driver-provided integer outside that allowlist.
	if primary < 1 || primary > 28 {
		return 0
	}
	return uint8(primary)
}

func projectedCompatibilityTarget(payload map[string]any) string {
	if target, _ := payload["target"].(string); target != "" {
		return target
	}
	// Scan and finding records name the asset only in their typed target
	// reference; without this a plugin scan row had no target (GAP-2272).
	// Egress records name the host in their network target reference, and
	// every other sandbox record its sandbox (GAP-0082).
	for _, field := range []string{
		"defenseclaw.scan.target_ref", "defenseclaw.finding.target_ref",
		"defenseclaw.network.target_ref", "defenseclaw.sandbox.name",
	} {
		if target, _ := payload[field].(string); strings.TrimSpace(target) != "" {
			return target
		}
	}
	// The OpenShell integration's own health (a gateway that does not
	// answer) names no sandbox: its target is OpenShell (GAP-0169).
	if subsystem, _ := payload["defenseclaw.health.subsystem"].(string); subsystem == string(gatewaylog.SubsystemOpenShell) {
		return subsystem
	}
	if layer, _ := payload["defenseclaw.emergency_stop.layer"].(string); strings.TrimSpace(layer) != "" {
		return strings.TrimSpace(layer)
	}
	if esAction, _ := payload["defenseclaw.emergency_stop.action"].(string); strings.TrimSpace(esAction) != "" {
		return "emergency-stop"
	}
	return ""
}

func projectedCompatibilityDetails(payload map[string]any, fallback, connector string) string {
	// Build readable details from the redacted projection, not the raw audit
	// event: alert-mode sandbox unavailability otherwise looks like a generic
	// event name, and using the raw subject would bypass the privacy profile.
	if fallback == observability.TelemetryEventSandboxHostRunUnavailable {
		person := projectedCompatibilityString(payload, "defenseclaw.user.name")
		if person == "" {
			person = projectedCompatibilityString(payload, "user.id")
		}
		if person == "" {
			person = "unknown"
		}
		reason := projectedCompatibilityString(payload, "defenseclaw.sandbox.managed.reason")
		if reason == "" {
			reason = "unknown"
		}
		if connector == "" {
			connector = "unknown"
		}
		details := fmt.Sprintf("sandbox host run unavailable: user %s, connector %s, reason %s", person, connector, reason)
		if holder := projectedCompatibilityString(payload, "defenseclaw.sandbox.slot.holder_account"); holder != "" {
			details += "; holder account " + holder
		}
		recovery := projectedCompatibilityString(payload, "defenseclaw.sandbox.slot.recovery")
		if recovery == "" && reason == "account_busy" &&
			projectedCompatibilityString(payload, "defenseclaw.sandbox.slot.holder_account") != "" {
			// An older projected record can lack advice. Construct the fixed
			// action from its projected holder, never the raw record.
			recovery = "Ask the account holding the slot to stop their sandboxes or use another host"
		}
		if recovery != "" {
			details += "; " + recovery
		}
		return details
	}
	if fallback == observability.TelemetryEventEmergencyStopStateChanged {
		var parts []string
		for _, field := range []struct{ key, name string }{
			{"defenseclaw.emergency_stop.action", "action"},
			{"defenseclaw.emergency_stop.epoch", "epoch"},
			{"defenseclaw.emergency_stop.directive_id", "directive_id"},
			{"defenseclaw.emergency_stop.mode", "mode"},
			{"defenseclaw.emergency_stop.count", "count"},
		} {
			if value, present := payload[field.key]; present && value != nil && fmt.Sprint(value) != "" {
				parts = append(parts, field.name+"="+fmt.Sprint(value))
			}
		}
		if reason := projectedCompatibilityString(payload, "defenseclaw.admin.reason"); reason != "" {
			parts = append(parts, fmt.Sprintf("reason=%q", reason))
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	}
	if fallback == observability.TelemetryEventEmergencyStopEnforcementSummary {
		var parts []string
		for _, field := range []struct{ key, name string }{
			{"defenseclaw.emergency_stop.layer", "layer"},
			{"defenseclaw.emergency_stop.mode", "mode"},
			{"defenseclaw.emergency_stop.count", "count"},
			{"defenseclaw.emergency_stop.epoch", "epoch"},
			{"defenseclaw.emergency_stop.directive_id", "directive_id"},
		} {
			if value, present := payload[field.key]; present && value != nil && fmt.Sprint(value) != "" {
				parts = append(parts, field.name+"="+fmt.Sprint(value))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	}
	for _, field := range []string{"message", "description", "reason"} {
		if value, ok := payload[field].(string); ok && value != "" {
			return value
		}
	}
	// Platform health records carry no message: name the subsystem, its state
	// and the (already redacted) reason, so an alert does not read only
	// "subsystem.degraded".
	if subsystem, ok := payload["defenseclaw.health.subsystem"].(string); ok && subsystem != "" {
		label := subsystem
		if name, _ := payload["defenseclaw.sandbox.name"].(string); subsystem == string(gatewaylog.SubsystemOpenShell) && strings.TrimSpace(name) != "" {
			// One sandbox's health (the target names it), not the OpenShell
			// integration's (GAP-0160).
			label = "sandbox"
		}
		if state, ok := payload["defenseclaw.health.state"].(string); ok && state != "" {
			label += " " + state
		}
		if summary, ok := payload["defenseclaw.health.error_summary"].(string); ok && strings.TrimSpace(summary) != "" {
			return label + ": " + strings.TrimSpace(summary)
		}
		// Delivery failures carry only a stable failure code (for example
		// request_timeout); name it so the alert says why it fired.
		if code, ok := payload["defenseclaw.schema.error_code"].(string); ok && strings.TrimSpace(code) != "" {
			return label + ": " + strings.TrimSpace(code)
		}
		return label
	}
	// Scan summaries carry no message: say what the scanner found, as the
	// pre-v8 scan rows did, instead of only "scan.completed" (GAP-2272).
	if scannerName, ok := payload["defenseclaw.scan.scanner"].(string); ok && scannerName != "" {
		label := "scanner=" + scannerName
		for _, field := range []struct{ key, name string }{
			{"defenseclaw.scan.target_type", "target_type"},
			{"defenseclaw.scan.finding_count", "findings"},
			{"defenseclaw.scan.severity_max", "max_severity"},
			{"defenseclaw.scan.verdict", "verdict"},
			// The judge model the scan ran with (GAP-2435).
			{"gen_ai.request.model", "judge"},
		} {
			if value, present := payload[field.key]; present && value != nil && fmt.Sprint(value) != "" {
				label += " " + field.name + "=" + fmt.Sprint(value)
			}
		}
		return label
	}
	// Sandbox records carry no message: name the sandbox, and for an egress
	// decision the decision, the binary, its code and why, instead of only
	// "egress.blocked" (GAP-0082). The reason is free text, so it goes last.
	if sandbox, ok := payload["defenseclaw.sandbox.name"].(string); ok && strings.TrimSpace(sandbox) != "" {
		label := fallback + " sandbox=" + strings.TrimSpace(sandbox)
		if decision, ok := payload["defenseclaw.network.decision"].(string); ok && decision != "" {
			label = "decision=" + decision + " sandbox=" + strings.TrimSpace(sandbox)
			for _, field := range []struct{ key, name string }{
				{"defenseclaw.sandbox.process.executable", "binary"},
				{"defenseclaw.network.decision_code", "code"},
				{"defenseclaw.network.reason", "reason"},
			} {
				if value, ok := payload[field.key].(string); ok && strings.TrimSpace(value) != "" {
					label += " " + field.name + "=" + strings.TrimSpace(value)
				}
			}
		}
		return label
	}
	return fallback
}

// enforcementBlockEvaluationSQL is enforcementBlockCompatibility's lookup;
// the sparse-key index test runs EXPLAIN on it (GAP-1793).
const enforcementBlockEvaluationSQL = `
		SELECT COALESCE(payload_json, '') FROM audit_events
		WHERE evaluation_id = ? AND event_name = ?
		ORDER BY rowid DESC LIMIT 1`

// enforcementBlockCompatibility names what a generated enforcement.block.applied
// row blocked and why. That family carries only identifiers, so a guardrail
// proxy prompt block was listed in alerts as "block | | enforcement.block.applied"
// (GAP-1895). Its guardrail evaluation row (same evaluation_id, already
// projected into this table) holds the direction, rule ids and reason.
func enforcementBlockCompatibility(ctx context.Context, tx *sql.Tx, evaluationID string) (string, string) {
	var payload string
	if err := tx.QueryRowContext(ctx, enforcementBlockEvaluationSQL,
		evaluationID, observability.TelemetryEventGuardrailEvaluationCompleted,
	).Scan(&payload); err != nil {
		return "", ""
	}
	var fields map[string]any
	if json.Unmarshal([]byte(payload), &fields) != nil {
		return "", ""
	}
	text := func(key string) string {
		value, _ := fields[key].(string)
		return strings.TrimSpace(value)
	}
	direction := text("defenseclaw.guardrail.target_type")
	parts := []string{"decision=blocked"}
	if direction != "" {
		parts = append(parts, "direction="+direction)
	}
	if reason := text("defenseclaw.guardrail.reason"); reason != "" {
		parts = append(parts, "reason="+reason)
	} else if ids, ok := fields["defenseclaw.guardrail.rule_ids"].([]any); ok && len(ids) > 0 {
		rules := make([]string, 0, len(ids))
		for _, id := range ids {
			if value, ok := id.(string); ok && value != "" {
				rules = append(rules, value)
			}
		}
		if len(rules) > 0 {
			parts = append(parts, "rule="+strings.Join(rules, ","))
		}
	}
	if len(parts) == 1 {
		return "", ""
	}
	return direction, strings.Join(parts, " ")
}

// keptCompatibilityValue returns the value a historical column may hold for a
// compatibility-only body field: the source value when the profile kept it,
// the projected value when the profile rewrote it, and false when the profile
// removed it (the caller keeps its projected default).
func keptCompatibilityValue(projected map[string]any, field, source string) (string, bool) {
	value, present := projected[field].(string)
	switch {
	case source == "" || value == source:
		return source, true
	case present:
		return value, true
	default:
		return "", false
	}
}

func projectedCompatibilityString(payload map[string]any, field string) string {
	if field == "" {
		return ""
	}
	value, _ := payload[field].(string)
	return value
}

func (writer *EventHistoryWriter) integrity(
	ctx context.Context,
	projectedEnvelope []byte,
) (payloadHMAC, algorithm, keyID string, unsigned bool, err error) {
	if writer.signer == nil {
		return "", "", "", true, nil
	}
	keyID = writer.signer.KeyID()
	if err := validateIntegrityKeyID(keyID); err != nil {
		return "", "", "", false, err
	}
	message := projectionIntegrityMessage(projectedEnvelope, ProjectionIntegrityAlgorithm, keyID)
	signature, signErr := writer.signer.HMACSHA256(ctx, message)
	for index := range message {
		message[index] = 0
	}
	if errors.Is(signErr, ErrIntegrityKeyUnavailable) {
		return "", "", "", true, nil
	}
	if signErr != nil {
		if errors.Is(signErr, context.Canceled) || errors.Is(signErr, context.DeadlineExceeded) {
			return "", "", "", false, signErr
		}
		return "", "", "", false, errors.New("audit: sign v8 event-history projection failed")
	}
	if len(signature) != sha256.Size {
		return "", "", "", false, fmt.Errorf("audit: projection integrity signer returned an invalid digest")
	}
	return hex.EncodeToString(signature), ProjectionIntegrityAlgorithm, keyID, false, nil
}

func validateIntegrityKeyID(keyID string) error {
	if keyID == "" || !utf8.ValidString(keyID) || len(keyID) > observability.MaxCorrelationIDBytes {
		return fmt.Errorf("audit: projection integrity key ID is invalid")
	}
	for _, character := range keyID {
		if character < 0x20 || character == 0x7f {
			return fmt.Errorf("audit: projection integrity key ID is invalid")
		}
	}
	return nil
}

func validateLocalProjection(
	record observability.Record,
	projection observabilityredaction.Projection,
	expectedProfile observabilityredaction.ProfileName,
) ([]byte, []byte, error) {
	if !observability.IsStableToken(string(expectedProfile)) {
		return nil, nil, fmt.Errorf("audit: effective local redaction profile is invalid")
	}
	canonicalEnvelope, err := record.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("audit: canonical log record is invalid")
	}
	projectedEnvelope, err := projection.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("audit: local log projection is invalid")
	}
	canonical, err := decodeEnvelope(canonicalEnvelope)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: canonical log record is invalid")
	}
	projected, err := decodeEnvelope(projectedEnvelope)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: local log projection is invalid")
	}

	for key, value := range canonical {
		switch key {
		case "body", "field_classes":
			continue
		}
		projectedValue, present := projected[key]
		if !present || !bytes.Equal(value, projectedValue) {
			return nil, nil, fmt.Errorf("audit: record and local projection do not correspond")
		}
	}
	if len(projected) != len(canonical)+1 {
		return nil, nil, fmt.Errorf("audit: local log projection has an invalid envelope")
	}

	payloadJSON := projection.Payload().Bytes()
	if len(payloadJSON) == 0 || !bytes.Equal(projected["body"], payloadJSON) {
		return nil, nil, fmt.Errorf("audit: local log projection payload is invalid")
	}
	if _, exists := projected["instrument_data"]; exists {
		return nil, nil, fmt.Errorf("audit: local log projection has an invalid payload arm")
	}

	var metadata observabilityredaction.ProjectionMetadata
	if err := json.Unmarshal(projected["projection"], &metadata); err != nil ||
		!reflect.DeepEqual(metadata, projection.Metadata()) {
		return nil, nil, fmt.Errorf("audit: local log projection metadata is invalid")
	}
	if metadata.RedactionProfile != string(expectedProfile) {
		return nil, nil, fmt.Errorf("audit: local log projection profile does not match the effective route")
	}
	var projectedClasses map[string]observability.FieldClass
	if err := json.Unmarshal(projected["field_classes"], &projectedClasses); err != nil {
		return nil, nil, fmt.Errorf("audit: local log projection field classes are invalid")
	}
	canonicalClasses := record.FieldClasses()
	for pointer, class := range projectedClasses {
		if canonicalClass, present := canonicalClasses[pointer]; !present || canonicalClass != class {
			return nil, nil, fmt.Errorf("audit: record and local projection field classes do not correspond")
		}
	}
	return append([]byte(nil), projectedEnvelope...), append([]byte(nil), payloadJSON...), nil
}

// VerifyEventHistoryRecord verifies one stored projection without returning its
// content. A missing/rotated key is distinct from corruption.
func (writer *EventHistoryWriter) VerifyEventHistoryRecord(
	ctx context.Context,
	recordID string,
) (EventHistoryVerification, error) {
	if writer == nil || writer.store == nil || writer.store.db == nil {
		return EventHistoryVerification{}, fmt.Errorf("audit: v8 event-history writer is not initialized")
	}
	if ctx == nil {
		return EventHistoryVerification{}, fmt.Errorf("audit: v8 event-history context is required")
	}
	if recordID == "" || len(recordID) > observability.MaxRecordIDBytes || !utf8.ValidString(recordID) {
		return EventHistoryVerification{}, fmt.Errorf("audit: v8 event-history record ID is invalid")
	}
	var projected, projectionHash, payloadHMAC, algorithm, keyID string
	err := writer.store.db.QueryRowContext(ctx, `
		SELECT COALESCE(projected_record_json,''), COALESCE(projection_hash,''),
		       COALESCE(payload_hmac,''), COALESCE(integrity_algorithm,''),
		       COALESCE(integrity_key_id,'')
		FROM audit_events WHERE id = ?`, recordID).Scan(
		&projected, &projectionHash, &payloadHMAC, &algorithm, &keyID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EventHistoryVerification{}, fmt.Errorf("audit: v8 event-history record was not found")
		}
		return EventHistoryVerification{}, fmt.Errorf("audit: read v8 event-history verification fields: %w", err)
	}
	return writer.verifyStoredProjection(ctx, recordID, []byte(projected), projectionHash, payloadHMAC, algorithm, keyID)
}

func (writer *EventHistoryWriter) verifyStoredProjection(
	ctx context.Context,
	recordID string,
	projected []byte,
	projectionHash, payloadHMAC, algorithm, keyID string,
) (EventHistoryVerification, error) {
	result := EventHistoryVerification{RecordID: recordID}
	if len(projected) == 0 && projectionHash == "" && payloadHMAC == "" && algorithm == "" && keyID == "" {
		result.Status = EventHistoryNotProjected
		return result, nil
	}
	digest := sha256.Sum256(projected)
	wantHash := ProjectionHashAlgorithm + ":" + hex.EncodeToString(digest[:])
	result.ProjectionHashValid = subtle.ConstantTimeCompare([]byte(projectionHash), []byte(wantHash)) == 1
	if !result.ProjectionHashValid {
		result.Status = EventHistoryHashMismatch
		return result, nil
	}
	// A projection that names its field class set is whole only with that
	// set, unchanged (field_class_sets.go).
	if err := writer.store.checkFieldClassSet(ctx, projected); err != nil {
		if !errors.Is(err, errFieldClassSetMissing) {
			return EventHistoryVerification{}, err
		}
		result.ProjectionHashValid = false
		result.Status = EventHistoryHashMismatch
		return result, nil
	}
	if payloadHMAC == "" && algorithm == "" && keyID == "" {
		result.Status = EventHistoryUnsigned
		return result, nil
	}
	if payloadHMAC == "" || algorithm != ProjectionIntegrityAlgorithm || validateIntegrityKeyID(keyID) != nil {
		result.Status = EventHistoryInvalidIntegrity
		return result, nil
	}
	result.IntegrityKeyID = keyID
	storedMAC, err := hex.DecodeString(payloadHMAC)
	if err != nil || len(storedMAC) != sha256.Size {
		result.Status = EventHistoryInvalidIntegrity
		return result, nil
	}
	if writer.signer == nil || writer.signer.KeyID() != keyID {
		result.Status = EventHistoryKeyUnavailable
		return result, nil
	}
	message := projectionIntegrityMessage(projected, algorithm, keyID)
	calculated, signErr := writer.signer.HMACSHA256(ctx, message)
	for index := range message {
		message[index] = 0
	}
	if errors.Is(signErr, ErrIntegrityKeyUnavailable) {
		result.Status = EventHistoryKeyUnavailable
		return result, nil
	}
	if signErr != nil {
		return EventHistoryVerification{}, errors.New("audit: verify v8 event-history projection failed")
	}
	if len(calculated) != sha256.Size || !hmac.Equal(storedMAC, calculated) {
		result.Status = EventHistoryHMACMismatch
		return result, nil
	}
	result.Status = EventHistoryVerified
	result.IntegrityVerified = true
	return result, nil
}

func projectionIntegrityMessage(projectedEnvelope []byte, algorithm, keyID string) []byte {
	message := make([]byte, 0, len(projectionIntegrityDomain)+len(algorithm)+len(keyID)+3+len(projectedEnvelope))
	message = append(message, projectionIntegrityDomain...)
	message = append(message, 0)
	message = append(message, algorithm...)
	message = append(message, 0)
	message = append(message, keyID...)
	message = append(message, 0)
	message = append(message, projectedEnvelope...)
	return message
}

func decodeEnvelope(encoded []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	var envelope map[string]json.RawMessage
	if err := decoder.Decode(&envelope); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("trailing envelope data")
	}
	return envelope, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
