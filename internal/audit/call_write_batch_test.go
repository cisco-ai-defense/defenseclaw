// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

// GAP-0503: a stalled SQLite connection cannot retain hook-call flushes after
// their persistence deadlines. Every queued row must settle as a reported
// loss, and no timed-out row may be written when the connection returns.
func TestCallWriteBatchStalledConnectionFloodHonorsDeadlines(t *testing.T) {
	store, writer := newGroupCommitWriter(t)
	conn := holdWriterConn(t, store)
	const calls = 300
	const interval = time.Second / 25
	var active, peak, dropped atomic.Int64
	var wg sync.WaitGroup
	for index := range calls {
		record := newV8HistoryRecord(t, fmt.Sprintf("call-stall-%03d", index), "private")
		projection := projectV8HistoryRecord(t, record, observabilityredaction.ProfileNone)
		wg.Add(1)
		go func() {
			defer wg.Done()
			inFlight := active.Add(1)
			defer active.Add(-1)
			for observed := peak.Load(); inFlight > observed; observed = peak.Load() {
				if peak.CompareAndSwap(observed, inFlight) {
					break
				}
			}
			deadline, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			call := WithCallWriteBatch(deadline, store)
			writeCtx, report := WithCallWriteReport(call, store, func(err error) {
				if err != nil {
					dropped.Add(1)
				}
			})
			if err := writer.AppendContext(writeCtx, record, projection); err == nil && report.Deferred() {
				CloseCallWrites(call)
			}
		}()
		time.Sleep(interval)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
	}
	remaining, maximum, losses := active.Load(), peak.Load(), dropped.Load()
	_ = conn.Close()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("flushes did not finish after the held connection was released")
	}
	if remaining != 0 || maximum > 40 || losses != calls {
		t.Errorf("held-connection flood: active=%d peak=%d reported_dropped=%d, want 0, <=40, %d", remaining, maximum, losses, calls)
	}
	if got := countAuditEvents(t, store, "call-stall-000"); got != 0 {
		t.Errorf("a deadline-expired row committed after the connection returned: %d", got)
	}
}

// observeTransactions records the op of every grouped transaction.
func observeTransactions(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var ops []string
	previous := writeGroupBatchObserved
	writeGroupBatchObserved = func(op string, _ int) {
		mu.Lock()
		ops = append(ops, op)
		mu.Unlock()
	}
	t.Cleanup(func() { writeGroupBatchObserved = previous })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ops...)
	}
}

// GAP-1303, GAP-1791, GAP-0614: the event-history appends of one hook call
// commit in one transaction at its flush, not one each, and the work queued
// behind them (the export) runs only after that commit.
func TestCallWriteBatchCommitsTheCallsAppendsTogether(t *testing.T) {
	store, writer := newGroupCommitWriter(t)
	transactions := observeTransactions(t)
	ctx := WithCallWriteBatch(context.Background(), store)
	ids := []string{"call-batch-1", "call-batch-2", "call-batch-3"}
	for _, id := range ids {
		record := newV8HistoryRecord(t, id, "private")
		if err := writer.AppendContext(ctx, record, projectV8HistoryRecord(t, record, observabilityredaction.ProfileNone)); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	two := newV8HistoryRecord(t, "call-batch-4", "private")
	three := newV8HistoryRecord(t, "call-batch-5", "private")
	if err := writer.AppendBatchContext(ctx, []observability.Record{two, three}, []observabilityredaction.Projection{
		projectV8HistoryRecord(t, two, observabilityredaction.ProfileNone),
		projectV8HistoryRecord(t, three, observabilityredaction.ProfileNone),
	}); err != nil {
		t.Fatalf("append batch: %v", err)
	}
	ids = append(ids, "call-batch-4", "call-batch-5")
	if got := countAuditEvents(t, store, ids...); got != 0 {
		t.Fatalf("%d rows committed before the flush", got)
	}
	exportedAfter := -1
	if !DeferAfterCallWrites(ctx, store, func() { exportedAfter = countAuditEvents(t, store, ids...) }) {
		t.Fatal("no open batch took the export")
	}
	FlushCallWrites(ctx)
	if exportedAfter != len(ids) {
		t.Fatalf("export ran with %d of %d rows committed", exportedAfter, len(ids))
	}
	if got := transactions(); len(got) != 1 || got[0] != "hook_call_transaction" {
		t.Fatalf("transactions = %v, want one hook_call_transaction", got)
	}
	// Closed, the batch takes nothing: a later write commits on its own.
	CloseCallWrites(ctx)
	late := newV8HistoryRecord(t, "call-batch-late", "private")
	if err := writer.AppendContext(ctx, late, projectV8HistoryRecord(t, late, observabilityredaction.ProfileNone)); err != nil {
		t.Fatal(err)
	}
	if got := countAuditEvents(t, store, "call-batch-late"); got != 1 {
		t.Fatalf("a write after close was not committed at once (%d rows)", got)
	}
	if DeferAfterCallWrites(ctx, store, func() {}) {
		t.Fatal("a closed batch took work")
	}
}

// A write the shared transaction could not commit is written again on its
// own, and the caller that tracks it sees its failure; the other writes of
// the call commit.
func TestCallWriteBatchReportsAWriteThatFailed(t *testing.T) {
	store, writer := newGroupCommitWriter(t)
	ctx := WithCallWriteBatch(context.Background(), store)
	good := newV8HistoryRecord(t, "call-good", "private")
	bad := newV8HistoryRecord(t, "call-bad", "private")
	if err := writer.AppendContext(ctx, good, projectV8HistoryRecord(t, good, observabilityredaction.ProfileNone)); err != nil {
		t.Fatal(err)
	}
	badCtx, outcome := WithCallWriteOutcome(ctx)
	// A projection of another record does not belong to this one.
	if err := writer.AppendContext(badCtx, bad, projectV8HistoryRecord(t, good, observabilityredaction.ProfileNone)); err != nil {
		t.Fatalf("the queued append failed before the flush: %v", err)
	}
	goodCtx, goodOutcome := WithCallWriteOutcome(ctx)
	other := newV8HistoryRecord(t, "call-other", "private")
	if err := writer.AppendContext(goodCtx, other, projectV8HistoryRecord(t, other, observabilityredaction.ProfileNone)); err != nil {
		t.Fatal(err)
	}
	FlushCallWrites(ctx)
	if outcome.Err() == nil {
		t.Fatal("the failed append reported success")
	}
	if goodOutcome.Err() != nil {
		t.Fatalf("a committed append reported %v", goodOutcome.Err())
	}
	for id, want := range map[string]int{"call-good": 1, "call-bad": 0, "call-other": 1} {
		if got := countAuditEvents(t, store, id); got != want {
			t.Errorf("%s: %d rows, want %d", id, got, want)
		}
	}
}

// Correlation observations of a call join its transaction too.
func TestCallWriteBatchCommitsObservationsWithTheAppends(t *testing.T) {
	store, writer := newGroupCommitWriter(t)
	transactions := observeTransactions(t)
	ctx := WithCallWriteBatch(context.Background(), store)
	record := newV8HistoryRecord(t, "call-observed", "private")
	if err := writer.AppendContext(ctx, record, projectV8HistoryRecord(t, record, observabilityredaction.ProfileNone)); err != nil {
		t.Fatal(err)
	}
	repo, err := store.CorrelationRepository()
	if err != nil {
		t.Fatal(err)
	}
	if !CallWritesOpen(ctx, store) {
		t.Fatal("the batch is not open")
	}
	// No observation: nothing is queued and nothing fails.
	if err := repo.RecordObservations(ctx); err != nil {
		t.Fatal(err)
	}
	FlushCallWrites(ctx)
	if got := transactions(); len(got) != 1 || got[0] != "hook_call_transaction" {
		t.Fatalf("transactions = %v, want one hook_call_transaction", got)
	}
	if got := countAuditEvents(t, store, "call-observed"); got != 1 {
		t.Fatalf("%d rows", got)
	}
}

func countScanResults(t *testing.T, store *Store, id string) int {
	t.Helper()
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM scan_results WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func hookRuleScan(id string, findings ...scanner.Finding) *scanner.ScanResult {
	return &scanner.ScanResult{
		ScanID: id, Scanner: "hook-rules", Target: "claudecode:PreToolUse", TargetType: "tool_call",
		Timestamp: time.Now().UTC(), Findings: findings,
	}
}

// GAP-1790, GAP-1791: the rule scan of a benign hook call (a runtime scan
// without findings) commits with the call's other writes at its flush, not
// in a transaction of its own on the store's one connection before the
// verdict. A scan with findings, and a scan outside a call, still commit at
// once.
func TestHookScanSummaryCommitsWithTheCallsWrites(t *testing.T) {
	store, _ := newGroupCommitWriter(t)
	logger := NewLogger(store)
	transactions := observeTransactions(t)
	ctx := WithCallWriteBatch(context.Background(), store)
	benign := uuid.Must(uuid.NewV7()).String()
	if _, err := logger.persistScanWithCorrelation(ctx, hookRuleScan(benign), "allow",
		ScanCorrelation{EvaluationID: "eval-benign", SessionID: "s1"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := countScanResults(t, store, benign); got != 0 {
		t.Fatalf("the benign scan summary committed before the call's flush (%d rows)", got)
	}
	found := uuid.Must(uuid.NewV7()).String()
	if _, err := logger.persistScanWithCorrelation(ctx, hookRuleScan(found, scanner.Finding{
		ID: "f1", Severity: scanner.SeverityHigh, Title: "T", Scanner: "hook-rules", RuleID: "hook.cat.slug",
	}), "block", ScanCorrelation{EvaluationID: "eval-found", SessionID: "s1"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := countScanResults(t, store, found); got != 1 {
		t.Fatalf("a scan with findings waited for the flush (%d rows)", got)
	}
	FlushCallWrites(ctx)
	if got := countScanResults(t, store, benign); got != 1 {
		t.Fatalf("the benign scan summary was not committed by the flush (%d rows)", got)
	}
	if got := transactions(); len(got) != 1 || got[0] != "hook_call_transaction" {
		t.Fatalf("transactions = %v, want one hook_call_transaction", got)
	}
	CloseCallWrites(ctx)
	outside := uuid.Must(uuid.NewV7()).String()
	if _, err := logger.persistScanWithCorrelation(ctx, hookRuleScan(outside), "allow",
		ScanCorrelation{EvaluationID: "eval-late"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := countScanResults(t, store, outside); got != 1 {
		t.Fatalf("a scan after the batch closed did not commit at once (%d rows)", got)
	}
}

// GAP-1790: a runtime scan does not wait on the finding lifecycle lock, which
// only the current-state projection of an asset scan needs. Holding it around
// every hook's scan transaction queued the hooks one behind another.
func TestRuntimeScanDoesNotWaitOnTheFindingLifecycleLock(t *testing.T) {
	store, _ := newGroupCommitWriter(t)
	store.findingLifecycleMu.Lock()
	locked := true
	defer func() {
		if locked {
			store.findingLifecycleMu.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := store.PersistScanLifecycle(scanner.ScanSummaryParams{
			ScanID: uuid.Must(uuid.NewV7()).String(), Scanner: "hook-rules", Target: "claudecode:PreToolUse",
			TargetType: "tool_call", Timestamp: time.Now().UTC(), Verdict: "allow", EvaluationID: "eval-1",
		}, nil, scanner.ScanFindingMeta{EvaluationID: "eval-1"})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		store.findingLifecycleMu.Unlock()
		locked = false
		<-done
		t.Fatal("a runtime scan waited on the finding lifecycle lock")
	}
}

// #1384: ToolChainRepository.PreparePending (with WithDeferToolChainPending),
// the call's event-history append + correlation observation, and
// DeferMarkOccurrenceCanonicalPersisted all commit in one hook_call_transaction.
func TestCallWriteBatchCoalescesPreparePendingAndReceiptAcceptance(t *testing.T) {
	fixture := newToolChainFixture(t, filepath.Join(t.TempDir(), "audit.db"))
	writer, err := NewEventHistoryWriter(fixture.store, &testProjectionSigner{keyID: "integrity-key-v1"},
		&testEventHistoryHealthReporter{}, testLocalProfileResolver{profile: observabilityredaction.ProfileNone})
	if err != nil {
		t.Fatal(err)
	}
	now := fixture.now
	inputFP := correlationDigest("pre-tool-body")
	event := receiptAcceptanceEvent(t, fixture.instance, CorrelationRailHook, "tool.call", now)
	event.FingerprintSHA256 = inputFP
	claim := CorrelationReceiptClaim{
		SourceKeyDigest:   correlationDigest("receipt-coalesce"),
		FingerprintSHA256: inputFP,
		ReceivedAt:        now,
		ExpiresAt:         now.Add(time.Hour),
	}

	transactions := observeTransactions(t)
	occurrence, err := fixture.correl.RunOccurrence(t.Context(), CorrelationOccurrenceInput{
		Event: event, Receipt: &claim,
	}, func(txCtx context.Context, tx *CorrelationTx, occ CorrelationOccurrenceResult) error {
		_, err := tx.PutIdentifier(txCtx, CorrelationIdentifier{
			SemanticEventID: occ.SemanticEventID, ConnectorInstanceID: fixture.instance.ConnectorInstanceID,
			Namespace: "fixture", Kind: CorrelationIdentifierSession,
			ValueDigest: correlationDigest("sess-coalesce"), NormalizedValue: "sess-coalesce",
			SourceField: "session", Origin: CorrelationOriginReported,
			ProfileVersion: fixture.instance.ProfileVersion, ObservedAt: now,
		})
		return err
	})
	if err != nil || occurrence.Receipt == nil {
		t.Fatalf("RunOccurrence: occ=%+v err=%v", occurrence, err)
	}
	if got := transactions(); len(got) != 1 || got[0] != "hook_call_transaction" {
		t.Fatalf("after RunOccurrence transactions = %v, want 1 hook_call_transaction", got)
	}

	ctx := WithCallWriteBatch(t.Context(), fixture.store)
	// Queue PreparePending on the call's batch.
	prepareInput := ToolChainPreparePendingInput{
		ConnectorInstanceID:  fixture.instance.ConnectorInstanceID,
		ToolInvocationDigest: correlationDigest("tool-inv-1"),
		PreSemanticEventID:   occurrence.SemanticEventID,
		PreInputFingerprint:  inputFP,
		RulesetFingerprint:   correlationDigest("ruleset-coalesce"),
		Projection:           guardrail.ToolChainProjection{ParseStatus: actionfacts.StatusComplete},
	}
	if res, err := fixture.chain.PreparePending(WithDeferToolChainPending(ctx), prepareInput); err != nil || res.Status != ToolChainPendingPrepared {
		t.Fatalf("PreparePending deferred: res=%+v err=%v", res, err)
	}
	// Queue audit row + export-eligible observation + deferred receipt acceptance.
	auditCtx, auditOutcome := WithCallWriteOutcome(ctx)
	record := newV8HistoryRecord(t, "call-coalesce-1", "private")
	if err := writer.AppendContext(auditCtx, record, projectV8HistoryRecord(t, record, observabilityredaction.ProfileNone)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := fixture.correl.RecordObservations(auditCtx, CorrelationObservation{
		RecordID:        uuid.Must(uuid.NewV7()).String(),
		SemanticEventID: occurrence.SemanticEventID,
		Signal:          CorrelationSignalLogs,
		Bucket:          "guardrail.evaluation",
		EventName:       "hook_decision",
		ObservedAt:      now,
		Status:          CorrelationObservationExportEligible,
	}); err != nil {
		t.Fatalf("RecordObservations: %v", err)
	}
	receiptStatus, queued := fixture.correl.DeferMarkOccurrenceCanonicalPersisted(
		ctx, *occurrence.Receipt, now.Add(time.Millisecond), auditOutcome,
	)
	if !queued || receiptStatus == nil {
		t.Fatal("DeferMarkOccurrenceCanonicalPersisted did not join the open CallWriteBatch")
	}

	// Nothing from the batch should be committed before FlushCallWrites.
	var pendingCount, acceptedCount int
	if err := fixture.store.db.QueryRow(`SELECT COUNT(*) FROM guardrail_chain_pending_actions`).Scan(&pendingCount); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.db.QueryRow(`SELECT COUNT(*) FROM correlation_receipts WHERE accepted_time_unix_nano IS NOT NULL`).Scan(&acceptedCount); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 0 || acceptedCount != 0 || receiptStatus.Accepted() {
		t.Fatalf("before flush: pending=%d accepted=%d status=%t, want 0/0/false", pendingCount, acceptedCount, receiptStatus.Accepted())
	}

	FlushCallWrites(ctx)
	if err := auditOutcome.Err(); err != nil {
		t.Fatalf("auditOutcome.Err() = %v", err)
	}
	if !receiptStatus.Accepted() {
		t.Fatal("deferred receipt was not marked accepted after flush")
	}
	if err := fixture.store.db.QueryRow(`SELECT COUNT(*) FROM guardrail_chain_pending_actions`).Scan(&pendingCount); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.db.QueryRow(`SELECT COUNT(*) FROM correlation_receipts WHERE accepted_time_unix_nano IS NOT NULL`).Scan(&acceptedCount); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 1 || acceptedCount != 1 || countAuditEvents(t, fixture.store, "call-coalesce-1") != 1 {
		t.Fatalf("after flush: pending=%d accepted=%d audit=%d, want 1/1/1", pendingCount, acceptedCount, countAuditEvents(t, fixture.store, "call-coalesce-1"))
	}
	// Exactly 2 total hook_call_transactions: RunOccurrence + single FlushCallWrites.
	if got := transactions(); len(got) != 2 || got[0] != "hook_call_transaction" || got[1] != "hook_call_transaction" {
		t.Fatalf("transactions = %v, want 2 hook_call_transactions", got)
	}
	CloseCallWrites(ctx)
}

// Fail-closed invariant: when a required audit outcome fails inside the batch
// transaction, DeferMarkOccurrenceCanonicalPersisted must skip receipt
// acceptance even if an earlier observation is already present.
func TestCallWriteBatchSkipsReceiptAcceptanceWhenRequiredOutcomeFails(t *testing.T) {
	store, repo := newCorrelationTestStore(t)
	instance := mustCorrelationInstance(t, repo, "claudecode", ConnectorCustodyHookOnly)
	now := time.Now().UTC()
	inputFP := correlationDigest("fail-closed-body")
	event := receiptAcceptanceEvent(t, instance, CorrelationRailHook, "tool.call", now)
	event.FingerprintSHA256 = inputFP
	claim := CorrelationReceiptClaim{
		SourceKeyDigest:   correlationDigest("receipt-fail-closed"),
		FingerprintSHA256: inputFP,
		ReceivedAt:        now,
		ExpiresAt:         now.Add(time.Hour),
	}
	occ, err := repo.RunOccurrence(t.Context(), CorrelationOccurrenceInput{Event: event, Receipt: &claim}, nil)
	if err != nil || occ.Receipt == nil {
		t.Fatalf("RunOccurrence: occ=%+v err=%v", occ, err)
	}
	// Pre-seed an earlier observation (e.g., scan observation) to prove the
	// outcome gate blocks receipt acceptance even when SQL EXISTS would match.
	if err := repo.RecordObservations(t.Context(), CorrelationObservation{
		RecordID:        uuid.Must(uuid.NewV7()).String(),
		SemanticEventID: occ.SemanticEventID,
		Signal:          CorrelationSignalLogs,
		Bucket:          "security.scan",
		EventName:       "scan",
		ObservedAt:      now,
		Status:          CorrelationObservationExportEligible,
	}); err != nil {
		t.Fatal(err)
	}

	ctx := WithCallWriteBatch(t.Context(), store)
	batch := deferringBatch(ctx, store)
	auditCtx, auditOutcome := WithCallWriteOutcome(ctx)
	sentinel := errors.New("simulated audit write failure")
	batch.add(&deferredCallWrite{
		ctx:     auditCtx,
		outcome: auditOutcome,
		run:     func(context.Context, *sql.Tx) error { return sentinel },
		alone:   func(context.Context) error { return sentinel },
	})
	receiptStatus, queued := repo.DeferMarkOccurrenceCanonicalPersisted(
		ctx, *occ.Receipt, now.Add(time.Millisecond), auditOutcome,
	)
	if !queued || receiptStatus == nil {
		t.Fatal("DeferMarkOccurrenceCanonicalPersisted did not queue")
	}
	FlushCallWrites(ctx)
	if !errors.Is(auditOutcome.Err(), sentinel) {
		t.Fatalf("auditOutcome.Err() = %v, want %v", auditOutcome.Err(), sentinel)
	}
	if receiptStatus.Accepted() {
		t.Fatal("receipt was marked accepted despite required audit outcome failing")
	}
	var acceptedCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM correlation_receipts WHERE accepted_time_unix_nano IS NOT NULL`).Scan(&acceptedCount); err != nil {
		t.Fatal(err)
	}
	if acceptedCount != 0 {
		t.Fatalf("accepted_time_unix_nano set on %d receipts, want 0", acceptedCount)
	}
	CloseCallWrites(ctx)
}

// Secure Client invariant: secureClientSchema disables both deferred
// PreparePending and deferred receipt acceptance, keeping Secure Client's
// transaction boundaries byte-identical.
func TestCallWriteBatchSecureClientSkipsCoalescing(t *testing.T) {
	fixture := newToolChainFixture(t, filepath.Join(t.TempDir(), "audit.db"))
	fixture.store.secureClientSchema = true
	now := fixture.now
	inputFP := correlationDigest("sc-body")
	event := receiptAcceptanceEvent(t, fixture.instance, CorrelationRailHook, "tool.call", now)
	event.FingerprintSHA256 = inputFP
	claim := CorrelationReceiptClaim{
		SourceKeyDigest:   correlationDigest("sc-receipt"),
		FingerprintSHA256: inputFP,
		ReceivedAt:        now,
		ExpiresAt:         now.Add(time.Hour),
	}
	occ, err := fixture.correl.RunOccurrence(t.Context(), CorrelationOccurrenceInput{Event: event, Receipt: &claim},
		func(txCtx context.Context, tx *CorrelationTx, occ CorrelationOccurrenceResult) error {
			_, err := tx.PutIdentifier(txCtx, CorrelationIdentifier{
				SemanticEventID: occ.SemanticEventID, ConnectorInstanceID: fixture.instance.ConnectorInstanceID,
				Namespace: "fixture", Kind: CorrelationIdentifierSession,
				ValueDigest: correlationDigest("sc-sess"), NormalizedValue: "sc-sess",
				SourceField: "session", Origin: CorrelationOriginReported,
				ProfileVersion: fixture.instance.ProfileVersion, ObservedAt: now,
			})
			return err
		})
	if err != nil || occ.Receipt == nil {
		t.Fatalf("RunOccurrence (SC): occ=%+v err=%v", occ, err)
	}
	ctx := WithCallWriteBatch(t.Context(), fixture.store)
	if _, queued := fixture.correl.DeferMarkOccurrenceCanonicalPersisted(ctx, *occ.Receipt, now); queued {
		t.Fatal("Secure Client deferred receipt acceptance")
	}
	prepareInput := ToolChainPreparePendingInput{
		ConnectorInstanceID:  fixture.instance.ConnectorInstanceID,
		ToolInvocationDigest: correlationDigest("sc-tool-inv"),
		PreSemanticEventID:   occ.SemanticEventID,
		PreInputFingerprint:  inputFP,
		RulesetFingerprint:   correlationDigest("sc-ruleset"),
		Projection:           guardrail.ToolChainProjection{ParseStatus: actionfacts.StatusComplete},
	}
	if res, err := fixture.chain.PreparePending(WithDeferToolChainPending(ctx), prepareInput); err != nil || res.Status != ToolChainPendingPrepared {
		t.Fatalf("PreparePending (SC): res=%+v err=%v", res, err)
	}
	// Must have committed immediately without waiting for FlushCallWrites.
	var pendingCount int
	if err := fixture.store.db.QueryRow(`SELECT COUNT(*) FROM guardrail_chain_pending_actions`).Scan(&pendingCount); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 1 {
		t.Fatalf("Secure Client PreparePending pendingCount = %d before flush, want 1", pendingCount)
	}
	CloseCallWrites(ctx)
}

// RunOccurrence rolls back cleanly on callback error and handles exact replay.
func TestRunOccurrenceRollsBackOnErrorAndHandlesReplay(t *testing.T) {
	store, repo := newCorrelationTestStore(t)
	instance := mustCorrelationInstance(t, repo, "claudecode", ConnectorCustodyHookOnly)
	now := time.Now().UTC()
	inputFP := correlationDigest("run-occ-body")
	event := receiptAcceptanceEvent(t, instance, CorrelationRailHook, "tool.call", now)
	event.FingerprintSHA256 = inputFP
	claim := CorrelationReceiptClaim{
		SourceKeyDigest:   correlationDigest("run-occ-receipt"),
		FingerprintSHA256: inputFP,
		ReceivedAt:        now,
		ExpiresAt:         now.Add(time.Hour),
	}
	sentinel := errors.New("abort occurrence callback")
	if _, err := repo.RunOccurrence(t.Context(), CorrelationOccurrenceInput{Event: event, Receipt: &claim},
		func(context.Context, *CorrelationTx, CorrelationOccurrenceResult) error {
			return sentinel
		}); !errors.Is(err, sentinel) {
		t.Fatalf("RunOccurrence error = %v, want %v", err, sentinel)
	}
	var events int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM correlation_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Fatalf("rolled-back RunOccurrence left %d correlation_events", events)
	}
	first, err := repo.RunOccurrence(t.Context(), CorrelationOccurrenceInput{Event: event, Receipt: &claim}, nil)
	if err != nil || first.Status != CorrelationOccurrenceNew {
		t.Fatalf("first RunOccurrence: %+v err=%v", first, err)
	}
	replayEvent := receiptAcceptanceEvent(t, instance, CorrelationRailHook, "tool.call", now.Add(time.Second))
	replayEvent.FingerprintSHA256 = inputFP
	replayClaim := claim
	replayClaim.ReceivedAt = now.Add(time.Second)
	second, err := repo.RunOccurrence(t.Context(), CorrelationOccurrenceInput{Event: replayEvent, Receipt: &replayClaim}, nil)
	if err != nil || second.Status != CorrelationOccurrenceReplay || second.DeliveryCount != 2 || second.SemanticEventID != first.SemanticEventID {
		t.Fatalf("replay RunOccurrence: %+v err=%v", second, err)
	}
}
