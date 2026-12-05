// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

const (
	// RetentionBatchSize bounds the rows one delete transaction removes. The
	// audit store has one writer connection and every audit row has 24
	// indexes, so a batch of 1,000 held the writer for about 150 ms and the
	// hooks queued behind it fell from 24 to 3 a second while a large prune
	// ran (GAP-0233). A batch of 250 holds it for about 40 ms.
	RetentionBatchSize        = 250
	RetentionScheduleInterval = 6 * time.Hour
	// RetentionFollowUpInterval is the wait after a run that stopped at one of
	// its time budgets with work left (RetentionRunResult.Backlog), instead of
	// RetentionScheduleInterval: a prune of a large backlog, and the return of
	// its free pages, finishes in minutes, not over several days.
	RetentionFollowUpInterval = time.Minute
	// RetentionCorrelationRunBudget caps graph drain so a multi-million-row
	// correlation ledger cannot starve the 7-day history window. The run
	// reports the backlog and the next one, RetentionFollowUpInterval later,
	// resumes in registry order. It used to be 30 s per six-hourly run, so the
	// 1.01 million observation rows 43,000 hooks leave took days to drain.
	RetentionCorrelationRunBudget = 5 * time.Minute
	// RetentionIncrementalVacuumBytes bounds page reclamation per step when
	// auto_vacuum=INCREMENTAL: a step holds the writer while it moves pages.
	// SQLite page sizes are configurable, so the page count is derived at
	// runtime rather than assuming 4 KiB pages.
	RetentionIncrementalVacuumBytes = 16 << 20
	// RetentionVacuumRunBudget caps the steps one run takes.
	RetentionVacuumRunBudget = 2 * time.Minute
	// retentionVacuumReserveDivisor keeps one tenth of the file as free pages:
	// the next inserts reuse them, so returning them would only make the file
	// grow again. The pages beyond that go back to the file system.
	retentionVacuumReserveDivisor = 10
	sqliteAutoVacuumIncremental   = 2
	// A run pauses after each batch for retentionPauseFactor times the time
	// the batch took, at most retentionPauseMax: the hooks queued for the
	// writer connection keep at least two thirds of it while a prune runs.
	retentionPauseFactor = 2
	retentionPauseMax    = 250 * time.Millisecond
	// RetentionMaxStoreMB is the largest observability.local.max_store_mb.
	RetentionMaxStoreMB = 1 << 20
	// A size-capped run starts once the used pages pass nine tenths of
	// observability.local.max_store_mb and deletes the oldest history down to
	// seven tenths of it, the newest hour too when that is what the cap takes.
	// A hook post adds about 25 KiB of used pages (TestHookAuditBytesPerPost),
	// so a gateway answering 50 posts a second writes about 75 MiB a minute,
	// about 4.3 GiB an hour: the cap needs room for a check interval and a
	// pass, and the newest hour alone was four times the 1 GiB Substrate cap
	// (substrate-1:GAP-0570).
	retentionSizeCapStartPercent  = 90
	retentionSizeCapTargetPercent = 70
)

// RetentionTableClass is a fixed metric/reporting label. Values can only come
// from the private retention registry; callers never supply a table name.
type RetentionTableClass string

const (
	RetentionAuditEvents              RetentionTableClass = "audit_events"
	RetentionActivityEvents           RetentionTableClass = "activity_events"
	RetentionNetworkEgressEvents      RetentionTableClass = "network_egress_events"
	RetentionSinkHealth               RetentionTableClass = "sink_health"
	RetentionScanFindings             RetentionTableClass = "scan_findings"
	RetentionLegacyFindings           RetentionTableClass = "legacy_findings"
	RetentionScanResults              RetentionTableClass = "scan_results"
	RetentionLegacyJudgeResponses     RetentionTableClass = "legacy_judge_responses"
	RetentionAuthoritativeJudgeBodies RetentionTableClass = "authoritative_judge_bodies"
	RetentionGuardrailChainReceipts   RetentionTableClass = "guardrail_chain_deny_receipts"
	RetentionGuardrailChainEvents     RetentionTableClass = "guardrail_chain_events"
	RetentionGuardrailChainPartitions RetentionTableClass = "guardrail_chain_partitions"
	RetentionCorrelationReceipts      RetentionTableClass = "correlation_receipts"
	RetentionCorrelationCursors       RetentionTableClass = "correlation_cursors"
	RetentionCorrelationPending       RetentionTableClass = "correlation_pending_operations"
	RetentionCorrelationRelationships RetentionTableClass = "correlation_relationships"
	RetentionCorrelationEvents        RetentionTableClass = "correlation_events"
	RetentionRejectedRecords          RetentionTableClass = "rejected_records"
)

var retentionTableClasses = [...]RetentionTableClass{
	RetentionAuditEvents,
	RetentionActivityEvents,
	RetentionNetworkEgressEvents,
	RetentionSinkHealth,
	RetentionScanFindings,
	RetentionLegacyFindings,
	RetentionScanResults,
	RetentionLegacyJudgeResponses,
	RetentionAuthoritativeJudgeBodies,
	RetentionGuardrailChainReceipts,
	RetentionGuardrailChainEvents,
	RetentionGuardrailChainPartitions,
	RetentionCorrelationReceipts,
	RetentionCorrelationCursors,
	RetentionCorrelationPending,
	RetentionCorrelationRelationships,
	RetentionCorrelationEvents,
	RetentionRejectedRecords,
}

// RetentionFailureClass is deliberately bounded and contains no driver error,
// row content, path, table name supplied by a caller, or SQL text.
type RetentionFailureClass string

const (
	RetentionFailureCancelled               RetentionFailureClass = "cancelled"
	RetentionFailureConcurrentRun           RetentionFailureClass = "concurrent_run"
	RetentionFailureAuditStore              RetentionFailureClass = "audit_store"
	RetentionFailureLegacyJudgeStore        RetentionFailureClass = "legacy_judge_store"
	RetentionFailureAuthoritativeJudgeStore RetentionFailureClass = "authoritative_judge_store"
	RetentionFailureJudgeCopyMissing        RetentionFailureClass = "judge_copy_missing"
	RetentionFailureCrossDatabase           RetentionFailureClass = "cross_database_transition"
	RetentionFailureCheckpoint              RetentionFailureClass = "checkpoint"
)

// RetentionRunResult is bounded by the fixed class registry. RowsDeleted always
// has exactly the registry's keys and contains counts only.
type RetentionRunResult struct {
	Disabled bool
	// SizeCapped is set when the store was over observability.local.max_store_mb
	// and the run moved its cutoff forward toward the cap.
	SizeCapped bool
	// CapNotReached reports a completed non-Secure Client cap pass whose
	// audit.db used pages still exceed the cap. These fields contain only
	// bounded size and reason data, never stored record content.
	CapNotReached  bool
	StoreSizeBytes int64
	StoreCapBytes  int64
	CapReason      RetentionCapReason
	Cutoff         time.Time
	CompletedAt    time.Time
	Duration       time.Duration
	BatchCount     int64
	// Backlog is set when a stage stopped at its time budget with work left;
	// the scheduler then runs again after RetentionFollowUpInterval.
	Backlog       bool
	RowsDeleted   map[RetentionTableClass]int64
	ProtectedRows map[RetentionProtectedClass]int64
}

// RetentionCapReason describes why a successful pass can leave used pages
// above the configured target without claiming a database write failure.
type RetentionCapReason string

const (
	RetentionCapActiveCorrelation RetentionCapReason = "active_correlation_state"
	RetentionCapRetainedHistory   RetentionCapReason = "retained_history_or_pending_work"
)

type RetentionProtectedClass string

const (
	RetentionProtectedAlertProjection RetentionProtectedClass = "alert_projection"
	RetentionProtectedAlertOperations RetentionProtectedClass = "alert_operations"
	RetentionProtectedAlertBaselines  RetentionProtectedClass = "alert_baselines"
	RetentionProtectedAlertHealth     RetentionProtectedClass = "alert_health"
)

var retentionProtectedClasses = [...]RetentionProtectedClass{
	RetentionProtectedAlertProjection,
	RetentionProtectedAlertOperations,
	RetentionProtectedAlertBaselines,
	RetentionProtectedAlertHealth,
}

// RetentionRunReport is the health/metrics integration boundary. A reporter can
// derive duration, last success, per-class row counts, batch count, and bounded
// failure counters without receiving database diagnostics or stored content.
type RetentionRunReport struct {
	Success      bool
	FailureClass RetentionFailureClass
	Result       RetentionRunResult
}

type RetentionReporter interface {
	ReportRetentionRun(RetentionRunReport)
}

type RetentionHealthState string

const (
	RetentionHealthDegraded  RetentionHealthState = "degraded"
	RetentionHealthRecovered RetentionHealthState = "recovered"
)

type RetentionHealthTransition struct {
	State        RetentionHealthState
	FailureClass RetentionFailureClass
}

type RetentionHealthReporter interface {
	ReportRetentionHealth(RetentionHealthTransition)
}

type RetentionOptions struct {
	SecureClient      bool
	Reporter          RetentionReporter
	HealthReporter    RetentionHealthReporter
	PassiveCheckpoint bool
}

type retentionHooks struct {
	now                           func() time.Time
	yield                         func(context.Context) error
	afterTimestampRepairs         func() error
	beforeAuditBatchCommit        func(RetentionTableClass) error
	beforeScanParentDrain         func() error
	afterLegacyJudgeCommit        func() error
	afterAuthoritativeJudgeCommit func() error
	checkpoint                    func(context.Context, *Store, *JudgeBodyStore) error
	// inCorrelationDelete runs inside each correlation delete attempt, with
	// the store connection held, just before the statement: a test seam
	// that holds the statement open until its context ends.
	inCorrelationDelete func(context.Context)
}

func (hooks retentionHooks) withDefaults() retentionHooks {
	if hooks.now == nil {
		hooks.now = time.Now
	}
	if hooks.checkpoint == nil {
		hooks.checkpoint = passiveRetentionCheckpoint
	}
	return hooks
}

type RetentionReaper struct {
	store             *Store
	judgeBodies       *JudgeBodyStore
	retentionDays     atomic.Int64
	maxStoreBytes     atomic.Int64
	reporter          RetentionReporter
	healthReporter    RetentionHealthReporter
	passiveCheckpoint bool
	secureClient      bool
	hooks             retentionHooks
	running           atomic.Bool
	// paceFrom is when the batch in progress started; only Run touches it.
	paceFrom          time.Time
	correlationStart  atomic.Uint32
	healthMu          sync.Mutex
	lastHealthFailure RetentionFailureClass
}

// NewRetentionReaper validates and snapshots the one global retention age. It
// may be constructed before Store readiness so startup can initialize the
// reaper before publishing readiness; Run still fails closed until the Store is
// ready. A nil judge store is allowed only when no authoritative database is in
// scope and no eligible legacy judge rows require ordered deletion.
func NewRetentionReaper(
	store *Store,
	judgeBodies *JudgeBodyStore,
	retentionDays int64,
	options RetentionOptions,
) (*RetentionReaper, error) {
	return newRetentionReaperWithHooks(store, judgeBodies, retentionDays, options, retentionHooks{})
}

func newRetentionReaperWithHooks(
	store *Store,
	judgeBodies *JudgeBodyStore,
	retentionDays int64,
	options RetentionOptions,
	hooks retentionHooks,
) (*RetentionReaper, error) {
	if store == nil || store.db == nil {
		return nil, errors.New("audit: retention requires an initialized audit store")
	}
	if err := validateRetentionDays(retentionDays); err != nil {
		return nil, errors.New("audit: retention_days is outside the supported range")
	}
	reaper := &RetentionReaper{
		store: store, judgeBodies: judgeBodies,
		reporter: options.Reporter, healthReporter: options.HealthReporter,
		passiveCheckpoint: options.PassiveCheckpoint, secureClient: options.SecureClient,
		hooks: hooks.withDefaults(),
	}
	if reaper.hooks.yield == nil {
		if options.SecureClient {
			reaper.hooks.yield = func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				runtime.Gosched()
				return ctx.Err()
			}
		} else {
			reaper.hooks.yield = reaper.pace
		}
	}
	reaper.retentionDays.Store(retentionDays)
	return reaper, nil
}

// batchSize restores the pre-1.0 retention transaction bound for Secure Client.
func (reaper *RetentionReaper) batchSize() int {
	if reaper.secureClient {
		return 1000
	}
	return RetentionBatchSize
}

func (reaper *RetentionReaper) correlationBudget() time.Duration {
	if reaper.secureClient {
		return 30 * time.Second
	}
	return RetentionCorrelationRunBudget
}

// pace is the default pause between batches: it hands the writer connection
// to the hooks queued behind the batch that just ran. A batch that waited for
// a busy writer counts at its full length, so a loaded gateway slows the prune
// down further.
func (reaper *RetentionReaper) pace(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !reaper.paceFrom.IsZero() {
		pause := min(retentionPauseFactor*time.Since(reaper.paceFrom), retentionPauseMax)
		if pause > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	reaper.paceFrom = time.Now()
	return ctx.Err()
}

func (reaper *RetentionReaper) RetentionDays() int64 {
	if reaper == nil {
		return 0
	}
	return reaper.retentionDays.Load()
}

func validateRetentionDays(days int64) error {
	const day = int64(24 * time.Hour)
	if days < 0 || days > math.MaxInt64/day {
		return errors.New("retention_days is outside the supported range")
	}
	return nil
}

// MaxStoreMB is the opt-in audit.db size cap in MiB; zero is days only.
func (reaper *RetentionReaper) MaxStoreMB() int64 {
	if reaper == nil {
		return 0
	}
	return reaper.maxStoreBytes.Load() >> 20
}

// UpdateMaxStoreMB changes the next run's size cap (observability.local.max_store_mb).
// Zero keeps retention by days only.
func (reaper *RetentionReaper) UpdateMaxStoreMB(mb int64) error {
	if reaper == nil {
		return errors.New("audit: retention is not initialized")
	}
	if mb < 0 || mb > RetentionMaxStoreMB {
		return errors.New("audit: max_store_mb is outside the supported range")
	}
	reaper.maxStoreBytes.Store(mb << 20)
	return nil
}

// UpdateRetentionDays atomically changes the next run's single age after full
// validation; invalid reloads leave the previously active policy untouched.
// The runtime's retention controller schedules the runs, including the prompt
// run a shorter policy asks for.
func (reaper *RetentionReaper) UpdateRetentionDays(days int64) error {
	if reaper == nil {
		return errors.New("audit: retention is not initialized")
	}
	if err := validateRetentionDays(days); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	reaper.retentionDays.Store(days)
	return nil
}

type RetentionScheduleWake uint8

const (
	RetentionScheduleTick RetentionScheduleWake = iota + 1
	RetentionScheduleReload
)

// RetentionScheduler is injectable so scheduling tests never wait for wall
// time. An interval of zero means no deletion timer: wait only for reload or
// cancellation.
type RetentionScheduler interface {
	Wait(context.Context, time.Duration, <-chan struct{}) (RetentionScheduleWake, error)
}

type TimerRetentionScheduler struct{}

func (TimerRetentionScheduler) Wait(
	ctx context.Context,
	interval time.Duration,
	reload <-chan struct{},
) (RetentionScheduleWake, error) {
	if interval == 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-reload:
			return RetentionScheduleReload, nil
		}
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-reload:
		return RetentionScheduleReload, nil
	case <-timer.C:
		return RetentionScheduleTick, nil
	}
}

type retentionAuditTable struct {
	class RetentionTableClass
	table string
}

// Order is normative. Scan children precede their parent, while independent
// history tables use one fixed deterministic order.
var retentionAuditRegistry = [...]retentionAuditTable{
	{class: RetentionAuditEvents, table: "audit_events"},
	{class: RetentionActivityEvents, table: "activity_events"},
	{class: RetentionNetworkEgressEvents, table: "network_egress_events"},
	{class: RetentionSinkHealth, table: "sink_health"},
	{class: RetentionScanFindings, table: "scan_findings"},
	{class: RetentionLegacyFindings, table: "findings"},
	{class: RetentionScanResults, table: "scan_results"},
	// Kept only while observability.local.keep_rejected_records is on
	// (#1442); its timestamp column is written natively, so it needs no
	// retentionTimestampRegistry trigger.
	{class: RetentionRejectedRecords, table: "rejected_records"},
}

type retentionTimestampSpec struct {
	table string
	index string
}

var retentionTimestampRegistry = [...]retentionTimestampSpec{
	{table: "audit_events", index: "idx_retention_audit_events_timestamp"},
	{table: "activity_events", index: "idx_retention_activity_events_timestamp"},
	{table: "network_egress_events", index: "idx_retention_network_egress_timestamp"},
	{table: "sink_health", index: "idx_retention_sink_health_timestamp"},
	{table: "scan_findings", index: "idx_retention_scan_findings_timestamp"},
	{table: "scan_results", index: "idx_retention_scan_results_timestamp"},
}

type retentionOwnership string

const (
	retentionOwnedHistory   retentionOwnership = "history"
	retentionOwnedProtected retentionOwnership = "protected"
	retentionOwnedGraph     retentionOwnership = "graph"
)

// Correlation state has a fixed graph-aware lifecycle. Direct stages are
// counted; identifiers, observations, and relationship evidence are removed by
// declared foreign-key cascades from their owning event/relationship.
var retentionCorrelationGraphTables = map[string]bool{
	"guardrail_chain_deny_receipts": true, "guardrail_chain_events": true,
	"guardrail_chain_partitions": true, "guardrail_chain_pending_actions": true,
	"guardrail_chain_pending_boundaries": true, "guardrail_chain_terminal_resets": true,
	"correlation_events": true, "correlation_identifiers": true,
	"correlation_identity_claims": true,
	"correlation_observations":    true, "correlation_relationships": true,
	"correlation_relationship_evidence": true, "correlation_cursors": true,
	"correlation_pending_operations": true, "correlation_receipts": true,
}

// These catalogs deliberately cover every application table created by the
// two migration lists. The completeness test compares the live migrated schema
// to these declarations and then verifies every history table has a reaper.
var retentionAuditMigrationCatalog = map[string]retentionOwnership{
	"audit_events": retentionOwnedHistory, "activity_events": retentionOwnedHistory,
	"network_egress_events": retentionOwnedHistory, "sink_health": retentionOwnedHistory,
	"scan_findings": retentionOwnedHistory, "findings": retentionOwnedHistory,
	"scan_results": retentionOwnedHistory, "judge_responses": retentionOwnedHistory,
	"rejected_records": retentionOwnedHistory,
	"actions":          retentionOwnedProtected, "target_snapshots": retentionOwnedProtected,
	"finding_scopes": retentionOwnedProtected, "finding_states": retentionOwnedProtected,
	"schema_version": retentionOwnedProtected, "observability_store_readiness": retentionOwnedProtected,
	"alert_acknowledgement_projection": retentionOwnedProtected,
	"alert_acknowledgement_operations": retentionOwnedProtected,
	"alert_acknowledgement_baselines":  retentionOwnedProtected,
	"alert_acknowledgement_health":     retentionOwnedProtected,
	"quarantine_records":               retentionOwnedProtected,
	"quarantine_record_connectors":     retentionOwnedProtected,
	"runtime_asset_state":              retentionOwnedProtected,
	"mcp_observed_tools":               retentionOwnedProtected,
	"mcp_observed_tool_parents":        retentionOwnedProtected,
	"mcp_observed_tool_state":          retentionOwnedProtected,
	"mcp_advertised_tools":             retentionOwnedProtected,
	"mcp_advertised_tool_parents":      retentionOwnedProtected,
	// Field class sets are named by the rows retention keeps; bounded by
	// maxFieldClassSets, never pruned (field_class_sets.go).
	"audit_field_class_sets": retentionOwnedProtected,
	// Lone hook_decision rows (hook_row_tracking.go): an entry goes with its
	// audit row (trg_audit_hook_lone_delete), so retention never reaps it
	// itself (rel-1-0-10:GAP-0316).
	"audit_hook_lone":                    retentionOwnedProtected,
	"guardrail_chain_deny_receipts":      retentionOwnedGraph,
	"guardrail_chain_events":             retentionOwnedGraph,
	"guardrail_chain_partitions":         retentionOwnedGraph,
	"guardrail_chain_pending_actions":    retentionOwnedGraph,
	"guardrail_chain_pending_boundaries": retentionOwnedGraph,
	"guardrail_chain_terminal_resets":    retentionOwnedGraph,
	"guardrail_chain_cutoff_barriers":    retentionOwnedProtected,
	// Correlation state is graph-owned rather than independent row history.
	// Its bounded graph reaper is added alongside the ledger so the generic
	// table reaper can never delete a parent before its cursor, receipt, or
	// relationship evidence has been resolved.
	"correlation_connector_instances":   retentionOwnedProtected,
	"correlation_events":                retentionOwnedGraph,
	"correlation_identifiers":           retentionOwnedGraph,
	"correlation_identity_claims":       retentionOwnedGraph,
	"correlation_observations":          retentionOwnedGraph,
	"correlation_relationships":         retentionOwnedGraph,
	"correlation_relationship_evidence": retentionOwnedGraph,
	"correlation_cursors":               retentionOwnedGraph,
	"correlation_pending_operations":    retentionOwnedGraph,
	"correlation_receipts":              retentionOwnedGraph,
}

var retentionJudgeMigrationCatalog = map[string]retentionOwnership{
	"judge_responses":            retentionOwnedHistory,
	"schema_version":             retentionOwnedProtected,
	"legacy_judge_cutover_rows":  retentionOwnedProtected,
	"legacy_judge_cutover_state": retentionOwnedProtected,
}

type retentionRunError struct {
	class RetentionFailureClass
	cause error
}

func (err *retentionRunError) Error() string {
	if err == nil {
		return "audit: retention run failed"
	}
	return "audit: retention run failed: " + string(err.class)
}

func (err *retentionRunError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.cause
}

func retentionRunFailure(class RetentionFailureClass, cause error) error {
	return &retentionRunError{class: class, cause: cause}
}

// RetentionFailureDetail is the failure class of a failed Run and the text of
// its cause, for the gateway log only: Error() and every status keep only
// the class (rel-1-0-6:GAP-0263, a run that failed with no cause logged).
func RetentionFailureDetail(err error) (RetentionFailureClass, string) {
	if err == nil {
		return "", ""
	}
	cause := err
	if inner := errors.Unwrap(err); inner != nil {
		cause = inner
	}
	return retentionFailureClass(err), cause.Error()
}

func retentionFailureClass(err error) RetentionFailureClass {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return RetentionFailureCancelled
	}
	var runErr *retentionRunError
	if errors.As(err, &runErr) {
		return runErr.class
	}
	return RetentionFailureAuditStore
}

// Run computes one UTC cutoff and drains every registered class in bounded
// transactions. It is safe to call again after any partial failure; committed
// batches are idempotently absent and the next run resumes in registry order.
func (reaper *RetentionReaper) Run(ctx context.Context) (RetentionRunResult, error) {
	result := RetentionRunResult{
		RowsDeleted: newRetentionCounts(), ProtectedRows: newRetentionProtectedCounts(),
	}
	if reaper == nil || reaper.store == nil || reaper.store.db == nil {
		return result, retentionRunFailure(RetentionFailureAuditStore, errors.New("retention is not initialized"))
	}
	if ctx == nil {
		return result, retentionRunFailure(RetentionFailureCancelled, errors.New("retention context is required"))
	}
	if !reaper.running.CompareAndSwap(false, true) {
		err := retentionRunFailure(RetentionFailureConcurrentRun, errors.New("retention run already active"))
		reaper.report(result, err)
		return result, err
	}
	defer reaper.running.Store(false)
	reaper.paceFrom = time.Now()

	started := reaper.hooks.now().UTC()
	days := reaper.retentionDays.Load()
	capBytes := reaper.maxStoreBytes.Load()
	if days == 0 && capBytes == 0 {
		result.Disabled = true
		result.CompletedAt = started
		reaper.finishTiming(&result, started)
		reaper.report(result, nil)
		return result, nil
	}
	// With days 0 and a size cap only, no row is old enough by age.
	cutoff := time.Unix(0, 0).UTC()
	if days > 0 {
		cutoff = started.Add(-time.Duration(days) * 24 * time.Hour)
	}

	var runErr error
	if capBytes > 0 {
		sizeCutoff, over, err := reaper.storeSizeCutoff(ctx, capBytes)
		if err != nil {
			runErr = retentionRunFailure(RetentionFailureAuditStore, err)
		} else if over && sizeCutoff.After(cutoff) {
			cutoff = sizeCutoff
			result.SizeCapped = true
		}
	}
	result.Cutoff = cutoff
	// Open state (an active cursor, an open tool call) counts as ended only
	// after the whole day window, never after the shorter size-cap cutoff:
	// a session waiting on a prompt for an hour is still live (issue #1440).
	// Days 0 and Secure Client stores keep open state for good.
	staleActive := time.Unix(0, 0).UTC()
	if days > 0 && !reaper.secureClient {
		staleActive = started.Add(-time.Duration(days) * 24 * time.Hour)
	}
	judgeSourceKey := ""
	if runErr == nil {
		if err := ctx.Err(); err != nil {
			runErr = err
		} else {
			judgeSourceKey, runErr = reaper.preflightJudgeRetention(ctx, cutoff)
		}
	}
	if runErr == nil {
		for _, spec := range retentionAuditRegistry {
			if err := reaper.repairRetentionTimestamps(ctx, spec); err != nil {
				runErr = retentionRunFailure(RetentionFailureAuditStore, err)
				break
			}
		}
	}
	if runErr == nil && reaper.hooks.afterTimestampRepairs != nil {
		if err := reaper.hooks.afterTimestampRepairs(); err != nil {
			runErr = retentionRunFailure(RetentionFailureAuditStore, err)
		}
	}
	// Drain the operator-facing 7-day history window before the correlation
	// graph. A large evidence ledger must not block audit_events deletion.
	if runErr == nil {
		for _, spec := range retentionAuditRegistry {
			if err := reaper.drainAuditTable(ctx, spec, cutoff, started, &result); err != nil {
				runErr = retentionRunFailure(RetentionFailureAuditStore, err)
				break
			}
			if spec.class == RetentionLegacyFindings && reaper.hooks.beforeScanParentDrain != nil {
				if err := reaper.hooks.beforeScanParentDrain(); err != nil {
					runErr = retentionRunFailure(RetentionFailureAuditStore, err)
					break
				}
			}
		}
	}
	if runErr == nil {
		if err := reaper.drainCorrelationState(ctx, cutoff, staleActive, started, &result); err != nil {
			runErr = retentionRunFailure(RetentionFailureAuditStore, err)
		}
	}
	if runErr == nil {
		runErr = reaper.drainJudgeBodies(ctx, cutoff, judgeSourceKey, &result)
	}
	if runErr == nil && result.SizeCapped && sumRetentionRows(result.RowsDeleted) > 0 {
		// The next run, a minute later, checks the size again.
		result.Backlog = true
	}
	if runErr == nil {
		result.ProtectedRows, runErr = reaper.readProtectedCapacity(ctx)
		if runErr != nil {
			runErr = retentionRunFailure(RetentionFailureAuditStore, runErr)
		}
	}
	if runErr == nil {
		if err := reaper.reclaimFreedPages(ctx, &result); err != nil {
			runErr = retentionRunFailure(RetentionFailureCheckpoint, err)
		}
	}
	if runErr == nil && reaper.passiveCheckpoint {
		if err := reaper.hooks.checkpoint(ctx, reaper.store, reaper.judgeBodies); err != nil {
			runErr = retentionRunFailure(RetentionFailureCheckpoint, err)
		}
	}
	if runErr == nil && !reaper.secureClient && capBytes > 0 {
		used, err := reaper.storeUsedBytes(ctx)
		if err != nil {
			runErr = retentionRunFailure(RetentionFailureAuditStore, err)
		} else if used > capBytes {
			var activeCursor bool
			err = reaper.store.db.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM correlation_cursors WHERE active=1)`).Scan(&activeCursor)
			if err != nil {
				runErr = retentionRunFailure(RetentionFailureAuditStore, fmt.Errorf("audit: read active correlation state: %w", err))
			} else {
				result.CapNotReached = true
				result.StoreSizeBytes = used
				result.StoreCapBytes = capBytes
				result.CapReason = RetentionCapRetainedHistory
				if activeCursor {
					result.CapReason = RetentionCapActiveCorrelation
				}
			}
		}
	}
	if runErr == nil {
		result.CompletedAt = reaper.hooks.now().UTC()
	}
	reaper.finishTiming(&result, started)
	reaper.report(result, runErr)
	return result, runErr
}

// storeSizeCutoff returns the cutoff that brings the used pages of audit.db
// down to retentionSizeCapTargetPercent of capBytes when they are past
// retentionSizeCapStartPercent of it, and whether they are (false too when
// audit_events has no dated rows). Rows are deleted oldest first and rowids
// grow with time, so the cutoff is the time of the audit_events row at that
// fraction of the rowid range: the same cutoff then also prunes the other
// history tables and the correlation graph, as day retention does. The cap
// wins over the age of the rows: the cutoff can be inside the newest hour
// (substrate-1:GAP-0570). Open correlation state is still kept for the whole
// day window (Run's staleActive).
func (reaper *RetentionReaper) storeSizeCutoff(ctx context.Context, capBytes int64) (time.Time, bool, error) {
	used, err := reaper.storeUsedBytes(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	if used <= retentionSizeCapStart(capBytes) {
		return time.Time{}, false, nil
	}
	var first, last sql.NullInt64
	if err := reaper.store.db.QueryRowContext(ctx,
		`SELECT MIN(rowid), MAX(rowid) FROM audit_events`).Scan(&first, &last); err != nil {
		return time.Time{}, false, fmt.Errorf("audit: read audit row range: %w", err)
	}
	if !first.Valid || !last.Valid {
		return time.Time{}, false, nil
	}
	target := capBytes / 100 * retentionSizeCapTargetPercent
	fraction := float64(used-target) / float64(used)
	at := first.Int64 + int64(fraction*float64(last.Int64-first.Int64))
	var stamp sql.NullInt64
	err = reaper.store.db.QueryRowContext(ctx, `SELECT retention_timestamp_unix_nano FROM audit_events
		WHERE rowid >= ? AND retention_timestamp_unix_nano IS NOT NULL ORDER BY rowid LIMIT 1`, at).Scan(&stamp)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, fmt.Errorf("audit: read size cutoff: %w", err)
	}
	if !stamp.Valid {
		return time.Time{}, false, nil
	}
	return time.Unix(0, stamp.Int64).UTC(), true, nil
}

// retentionSizeCapStart is the used size past which a run deletes for the cap.
func retentionSizeCapStart(capBytes int64) int64 {
	return capBytes / 100 * retentionSizeCapStartPercent
}

// StoreOverCapStart reports whether the used pages of audit.db are past the
// size at which a capped run starts deleting (nine tenths of
// observability.local.max_store_mb); false without a cap. It reads three page
// counts and nothing else, so the retention controller calls it every
// RetentionSizeCapCheckInterval between full passes (substrate-1:GAP-0538).
func (reaper *RetentionReaper) StoreOverCapStart(ctx context.Context) (bool, error) {
	if reaper == nil || reaper.store == nil || reaper.store.db == nil {
		return false, errors.New("audit: retention is not initialized")
	}
	capBytes := reaper.maxStoreBytes.Load()
	if capBytes <= 0 {
		return false, nil
	}
	release, err := reaper.store.acquireReady()
	if err != nil {
		return false, err
	}
	defer release()
	used, err := reaper.storeUsedBytes(ctx)
	if err != nil {
		return false, err
	}
	return used > retentionSizeCapStart(capBytes), nil
}

func (reaper *RetentionReaper) storeUsedBytes(ctx context.Context) (int64, error) {
	var pageCount, freePages, pageSize int64
	if err := reaper.store.db.QueryRowContext(ctx, `SELECT
		(SELECT page_count FROM pragma_page_count()),
		(SELECT freelist_count FROM pragma_freelist_count()),
		(SELECT page_size FROM pragma_page_size())`).Scan(&pageCount, &freePages, &pageSize); err != nil {
		return 0, fmt.Errorf("audit: read store size: %w", err)
	}
	return (pageCount - freePages) * pageSize, nil
}

func sumRetentionRows(rows map[RetentionTableClass]int64) int64 {
	var total int64
	for _, count := range rows {
		total += count
	}
	return total
}

func newRetentionCounts() map[RetentionTableClass]int64 {
	counts := make(map[RetentionTableClass]int64, len(retentionTableClasses))
	for _, class := range retentionTableClasses {
		counts[class] = 0
	}
	return counts
}

func newRetentionProtectedCounts() map[RetentionProtectedClass]int64 {
	counts := make(map[RetentionProtectedClass]int64, len(retentionProtectedClasses))
	for _, class := range retentionProtectedClasses {
		counts[class] = 0
	}
	return counts
}

func (reaper *RetentionReaper) finishTiming(result *RetentionRunResult, started time.Time) {
	ended := reaper.hooks.now().UTC()
	if ended.Before(started) {
		ended = started
	}
	result.Duration = ended.Sub(started)
}

func (reaper *RetentionReaper) report(result RetentionRunResult, err error) {
	if reaper == nil {
		return
	}
	if reaper.reporter != nil {
		copyResult := result
		copyResult.RowsDeleted = newRetentionCounts()
		for class, count := range result.RowsDeleted {
			copyResult.RowsDeleted[class] = count
		}
		copyResult.ProtectedRows = newRetentionProtectedCounts()
		for class, count := range result.ProtectedRows {
			copyResult.ProtectedRows[class] = count
		}
		reaper.reporter.ReportRetentionRun(RetentionRunReport{
			Success: err == nil, FailureClass: retentionFailureClass(err), Result: copyResult,
		})
	}
	reaper.reportHealthTransition(err)
}

func (reaper *RetentionReaper) reportHealthTransition(err error) {
	if reaper == nil || reaper.healthReporter == nil {
		return
	}
	class := retentionFailureClass(err)
	reaper.healthMu.Lock()
	var transition *RetentionHealthTransition
	if err == nil {
		if reaper.lastHealthFailure == "" {
			reaper.healthMu.Unlock()
			return
		}
		reaper.lastHealthFailure = ""
		value := RetentionHealthTransition{
			State: RetentionHealthRecovered,
		}
		transition = &value
	} else {
		if reaper.lastHealthFailure == class {
			reaper.healthMu.Unlock()
			return
		}
		reaper.lastHealthFailure = class
		value := RetentionHealthTransition{
			State: RetentionHealthDegraded, FailureClass: class,
		}
		transition = &value
	}
	reaper.healthMu.Unlock()
	reaper.healthReporter.ReportRetentionHealth(*transition)
}

func (reaper *RetentionReaper) readProtectedCapacity(
	ctx context.Context,
) (map[RetentionProtectedClass]int64, error) {
	counts := newRetentionProtectedCounts()
	release, err := reaper.store.acquireReady()
	if err != nil {
		return counts, err
	}
	defer release()
	queries := [...]struct {
		class RetentionProtectedClass
		sql   string
	}{
		{RetentionProtectedAlertProjection, `SELECT COUNT(*) FROM alert_acknowledgement_projection`},
		{RetentionProtectedAlertOperations, `SELECT COUNT(*) FROM alert_acknowledgement_operations`},
		{RetentionProtectedAlertBaselines, `SELECT COUNT(*) FROM alert_acknowledgement_baselines`},
		{RetentionProtectedAlertHealth, `SELECT COUNT(*) FROM alert_acknowledgement_health`},
	}
	for _, query := range queries {
		var count int64
		if err := reaper.store.db.QueryRowContext(ctx, query.sql).Scan(&count); err != nil {
			return counts, err
		}
		counts[query.class] = count
	}
	return counts, nil
}

func (reaper *RetentionReaper) drainAuditTable(
	ctx context.Context,
	spec retentionAuditTable,
	cutoff time.Time,
	baselineAt time.Time,
	result *RetentionRunResult,
) error {
	if spec.class == RetentionRejectedRecords {
		// A Secure Client store has no rejected_records table (it keeps
		// main's schema), so there is nothing to reap there.
		present, err := tableExists(reaper.store.db, spec.table)
		if err != nil || !present {
			return err
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		deleted, err := reaper.deleteAuditBatch(ctx, spec, cutoff, baselineAt)
		if err != nil {
			return err
		}
		if deleted == 0 {
			return nil
		}
		result.RowsDeleted[spec.class] += deleted
		result.BatchCount++
		if err := reaper.hooks.yield(ctx); err != nil {
			return err
		}
		if deleted < int64(reaper.batchSize()) {
			return nil
		}
	}
}

// drainCorrelationState follows dependency order. Receipts and inactive state
// release event references first; relationships release their evidence; only
// then may an old, wholly unreferenced event cascade to identifiers and
// observations. Connector instances are never candidates; bounded chain
// partitions become candidates only after their events are gone.
func (reaper *RetentionReaper) drainCorrelationState(
	ctx context.Context,
	cutoff time.Time,
	staleActive time.Time,
	now time.Time,
	result *RetentionRunResult,
) error {
	type correlationStage struct {
		class RetentionTableClass
		args  []any
		// root runs the stage on the root-scope chain tables (issue #1391),
		// counted under the session class.
		root bool
	}
	chainStages := []correlationStage{
		{RetentionGuardrailChainReceipts, []any{unixNano(now)}, false},
		{RetentionGuardrailChainEvents, []any{
			unixNano(now.Add(-guardrail.ToolChainMaxHorizon)),
			guardrail.ToolChainMaxEvents, guardrail.ToolChainMaxEvents,
		}, false},
		{RetentionGuardrailChainPartitions, []any{
			unixNano(now.Add(-guardrail.ToolChainMaxHorizon)),
		}, false},
	}
	stages := append([]correlationStage(nil), chainStages...)
	root, err := toolChainRootTablesExist(reaper.store.db)
	if err != nil {
		return err
	}
	if root {
		// The root set has the same bounds as the session set, kept apart.
		for _, stage := range chainStages {
			stage.root = true
			stages = append(stages, stage)
		}
	}
	stages = append(stages,
		correlationStage{RetentionCorrelationReceipts, []any{unixNano(now)}, false},
		correlationStage{RetentionCorrelationCursors, []any{unixNano(cutoff), unixNano(staleActive)}, false},
		correlationStage{RetentionCorrelationPending, []any{unixNano(cutoff), reaper.batchSize(), unixNano(staleActive), reaper.batchSize()}, false},
		correlationStage{RetentionCorrelationRelationships, []any{unixNano(now), unixNano(now), unixNano(cutoff), unixNano(staleActive)}, false},
		correlationStage{RetentionCorrelationEvents, []any{unixNano(now), unixNano(cutoff)}, false},
	)
	deadline := reaper.hooks.now().Add(reaper.correlationBudget())
	// A batch gives the connection back to the hooks waiting for it during
	// the first half of the budget, and runs to its end in the second half:
	// a run under steady hook traffic still deletes rows.
	yieldUntil := reaper.hooks.now().Add(reaper.correlationBudget() / 2)
	// Rotate the first stage on every run. A busy early stage can consume the
	// whole time budget after one batch, so registry order alone does not
	// guarantee that later relationship/event cleanup will ever run.
	start := int(reaper.correlationStart.Add(1)-1) % len(stages)
	for {
		madeProgress := false
		for offset := range stages {
			stage := stages[(start+offset)%len(stages)]
			if err := ctx.Err(); err != nil {
				return err
			}
			if !reaper.hooks.now().Before(deadline) {
				result.Backlog = true
				return nil
			}
			deleted, err := reaper.deleteCorrelationBatch(ctx, stage.class, stage.root, reaper.yieldsToHooks(yieldUntil), stage.args...)
			for errors.Is(err, errRetentionYielded) {
				// The batch was rolled back, nothing was deleted: let the
				// waiting hooks run, then take it again with the pages it
				// read still cached.
				if err := reaper.hooks.yield(ctx); err != nil {
					return err
				}
				if !reaper.hooks.now().Before(deadline) {
					result.Backlog = true
					return nil
				}
				deleted, err = reaper.deleteCorrelationBatch(ctx, stage.class, stage.root, reaper.yieldsToHooks(yieldUntil), stage.args...)
			}
			if err != nil {
				return err
			}
			if deleted == 0 {
				continue
			}
			madeProgress = true
			result.RowsDeleted[stage.class] += deleted
			result.BatchCount++
			if err := reaper.hooks.yield(ctx); err != nil {
				return err
			}
		}
		if !madeProgress {
			return nil
		}
	}
}

// errRetentionYielded reports a correlation delete that was interrupted and
// rolled back because hook statements waited for the store connection.
var errRetentionYielded = errors.New("audit: retention batch yielded to waiting hooks")

// yieldsToHooks says whether a correlation batch started now gives the
// store connection back to waiting hooks. Secure Client keeps its batches.
func (reaper *RetentionReaper) yieldsToHooks(until time.Time) bool {
	return !reaper.secureClient && reaper.hooks.now().Before(until)
}

// deleteCorrelationBatch deletes one bounded batch of a correlation class.
// With yieldToHooks, the statement is interrupted once another statement
// has waited plannerStatsYieldWait for the store connection, and it returns
// errRetentionYielded with nothing deleted. On a multi-gigabyte store with a
// cold page cache one batch read pages for about 18 s after a gateway start
// while every hook call queued behind it, and benign calls were denied as a
// gateway no-answer (GAP-1790, managed RHEL, 6.8 GB store).
func (reaper *RetentionReaper) deleteCorrelationBatch(
	ctx context.Context,
	class RetentionTableClass,
	root bool,
	yieldToHooks bool,
	args ...any,
) (int64, error) {
	statement, err := correlationRetentionDeleteStatement(class)
	if err != nil {
		return 0, err
	}
	if root {
		statement, err = toolChainRootRetentionStatement(class, statement)
		if err != nil {
			return 0, err
		}
	}
	args = append(args, reaper.batchSize())
	if err := reaper.store.awaitWALHeadroom(ctx); err != nil {
		return 0, err
	}
	release, err := reaper.store.acquireReady()
	if err != nil {
		return 0, err
	}
	defer release()
	var deleted int64
	err = retryBusy(ctx, "observability_v8_retention_"+string(class), func() error {
		waitsBefore := reaper.store.db.Stats().WaitCount
		tx, beginErr := reaper.store.db.BeginTx(ctx, nil)
		if beginErr != nil {
			return beginErr
		}
		defer tx.Rollback() //nolint:errcheck
		statementCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		interrupted := func() bool { return false }
		if yieldToHooks {
			// When BeginTx itself waited, the statements queued with it are
			// already in the pool wait count: time the hold from the start.
			contended := reaper.store.db.Stats().WaitCount != waitsBefore
			interrupted = reaper.store.yieldPlannerStatsToWriters(statementCtx, cancel, contended)
		}
		if reaper.hooks.inCorrelationDelete != nil {
			reaper.hooks.inCorrelationDelete(statementCtx)
		}
		res, execErr := tx.ExecContext(statementCtx, statement, args...)
		cancel()
		if execErr != nil && interrupted() && ctx.Err() == nil {
			return errRetentionYielded
		}
		if execErr != nil {
			return execErr
		}
		rows, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows > int64(reaper.batchSize()) {
			return errors.New("correlation retention batch exceeded fixed limit")
		}
		if rows > 0 && reaper.hooks.beforeAuditBatchCommit != nil {
			if hookErr := reaper.hooks.beforeAuditBatchCommit(class); hookErr != nil {
				return hookErr
			}
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return commitErr
		}
		deleted = rows
		return nil
	})
	return deleted, err
}

// toolChainRootRetentionStatement is a chain class's statement on the
// root-scope tables (tool_chain_root.go).
func toolChainRootRetentionStatement(class RetentionTableClass, statement string) (string, error) {
	switch class {
	case RetentionGuardrailChainReceipts, RetentionGuardrailChainEvents, RetentionGuardrailChainPartitions:
		return toolChainRootTables.rewrite.Replace(statement), nil
	default:
		return "", errors.New("retention registry contains an unsupported root chain class")
	}
}

func correlationRetentionDeleteStatement(class RetentionTableClass) (string, error) {
	switch class {
	case RetentionGuardrailChainReceipts:
		return `DELETE FROM guardrail_chain_deny_receipts WHERE rowid IN (
			SELECT rowid FROM guardrail_chain_deny_receipts
			WHERE expires_time_unix_nano < ?
			ORDER BY expires_time_unix_nano, receipt_id LIMIT ?
		)`, nil
	case RetentionGuardrailChainEvents:
		return `DELETE FROM guardrail_chain_events WHERE rowid IN (
			SELECT event.rowid FROM guardrail_chain_events AS event
			JOIN guardrail_chain_partitions AS partition
				ON partition.connector_instance_id=event.connector_instance_id
				AND partition.session_value_digest=event.session_value_digest
			WHERE event.received_time_unix_nano < ?
				OR event.sequence < CASE
					WHEN partition.next_sequence > ? THEN partition.next_sequence - ?
					ELSE 1 END
			ORDER BY event.received_time_unix_nano, event.semantic_event_id LIMIT ?
		)`, nil
	case RetentionGuardrailChainPartitions:
		return `DELETE FROM guardrail_chain_partitions
			WHERE (connector_instance_id, session_value_digest) IN (
				SELECT partition.connector_instance_id, partition.session_value_digest
				FROM guardrail_chain_partitions AS partition
				WHERE partition.updated_time_unix_nano < ?
				AND NOT EXISTS (
					SELECT 1 FROM guardrail_chain_events AS event
					WHERE event.connector_instance_id=partition.connector_instance_id
					AND event.session_value_digest=partition.session_value_digest)
				ORDER BY partition.updated_time_unix_nano,
					partition.connector_instance_id, partition.session_value_digest LIMIT ?
			)`, nil
	case RetentionCorrelationReceipts:
		return `DELETE FROM correlation_receipts WHERE rowid IN (
			SELECT rowid FROM correlation_receipts
			WHERE expires_time_unix_nano < ?
			ORDER BY expires_time_unix_nano, connector_instance_id, source_key_digest,
				fingerprint_sha256 LIMIT ?
		)`, nil
	case RetentionCorrelationCursors:
		// A cursor still active after the whole day window belongs to a
		// session that never ended (agent killed, no session end): it is
		// dead and no longer pins the graph (issue #1440). The second
		// argument is that stale-active cutoff; the size cap never moves it.
		return `DELETE FROM correlation_cursors WHERE rowid IN (
			SELECT rowid FROM correlation_cursors
			WHERE (active=0 AND updated_time_unix_nano < ?) OR (active=1 AND updated_time_unix_nano < ?)
			ORDER BY updated_time_unix_nano, connector_instance_id, session_id, agent_id LIMIT ?
		)`, nil
	case RetentionCorrelationPending:
		// Two bounded branches, each served by its own partial index
		// (idx_correlation_pending_retention for ended operations,
		// idx_correlation_pending_stale for open ones). An operation still
		// open after the whole day window (never the shorter size-cap cutoff) is dead: its tool call never
		// reported an end (agent killed). It no longer pins the graph it
		// points at (issue #1440).
		return `DELETE FROM correlation_pending_operations WHERE rowid IN (
			SELECT rowid FROM (
				SELECT * FROM (
					SELECT rowid, updated_time_unix_nano AS updated, connector_instance_id AS connector,
						operation_id AS operation, operation_type AS kind
					FROM correlation_pending_operations
					WHERE status<>'active' AND updated_time_unix_nano < ?
					ORDER BY updated_time_unix_nano, connector_instance_id, operation_id, operation_type LIMIT ?
				)
				UNION ALL
				SELECT * FROM (
					SELECT rowid, updated_time_unix_nano AS updated, connector_instance_id AS connector,
						operation_id AS operation, operation_type AS kind
					FROM correlation_pending_operations
					WHERE status='active' AND updated_time_unix_nano < ?
					ORDER BY updated_time_unix_nano, connector_instance_id, operation_id, operation_type LIMIT ?
				)
			) ORDER BY updated, connector, operation, kind LIMIT ?
		)`, nil
	case RetentionCorrelationRelationships:
		// Each protected-node test is one equality lookup on (kind, id), so
		// SQLite answers it from an automatic index on the materialized set.
		// An OR of the from and to pairs, or a node join keyed on kind alone,
		// scanned the whole protected set for every candidate: on a 1.75 GB
		// managed store (59,000 candidates, 38,000 protected nodes) one batch
		// held the writer connection for 86 s at 100% CPU after every gateway
		// start, and every hook waiting for that connection failed closed
		// (GAP-1862, GAP-1908).
		//
		// protected_nodes keep their edges whatever the age: the events of
		// unexpired receipts, the last event of an active cursor, and the start
		// event and operation node of an open pending operation. Nothing that
		// resumes a session reads a relationship (the hook path reads its
		// cursor and pending operations, and records again an edge it reports
		// again), so the session, agent, lifecycle, execution and turn nodes of
		// live state (live_nodes) keep their edges only inside the day window,
		// the fourth argument: the size cap's shorter cutoff never takes the
		// recent graph of a live session, and an edge older than the window
		// goes even on a session resumed every day, which used to keep its
		// whole history for as long as it lived (rel-1-0-10:GAP-0034). With
		// day retention off (0 days) and on a Secure Client store the fourth
		// argument is the epoch: live state keeps its edges at any age there,
		// as before.
		return `DELETE FROM correlation_relationships WHERE rowid IN (
			WITH protected_nodes(kind, id) AS (
				SELECT 'semantic_event', semantic_event_id FROM correlation_receipts
					WHERE expires_time_unix_nano >= ?
				UNION SELECT 'semantic_event', conflicts_with_semantic_event_id FROM correlation_receipts
					WHERE expires_time_unix_nano >= ? AND conflicts_with_semantic_event_id IS NOT NULL
				UNION SELECT 'semantic_event', last_semantic_event_id FROM correlation_cursors
					WHERE active=1 AND last_semantic_event_id IS NOT NULL
				UNION SELECT 'semantic_event', start_semantic_event_id FROM correlation_pending_operations
					WHERE status='active'
				UNION SELECT CASE operation_type WHEN 'model' THEN 'model_request'
					ELSE 'tool_invocation' END, operation_id FROM correlation_pending_operations
					WHERE status='active'
			), live_nodes(kind, id) AS (
				SELECT 'session', session_id FROM correlation_cursors WHERE active=1
				UNION SELECT 'agent', agent_id FROM correlation_cursors WHERE active=1
				UNION SELECT 'lifecycle', lifecycle_id FROM correlation_cursors
					WHERE active=1 AND lifecycle_id IS NOT NULL
				UNION SELECT 'execution', execution_id FROM correlation_cursors
					WHERE active=1 AND execution_id IS NOT NULL
				UNION SELECT 'turn', active_turn_id FROM correlation_cursors
					WHERE active=1 AND active_turn_id IS NOT NULL
				UNION SELECT 'session', session_id FROM correlation_pending_operations
					WHERE status='active' AND session_id IS NOT NULL
				UNION SELECT 'turn', turn_id FROM correlation_pending_operations
					WHERE status='active' AND turn_id IS NOT NULL
				UNION SELECT 'agent', agent_id FROM correlation_pending_operations
					WHERE status='active' AND agent_id IS NOT NULL
				UNION SELECT 'execution', execution_id FROM correlation_pending_operations
					WHERE status='active' AND execution_id IS NOT NULL
			)
			SELECT relationship.rowid FROM correlation_relationships AS relationship
			WHERE relationship.last_seen_time_unix_nano < ?
			AND NOT EXISTS (SELECT 1 FROM protected_nodes AS node WHERE
				node.kind=relationship.from_kind AND node.id=relationship.from_id)
			AND NOT EXISTS (SELECT 1 FROM protected_nodes AS node WHERE
				node.kind=relationship.to_kind AND node.id=relationship.to_id)
			AND NOT EXISTS (
				SELECT 1 FROM correlation_relationship_evidence AS evidence
				WHERE evidence.relationship_id=relationship.relationship_id
				AND EXISTS (SELECT 1 FROM protected_nodes AS node
					WHERE node.id=evidence.semantic_event_id AND node.kind='semantic_event')
			)
			AND (relationship.last_seen_time_unix_nano < ? OR (
				NOT EXISTS (SELECT 1 FROM live_nodes AS live_node WHERE
					live_node.kind=relationship.from_kind AND live_node.id=relationship.from_id)
				AND NOT EXISTS (SELECT 1 FROM live_nodes AS live_node WHERE
					live_node.kind=relationship.to_kind AND live_node.id=relationship.to_id)))
			ORDER BY relationship.last_seen_time_unix_nano, relationship.relationship_id LIMIT ?
		)`, nil
	case RetentionCorrelationEvents:
		// One test per indexed column, for the same reason as the
		// relationship batch: an OR of two columns made SQLite scan the
		// receipts for every candidate event (GAP-1862). The pending
		// operations and relationships get the same split: statistics that
		// call the terminal column one value (every open operation has it
		// NULL) made SQLite scan the operations once per candidate while
		// retention held the writer at gateway start (GAP-1979).
		return `DELETE FROM correlation_events WHERE rowid IN (
			SELECT event.rowid FROM correlation_events AS event
			WHERE NOT EXISTS (
				SELECT 1 FROM guardrail_chain_deny_receipts AS chain_receipt
				WHERE chain_receipt.expires_time_unix_nano >= ?
				AND (chain_receipt.final_semantic_event_id=event.semantic_event_id OR
					chain_receipt.predecessor_semantic_event_id=event.semantic_event_id))
			AND event.received_time_unix_nano < ?
			AND NOT EXISTS (SELECT 1 FROM correlation_receipts AS receipt WHERE
				receipt.semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_receipts AS receipt WHERE
				receipt.conflicts_with_semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_cursors AS cursor
				WHERE cursor.last_semantic_event_id=event.semantic_event_id)
			-- A tool-call chain event holds its semantic event (ON DELETE RESTRICT) and
			-- has its received time (tool_chain_state.go reads it from this row), so this
			-- is a point lookup on idx_guardrail_chain_events_received. Without it a
			-- size-capped cutoff, which moves into the live window, met a chain event
			-- its own stage had not reached yet and the whole run failed on the foreign
			-- key (substrate-1:GAP-0570). The chain stage deletes it, then this one.
			AND NOT EXISTS (SELECT 1 FROM guardrail_chain_events AS chain
				WHERE chain.received_time_unix_nano=event.received_time_unix_nano
				AND chain.semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_pending_operations AS operation WHERE
				operation.start_semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_pending_operations AS operation WHERE
				operation.terminal_semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_relationship_evidence AS evidence
				WHERE evidence.semantic_event_id=event.semantic_event_id)
			AND NOT EXISTS (
				SELECT 1 FROM correlation_relationship_evidence AS evidence
				JOIN correlation_observations AS observation
					ON observation.record_id=evidence.evidence_record_id
				WHERE observation.semantic_event_id=event.semantic_event_id
			)
			AND NOT EXISTS (SELECT 1 FROM correlation_relationships AS relationship WHERE
				relationship.from_kind='semantic_event' AND relationship.from_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_relationships AS relationship WHERE
				relationship.to_kind='semantic_event' AND relationship.to_id=event.semantic_event_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_relationships AS relationship WHERE
				relationship.from_kind='logical_event' AND relationship.from_id=event.logical_group_id)
			AND NOT EXISTS (SELECT 1 FROM correlation_relationships AS relationship WHERE
				relationship.to_kind='logical_event' AND relationship.to_id=event.logical_group_id)
			ORDER BY event.received_time_unix_nano, event.semantic_event_id LIMIT ?
		)`, nil
	default:
		return "", errors.New("retention registry contains an unsupported correlation class")
	}
}

func (reaper *RetentionReaper) deleteAuditBatch(
	ctx context.Context,
	spec retentionAuditTable,
	cutoff time.Time,
	baselineAt time.Time,
) (int64, error) {
	cutoffUnixNano, err := judgeBodyUnixNano(cutoff)
	if err != nil {
		return 0, err
	}
	if err := reaper.store.awaitWALHeadroom(ctx); err != nil {
		return 0, err
	}
	release, err := reaper.store.acquireReady()
	if err != nil {
		return 0, err
	}
	defer release()
	var deleted int64
	err = retryBusy(ctx, "observability_v8_retention_"+string(spec.class), func() error {
		tx, beginErr := reaper.store.db.BeginTx(ctx, nil)
		if beginErr != nil {
			return beginErr
		}
		defer tx.Rollback() //nolint:errcheck
		var candidateCount int64
		if spec.class == RetentionAuditEvents {
			var candidateErr error
			candidateCount, candidateErr = materializeRetentionAuditCandidates(ctx, tx, cutoffUnixNano, reaper.batchSize())
			if candidateErr != nil {
				return candidateErr
			}
			if baselineErr := materializeRetentionACKBaselines(ctx, tx, baselineAt); baselineErr != nil {
				return baselineErr
			}
		}
		statement, statementErr := retentionAuditDeleteStatement(spec.class)
		if statementErr != nil {
			return statementErr
		}
		var res sql.Result
		var execErr error
		if spec.class == RetentionAuditEvents {
			res, execErr = tx.ExecContext(ctx, statement)
		} else {
			res, execErr = tx.ExecContext(ctx, statement, cutoffUnixNano, reaper.batchSize())
		}
		if execErr != nil {
			return execErr
		}
		rows, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows > int64(reaper.batchSize()) {
			return errors.New("retention batch exceeded fixed limit")
		}
		if spec.class == RetentionAuditEvents && rows != candidateCount {
			return errors.New("retention audit candidate batch changed within transaction")
		}
		if rows > 0 && reaper.hooks.beforeAuditBatchCommit != nil {
			if hookErr := reaper.hooks.beforeAuditBatchCommit(spec.class); hookErr != nil {
				return hookErr
			}
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return commitErr
		}
		deleted = rows
		return nil
	})
	return deleted, err
}

func retentionAuditDeleteStatement(class RetentionTableClass) (string, error) {
	switch class {
	case RetentionAuditEvents:
		return `DELETE FROM audit_events WHERE id IN (
			SELECT id FROM retention_v8_audit_candidates
		)`, nil
	case RetentionActivityEvents:
		return `DELETE FROM activity_events WHERE id IN (
			SELECT id FROM activity_events
			WHERE retention_timestamp_unix_nano < ?
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	case RetentionNetworkEgressEvents:
		return `DELETE FROM network_egress_events WHERE id IN (
			SELECT id FROM network_egress_events
			WHERE retention_timestamp_unix_nano < ?
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	case RetentionSinkHealth:
		return `DELETE FROM sink_health WHERE id IN (
			SELECT id FROM sink_health
			WHERE retention_timestamp_unix_nano < ?
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	case RetentionScanFindings:
		return `DELETE FROM scan_findings WHERE id IN (
			SELECT id FROM scan_findings INDEXED BY idx_retention_scan_findings_timestamp
			WHERE retention_timestamp_unix_nano < ?
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	case RetentionLegacyFindings:
		return `DELETE FROM findings WHERE id IN (
			SELECT finding.id FROM scan_results AS scan
			     INDEXED BY idx_retention_scan_results_timestamp
			JOIN findings AS finding INDEXED BY idx_finding_scan
			  ON finding.scan_id = scan.id
			WHERE scan.retention_timestamp_unix_nano < ?
			ORDER BY scan.retention_timestamp_unix_nano ASC, finding.id ASC LIMIT ?
		)`, nil
	case RetentionRejectedRecords:
		return `DELETE FROM rejected_records WHERE id IN (
			SELECT id FROM rejected_records INDEXED BY idx_rejected_records_retention
			WHERE retention_timestamp_unix_nano < ?
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	case RetentionScanResults:
		// A scan a target_snapshots baseline references stays: the rescan
		// diffs a target's new scan against it for new findings and severity
		// escalation, and a target unchanged since its baseline was scanned
		// otherwise lost it to day or size retention, so its drift was never
		// computed again (rel-1-0-10:GAP-1177). target_snapshots holds one
		// row per installed target, so the kept rows are bounded by the
		// inventory; a replaced or removed baseline's scan ages out as before.
		return `DELETE FROM scan_results WHERE id IN (
			SELECT id FROM scan_results
			WHERE retention_timestamp_unix_nano < ?
			  AND NOT EXISTS (SELECT 1 FROM scan_findings WHERE scan_id = scan_results.id)
			  AND NOT EXISTS (SELECT 1 FROM findings WHERE scan_id = scan_results.id)
			  AND NOT EXISTS (SELECT 1 FROM target_snapshots WHERE scan_id = scan_results.id)
			ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?
		)`, nil
	default:
		return "", errors.New("retention registry contains an unsupported audit class")
	}
}

const retentionAuditCandidateSelect = `SELECT id FROM audit_events
	WHERE retention_timestamp_unix_nano < ?
	ORDER BY retention_timestamp_unix_nano ASC, id ASC LIMIT ?`

func materializeRetentionAuditCandidates(
	ctx context.Context,
	tx *sql.Tx,
	cutoffUnixNano int64,
	batchSize int,
) (int64, error) {
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS
		retention_v8_audit_candidates (id TEXT PRIMARY KEY) WITHOUT ROWID`); err != nil {
		return 0, fmt.Errorf("retention create bounded audit candidate set: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM retention_v8_audit_candidates`); err != nil {
		return 0, fmt.Errorf("retention clear bounded audit candidate set: %w", err)
	}
	result, err := tx.ExecContext(ctx,
		`INSERT INTO retention_v8_audit_candidates (id) `+retentionAuditCandidateSelect,
		cutoffUnixNano, batchSize)
	if err != nil {
		return 0, fmt.Errorf("retention materialize bounded audit candidate set: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("retention count bounded audit candidate set: %w", err)
	}
	if count > int64(batchSize) {
		return 0, errors.New("retention audit candidate set exceeded fixed batch size")
	}
	return count, nil
}

// The legacy ACK baseline statements start from the batch's candidate set
// (at most RetentionBatchSize ids) and look each audit row up by id; CROSS
// JOIN keeps that order whatever the statistics say. With a plain JOIN the
// planner drove both from audit_events: the projection statement read the
// whole id index and the baseline statement every bucket-less row. On a
// multi-GB store with a cold page cache that took about 3.5 s inside every
// audit retention batch, which holds the store's writer, so the hooks queued
// behind it after a gateway start passed their answer budget (GAP-1790).
func retentionACKBaselineInsert(actionPlaceholders string) string {
	return fmt.Sprintf(`
		INSERT OR IGNORE INTO alert_acknowledgement_baselines (
			alert_id, baseline_version, disposition, actor, disposition_at,
			legacy_event_id, raw_legacy_severity, legacy_original_severity,
			timestamp_provenance, created_at
		)
		SELECT event.id, 1, 'acknowledged', COALESCE(NULLIF(event.actor,''), 'unknown'), event.timestamp,
			event.id, 'ACK', 'unknown', 'legacy_occurrence_timestamp_unreliable', ?
		FROM retention_v8_audit_candidates AS candidate
		CROSS JOIN audit_events AS event ON event.id = candidate.id
		WHERE event.bucket IS NULL AND UPPER(COALESCE(event.severity,'')) = 'ACK'
		AND event.action IN (%s)`, actionPlaceholders)
}

const retentionACKProjectionInsert = `
		INSERT OR IGNORE INTO alert_acknowledgement_projection (
			alert_id, disposition, actor, disposition_at, projection_version,
			source, source_event_id, updated_at
		)
		SELECT baseline.alert_id, baseline.disposition, baseline.actor,
			baseline.disposition_at, baseline.baseline_version,
			'legacy_ack', baseline.legacy_event_id, ?
		FROM retention_v8_audit_candidates AS candidate
		CROSS JOIN audit_events AS event ON event.id = candidate.id
		CROSS JOIN alert_acknowledgement_baselines AS baseline ON baseline.alert_id = event.id`

func materializeRetentionACKBaselines(
	ctx context.Context,
	tx *sql.Tx,
	createdAt time.Time,
) error {
	actions := legacyAlertEligibleActions()
	if len(actions) == 0 {
		return errors.New("retention legacy ACK action registry is empty")
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(actions)), ",")
	args := []any{createdAt.Format(time.RFC3339Nano)}
	for _, action := range actions {
		args = append(args, action)
	}
	_, err := tx.ExecContext(ctx, retentionACKBaselineInsert(placeholders), args...)
	if err != nil {
		return fmt.Errorf("retention materialize legacy ACK baseline: %w", err)
	}
	_, err = tx.ExecContext(ctx, retentionACKProjectionInsert, createdAt.Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("retention materialize legacy ACK projection: %w", err)
	}
	return nil
}

func migrateRetentionTimestampUnixNano(ex dbExecer) error {
	// The store's form (storeMigrationTx): bound outside Secure Client,
	// main's on a Secure Client store, which therefore never carries the
	// bound trigger, not even until Init. An executor that does not say
	// gets main's form; Init then installs the store's.
	bound := false
	if form, ok := ex.(interface{ secureClientMigration() bool }); ok {
		bound = !form.secureClientMigration()
	}
	for _, spec := range retentionTimestampRegistry {
		present, err := tableExists(ex, spec.table)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		exists, err := hasColumnDB(ex, spec.table, "retention_timestamp_unix_nano")
		if err != nil {
			return err
		}
		if !exists {
			if _, err := ex.Exec(fmt.Sprintf(
				`ALTER TABLE %s ADD COLUMN retention_timestamp_unix_nano INTEGER`, spec.table,
			)); err != nil {
				return fmt.Errorf("add exact retention timestamp: %w", err)
			}
		}
		if _, err := ex.Exec(fmt.Sprintf(
			`CREATE INDEX IF NOT EXISTS %s ON %s(retention_timestamp_unix_nano, id)`,
			spec.index, spec.table,
		)); err != nil {
			return fmt.Errorf("create exact retention timestamp index: %w", err)
		}
		// Installing the store's form here means Init finds it in place and
		// writes no schema, so the purge's VACUUM leaves no free page behind.
		if err := installRetentionTimestampTriggers(ex, spec, bound); err != nil {
			return err
		}
	}
	return nil
}

func installRetentionTimestampTriggers(ex dbExecer, spec retentionTimestampSpec, bound bool) error {
	insertTrigger, updateTrigger, insertSQL, updateSQL := retentionTimestampTriggerDDL(spec, bound)
	// Both already as required: rewriting them would only churn the schema
	// (and free a page of the longer bound form's text on every open).
	installed := true
	for _, trigger := range []struct {
		name string
		sql  string
	}{{insertTrigger, insertSQL}, {updateTrigger, updateSQL}} {
		var actual string
		err := ex.QueryRow(`SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?`, trigger.name).Scan(&actual)
		// Exact text: the store wrote it, so anything else (also a change
		// of whitespace inside a literal) is replaced.
		if errors.Is(err, sql.ErrNoRows) || (err == nil && actual != trigger.sql) {
			installed = false
			break
		}
		if err != nil {
			return fmt.Errorf("read exact retention timestamp trigger: %w", err)
		}
	}
	if installed {
		return nil
	}
	if _, err := ex.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s; DROP TRIGGER IF EXISTS %s`,
		insertTrigger, updateTrigger)); err != nil {
		return fmt.Errorf("replace exact retention timestamp triggers: %w", err)
	}
	for _, statement := range []string{insertSQL, updateSQL} {
		if _, err := ex.Exec(statement); err != nil {
			return fmt.Errorf("create exact retention timestamp triggers: %w", err)
		}
	}
	for _, trigger := range []struct {
		name string
		sql  string
	}{{insertTrigger, insertSQL}, {updateTrigger, updateSQL}} {
		var actual string
		if err := ex.QueryRow(`SELECT sql FROM sqlite_master
			WHERE type='trigger' AND name=?`, trigger.name).Scan(&actual); err != nil {
			return fmt.Errorf("verify exact retention timestamp trigger: %w", err)
		}
		if normalizeSQLiteDDL(actual) != normalizeSQLiteDDL(trigger.sql) {
			return errors.New("audit: retention timestamp trigger does not match required definition")
		}
	}
	return nil
}

// retentionTimestampTriggerDDL is the pair of retention triggers of spec's
// table. bound is the form of a store outside Secure Client, whose insert
// trigger skips a row that already carries the exact instant; a Secure
// Client store keeps main's form, which rewrites every new row.
func retentionTimestampTriggerDDL(spec retentionTimestampSpec, bound bool) (string, string, string, string) {
	expression := `CASE
		WHEN timestamp GLOB '????-??-??T??:??:??*' THEN
			CAST(strftime('%s', substr(timestamp, 1, 19) ||
				CASE WHEN substr(timestamp, -1) = 'Z' THEN 'Z' ELSE substr(timestamp, -6) END
			) AS INTEGER) * 1000000000 +
			CASE WHEN substr(timestamp, 20, 1) = '.' THEN CAST(substr(
				substr(timestamp, 21, length(timestamp) - 20 -
					CASE WHEN substr(timestamp, -1) = 'Z' THEN 1 ELSE 6 END) || '000000000',
				1, 9) AS INTEGER) ELSE 0 END
		WHEN timestamp GLOB '????-??-?? ??:??:??*'
			AND (instr(timestamp, ' +') > 0 OR instr(timestamp, ' -') > 0) THEN
			CAST(strftime('%s', substr(timestamp, 1, 19) ||
				CASE WHEN instr(timestamp, ' +') > 0 THEN
					substr(timestamp, instr(timestamp, ' +') + 1, 3) || ':' ||
					substr(timestamp, instr(timestamp, ' +') + 4, 2)
				ELSE
					substr(timestamp, instr(timestamp, ' -') + 1, 3) || ':' ||
					substr(timestamp, instr(timestamp, ' -') + 4, 2)
				END
			) AS INTEGER) * 1000000000 +
			CASE WHEN substr(timestamp, 20, 1) = '.' THEN CAST(substr(
				substr(timestamp, 21,
					CASE WHEN instr(timestamp, ' +') > 0 THEN instr(timestamp, ' +')
					ELSE instr(timestamp, ' -') END - 21) || '000000000',
				1, 9) AS INTEGER) ELSE 0 END
		WHEN timestamp GLOB '????-??-?? ??:??:??*'
			AND substr(timestamp, -6, 1) IN ('+', '-') THEN
			CAST(strftime('%s', substr(timestamp, 1, 19) || substr(timestamp, -6)) AS INTEGER) *
				1000000000 +
			CASE WHEN substr(timestamp, 20, 1) = '.' THEN CAST(substr(
				substr(timestamp, 21, length(timestamp) - 26) || '000000000', 1, 9
			) AS INTEGER) ELSE 0 END
		WHEN timestamp GLOB '????-??-?? ??:??:??*' THEN
			CAST(strftime('%s', substr(timestamp, 1, 19)) AS INTEGER) * 1000000000 +
			CASE WHEN substr(timestamp, 20, 1) = '.' THEN CAST(substr(
				substr(timestamp, 21) || '000000000', 1, 9
			) AS INTEGER) ELSE 0 END
		ELSE NULL END`
	insertTrigger := "retention_" + spec.table + "_timestamp_insert"
	updateTrigger := "retention_" + spec.table + "_timestamp_update"
	insertSQL := fmt.Sprintf(`CREATE TRIGGER %s
		AFTER INSERT ON %s
		BEGIN
			UPDATE %s SET retention_timestamp_unix_nano = %s WHERE id = NEW.id;
		END`, insertTrigger, spec.table, spec.table, expression)
	if bound {
		// The bound form rewrites a new row only when its insert did not
		// carry the exact instant. The hook path's writers bind it
		// (retentionInstantOf), so each of their audit_events and
		// scan_results rows is written once instead of inserted and then
		// updated with a second retention index entry: about 3% of the WAL
		// a hook call writes (rel-1-0-6:GAP-0267). Any other writer (the
		// Python CLI, an older binary), or a wrong value, still gets the
		// computed instant.
		insertSQL = fmt.Sprintf(`CREATE TRIGGER %s
		AFTER INSERT ON %s
		WHEN NEW.retention_timestamp_unix_nano IS NOT (%s)
		BEGIN
			UPDATE %s SET retention_timestamp_unix_nano = %s WHERE id = NEW.id;
		END`, insertTrigger, spec.table, strings.ReplaceAll(expression, "timestamp", "NEW.timestamp"),
			spec.table, expression)
	}
	updateSQL := fmt.Sprintf(`CREATE TRIGGER %s
		AFTER UPDATE OF timestamp ON %s
		BEGIN
			UPDATE %s SET retention_timestamp_unix_nano = %s WHERE id = NEW.id;
		END`, updateTrigger, spec.table, spec.table, expression)
	return insertTrigger, updateTrigger, insertSQL, updateSQL
}

// retentionInstantOf is the retention_timestamp_unix_nano the insert
// trigger computes for timestamp, an RFC 3339 text the writer binds, or nil
// when it is not one (the trigger then computes it).
func retentionInstantOf(timestamp string) any {
	instant, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return nil
	}
	return instant.UnixNano()
}

type retentionScanIntegrityTrigger struct {
	name string
	sql  string
}

func retentionScanIntegrityTriggerDDL() [3]retentionScanIntegrityTrigger {
	return [3]retentionScanIntegrityTrigger{
		{
			name: "scan_findings_require_parent",
			sql: `CREATE TRIGGER scan_findings_require_parent
				BEFORE INSERT ON scan_findings
				WHEN NOT EXISTS (SELECT 1 FROM scan_results WHERE id = NEW.scan_id)
				BEGIN
					SELECT RAISE(ABORT, 'scan finding requires an existing scan result');
				END`,
		},
		{
			name: "scan_findings_update_require_parent",
			sql: `CREATE TRIGGER scan_findings_update_require_parent
				BEFORE UPDATE OF scan_id ON scan_findings
				WHEN NOT EXISTS (SELECT 1 FROM scan_results WHERE id = NEW.scan_id)
				BEGIN
					SELECT RAISE(ABORT, 'scan finding requires an existing scan result');
				END`,
		},
		{
			name: "scan_results_preserve_children",
			sql: `CREATE TRIGGER scan_results_preserve_children
				BEFORE DELETE ON scan_results
				WHEN EXISTS (SELECT 1 FROM scan_findings WHERE scan_id = OLD.id)
				BEGIN
					SELECT RAISE(ABORT, 'scan result still has findings');
				END`,
		},
	}
}

func installRetentionScanIntegrityTriggers(ex dbExecer) error {
	for _, table := range []string{"scan_findings", "scan_results"} {
		present, err := tableExists(ex, table)
		if err != nil {
			return fmt.Errorf("check scan integrity table: %w", err)
		}
		if !present {
			// Supported partial legacy fixtures may predate one of the scan
			// tables. A complete Store.Init verifies the mandatory local anchor,
			// while scan guards become applicable only when both tables exist.
			return nil
		}
	}
	triggers := retentionScanIntegrityTriggerDDL()
	for _, trigger := range triggers {
		if _, err := ex.Exec(`DROP TRIGGER IF EXISTS ` + trigger.name); err != nil {
			return fmt.Errorf("replace scan integrity trigger: %w", err)
		}
	}
	for _, trigger := range triggers {
		if _, err := ex.Exec(trigger.sql); err != nil {
			return fmt.Errorf("create scan integrity trigger: %w", err)
		}
		var actual string
		if err := ex.QueryRow(`SELECT sql FROM sqlite_master
			WHERE type='trigger' AND name=?`, trigger.name).Scan(&actual); err != nil {
			return fmt.Errorf("verify scan integrity trigger: %w", err)
		}
		if normalizeSQLiteDDL(actual) != normalizeSQLiteDDL(trigger.sql) {
			return errors.New("audit: scan integrity trigger does not match required definition")
		}
	}
	return nil
}

func ensureRetentionTimestampInfrastructure(db *sql.DB, bound bool) error {
	return retryBusy(context.Background(), "ensure-retention-timestamp-infrastructure", func() error {
		return ensureRetentionTimestampInfrastructureOnce(db, bound)
	})
}

func ensureRetentionTimestampInfrastructureOnce(db *sql.DB, bound bool) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin retention timestamp infrastructure verification: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	for _, spec := range retentionTimestampRegistry {
		present, err := tableExists(tx, spec.table)
		if err != nil {
			return fmt.Errorf("check retention timestamp table: %w", err)
		}
		if !present {
			// Some supported legacy databases predate optional event-history
			// tables. Their migrations intentionally remain additive rather
			// than synthesizing unrelated historical tables.
			continue
		}
		if err := installRetentionTimestampTriggers(tx, spec, bound); err != nil {
			return err
		}
		if err := verifyRetentionTimestampIndex(tx, spec); err != nil {
			return err
		}
	}
	if err := installRetentionScanIntegrityTriggers(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit retention timestamp infrastructure verification: %w", err)
	}
	return nil
}

func verifyRetentionTimestampIndex(tx *sql.Tx, spec retentionTimestampSpec) error {
	rows, err := tx.Query(fmt.Sprintf(`PRAGMA index_list(%s)`, spec.table))
	if err != nil {
		return fmt.Errorf("inspect exact retention timestamp index registration: %w", err)
	}
	found := false
	for rows.Next() {
		var sequence, unique, partial int
		var name, origin string
		if err := rows.Scan(&sequence, &name, &unique, &origin, &partial); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read exact retention timestamp index registration: %w", err)
		}
		if name == spec.index {
			found = true
			if unique != 0 || partial != 0 || origin != "c" {
				_ = rows.Close()
				return errors.New("audit: retention timestamp index does not match required definition")
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate exact retention timestamp index registration: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close exact retention timestamp index registration: %w", err)
	}
	if !found {
		return errors.New("audit: required retention timestamp index is missing")
	}

	rows, err = tx.Query(fmt.Sprintf(`PRAGMA index_xinfo(%s)`, spec.index))
	if err != nil {
		return fmt.Errorf("inspect exact retention timestamp index: %w", err)
	}
	columns := make([]string, 0, 2)
	for rows.Next() {
		var sequence, columnID, descending, key int
		var column sql.NullString
		var collation string
		if err := rows.Scan(&sequence, &columnID, &column, &descending, &collation, &key); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read exact retention timestamp index: %w", err)
		}
		if key == 0 {
			continue
		}
		if !column.Valid || descending != 0 || collation != "BINARY" {
			_ = rows.Close()
			return errors.New("audit: retention timestamp index does not match required definition")
		}
		columns = append(columns, column.String)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate exact retention timestamp index: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close exact retention timestamp index inspection: %w", err)
	}
	if len(columns) != 2 || columns[0] != "retention_timestamp_unix_nano" || columns[1] != "id" {
		return errors.New("audit: retention timestamp index does not match required definition")
	}
	return nil
}

func backfillRetentionTimestamp(ex dbExecer, spec retentionTimestampSpec, limit int) error {
	query := fmt.Sprintf(`SELECT id, CAST(timestamp AS TEXT) FROM %s
		WHERE retention_timestamp_unix_nano IS NULL ORDER BY id ASC`, spec.table)
	args := []any{}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := ex.Query(query, args...)
	if err != nil {
		return fmt.Errorf("read retention timestamp repair: %w", err)
	}
	type repairRow struct {
		id       string
		unixNano int64
	}
	repairs := make([]repairRow, 0, limit)
	for rows.Next() {
		var id, encoded string
		if err := rows.Scan(&id, &encoded); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan retention timestamp repair: %w", err)
		}
		parsed, err := parseJudgeBodyTimestamp(encoded)
		if err != nil {
			_ = rows.Close()
			return errors.New("audit: stored retention timestamp is invalid")
		}
		unixNano, err := judgeBodyUnixNano(parsed)
		if err != nil {
			_ = rows.Close()
			return errors.New("audit: stored retention timestamp is outside the supported range")
		}
		repairs = append(repairs, repairRow{id: id, unixNano: unixNano})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate retention timestamp repair: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close retention timestamp repair: %w", err)
	}
	for _, row := range repairs {
		if _, err := ex.Exec(fmt.Sprintf(`UPDATE %s
			SET retention_timestamp_unix_nano = ?
			WHERE id = ? AND retention_timestamp_unix_nano IS NULL`, spec.table),
			row.unixNano, row.id); err != nil {
			return fmt.Errorf("write retention timestamp repair: %w", err)
		}
	}
	return nil
}

func retentionTimestampSpecForTable(table string) (retentionTimestampSpec, bool) {
	for _, spec := range retentionTimestampRegistry {
		if spec.table == table {
			return spec, true
		}
	}
	return retentionTimestampSpec{}, false
}

func (reaper *RetentionReaper) repairRetentionTimestamps(
	ctx context.Context,
	table retentionAuditTable,
) error {
	spec, found := retentionTimestampSpecForTable(table.table)
	if !found {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := reaper.store.awaitWALHeadroom(ctx); err != nil {
			return err
		}
		release, err := reaper.store.acquireReady()
		if err != nil {
			return err
		}
		var repaired int
		err = retryBusy(ctx, "observability_v8_retention_timestamp_repair", func() error {
			tx, beginErr := reaper.store.db.BeginTx(ctx, nil)
			if beginErr != nil {
				return beginErr
			}
			defer tx.Rollback() //nolint:errcheck
			var before int
			if err := tx.QueryRowContext(ctx, fmt.Sprintf(
				`SELECT COUNT(*) FROM (SELECT id FROM %s
				 WHERE retention_timestamp_unix_nano IS NULL LIMIT ?)`, spec.table,
			), reaper.batchSize()).Scan(&before); err != nil {
				return err
			}
			if before > 0 {
				if err := backfillRetentionTimestamp(tx, spec, reaper.batchSize()); err != nil {
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			repaired = before
			return nil
		})
		release()
		if err != nil {
			return err
		}
		if repaired == 0 {
			return nil
		}
		if repaired > reaper.batchSize() {
			return errors.New("retention timestamp repair exceeded fixed batch size")
		}
		if err := reaper.hooks.yield(ctx); err != nil {
			return err
		}
	}
}

func (reaper *RetentionReaper) preflightJudgeRetention(ctx context.Context, cutoff time.Time) (string, error) {
	release, err := reaper.store.acquireReady()
	if err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	defer release()
	if err := verifyJudgeBodyTimestampUnixNanoReady(reaper.store.db); err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	cutoffUnixNano, err := judgeBodyUnixNano(cutoff)
	if err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	var eligible int
	if err := reaper.store.db.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM judge_responses WHERE timestamp_unix_nano < ?
	)`, cutoffUnixNano).Scan(&eligible); err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	if reaper.judgeBodies == nil {
		if eligible != 0 {
			return "", retentionRunFailure(
				RetentionFailureAuthoritativeJudgeStore,
				errors.New("authoritative judge store is required"),
			)
		}
		return "", nil
	}
	judgeRelease, err := reaper.judgeBodies.acquireRuntime()
	if err != nil {
		return "", retentionRunFailure(RetentionFailureAuthoritativeJudgeStore, err)
	}
	defer judgeRelease()

	conn, err := reaper.store.db.Conn(ctx)
	if err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	defer conn.Close()
	sourceKey, sourcePath, err := legacyJudgeSourceKey(ctx, conn)
	if err != nil {
		return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
	}
	if sameSQLitePath(sourcePath, reaper.judgeBodies.path) {
		return "", retentionRunFailure(
			RetentionFailureAuthoritativeJudgeStore,
			errors.New("legacy and authoritative judge stores must differ"),
		)
	}
	completed, err := reaper.judgeBodies.legacyJudgeCutoverCompleted(ctx, sourceKey)
	if err != nil {
		return "", retentionRunFailure(RetentionFailureAuthoritativeJudgeStore, err)
	}
	if eligible == 0 && !completed {
		return sourceKey, nil
	}
	if !completed {
		return "", retentionRunFailure(
			RetentionFailureJudgeCopyMissing,
			errors.New("legacy judge cutover completion is missing"),
		)
	}
	if err := verifyLegacyJudgeReadOnlyTriggers(ctx, conn); err != nil {
		return "", retentionRunFailure(RetentionFailureJudgeCopyMissing, err)
	}

	lastID := ""
	for {
		rows, err := conn.QueryContext(ctx, `SELECT `+judgeBodySelectColumns+`
			FROM judge_responses
			WHERE timestamp_unix_nano < ? AND id > ?
			ORDER BY id ASC LIMIT ?`, cutoffUnixNano, lastID, reaper.batchSize())
		if err != nil {
			return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
		}
		batch := make([]legacyJudgeBodyRow, 0, reaper.batchSize())
		for rows.Next() {
			row, scanErr := scanLegacyJudgeBody(rows)
			if scanErr != nil {
				_ = rows.Close()
				return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, scanErr)
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return "", retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
		}
		_ = rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, want := range batch {
			got, err := reaper.judgeBodies.readLegacyShapeByID(ctx, want.id)
			if err != nil || !want.equal(got) {
				return "", retentionRunFailure(
					RetentionFailureJudgeCopyMissing,
					errors.New("authoritative judge copy does not match verified legacy source"),
				)
			}
			var marked int
			if err := reaper.judgeBodies.db.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM legacy_judge_cutover_rows WHERE source_key=? AND legacy_id=?
			)`, sourceKey, want.id).Scan(&marked); err != nil || marked == 0 {
				return "", retentionRunFailure(
					RetentionFailureJudgeCopyMissing,
					errors.New("verified judge cutover marker is missing"),
				)
			}
		}
		lastID = batch[len(batch)-1].id
	}
	return sourceKey, nil
}

func (reaper *RetentionReaper) drainJudgeBodies(
	ctx context.Context,
	cutoff time.Time,
	sourceKey string,
	result *RetentionRunResult,
) error {
	for {
		ids, err := reaper.legacyJudgeBatchIDs(ctx, cutoff)
		if err != nil {
			return retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
		}
		if len(ids) == 0 {
			break
		}
		if reaper.judgeBodies == nil {
			return retentionRunFailure(
				RetentionFailureAuthoritativeJudgeStore,
				errors.New("authoritative judge store is required"),
			)
		}
		if err := reaper.verifyAuthoritativeJudgeCopies(ctx, ids); err != nil {
			return retentionRunFailure(RetentionFailureJudgeCopyMissing, err)
		}
		deleted, err := reaper.deleteLegacyJudgeIDs(ctx, ids)
		if err != nil {
			return retentionRunFailure(RetentionFailureLegacyJudgeStore, err)
		}
		result.RowsDeleted[RetentionLegacyJudgeResponses] += deleted
		if deleted > 0 {
			result.BatchCount++
			if reaper.hooks.afterLegacyJudgeCommit != nil {
				if err := reaper.hooks.afterLegacyJudgeCommit(); err != nil {
					return retentionRunFailure(RetentionFailureCrossDatabase, err)
				}
			}
			if err := reaper.hooks.yield(ctx); err != nil {
				return err
			}
		}
	}

	if reaper.judgeBodies == nil {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		deleted, err := reaper.deleteAuthoritativeJudgeBatch(ctx, cutoff, sourceKey)
		if err != nil {
			return retentionRunFailure(RetentionFailureAuthoritativeJudgeStore, err)
		}
		if deleted == 0 {
			return nil
		}
		result.RowsDeleted[RetentionAuthoritativeJudgeBodies] += deleted
		result.BatchCount++
		if reaper.hooks.afterAuthoritativeJudgeCommit != nil {
			if err := reaper.hooks.afterAuthoritativeJudgeCommit(); err != nil {
				return retentionRunFailure(RetentionFailureCrossDatabase, err)
			}
		}
		if err := reaper.hooks.yield(ctx); err != nil {
			return err
		}
		if deleted < int64(reaper.batchSize()) {
			return nil
		}
	}
}

func (reaper *RetentionReaper) legacyJudgeBatchIDs(ctx context.Context, cutoff time.Time) ([]string, error) {
	release, err := reaper.store.acquireReady()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := verifyJudgeBodyTimestampUnixNanoReady(reaper.store.db); err != nil {
		return nil, err
	}
	cutoffUnixNano, err := judgeBodyUnixNano(cutoff)
	if err != nil {
		return nil, err
	}
	rows, err := reaper.store.db.QueryContext(ctx, `
		SELECT id FROM judge_responses
		WHERE timestamp_unix_nano < ?
		ORDER BY timestamp_unix_nano ASC, id ASC LIMIT ?`, cutoffUnixNano, reaper.batchSize())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0, reaper.batchSize())
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (reaper *RetentionReaper) verifyAuthoritativeJudgeCopies(ctx context.Context, ids []string) error {
	release, err := reaper.judgeBodies.acquireRuntime()
	if err != nil {
		return err
	}
	defer release()
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for index, id := range ids {
		args[index] = id
	}
	var count int
	if err := reaper.judgeBodies.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM judge_responses WHERE id IN (`+placeholders+`)`, args...).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return errors.New("authoritative judge copy verification failed")
	}
	return nil
}

func (reaper *RetentionReaper) deleteLegacyJudgeIDs(ctx context.Context, ids []string) (int64, error) {
	if err := reaper.store.awaitWALHeadroom(ctx); err != nil {
		return 0, err
	}
	release, err := reaper.store.acquireReady()
	if err != nil {
		return 0, err
	}
	defer release()
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for index, id := range ids {
		args[index] = id
	}
	var deleted int64
	err = retryBusy(ctx, "observability_v8_retention_legacy_judge", func() error {
		tx, beginErr := reaper.store.db.BeginTx(ctx, nil)
		if beginErr != nil {
			return beginErr
		}
		defer tx.Rollback() //nolint:errcheck
		res, execErr := tx.ExecContext(ctx,
			`DELETE FROM judge_responses WHERE id IN (`+placeholders+`)`, args...)
		if execErr != nil {
			return execErr
		}
		rows, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows > int64(reaper.batchSize()) {
			return errors.New("legacy judge retention batch exceeded fixed limit")
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return commitErr
		}
		deleted = rows
		return nil
	})
	return deleted, err
}

func (reaper *RetentionReaper) deleteAuthoritativeJudgeBatch(
	ctx context.Context,
	cutoff time.Time,
	sourceKey string,
) (int64, error) {
	release, err := reaper.judgeBodies.acquireRuntime()
	if err != nil {
		return 0, err
	}
	defer release()
	if err := verifyJudgeBodyTimestampUnixNanoReady(reaper.judgeBodies.db); err != nil {
		return 0, err
	}
	cutoffUnixNano, err := judgeBodyUnixNano(cutoff)
	if err != nil {
		return 0, err
	}
	var deleted int64
	err = retryBusy(ctx, "observability_v8_retention_authoritative_judge", func() error {
		tx, beginErr := reaper.judgeBodies.db.BeginTx(ctx, nil)
		if beginErr != nil {
			return beginErr
		}
		defer tx.Rollback() //nolint:errcheck
		// Marker cleanup is in the same commit as authoritative deletion.
		// This phase starts only after every eligible legacy source row is gone.
		if _, execErr := tx.ExecContext(ctx, `
			DELETE FROM legacy_judge_cutover_rows WHERE source_key = ? AND legacy_id IN (
				SELECT id FROM judge_responses WHERE timestamp_unix_nano < ?
				ORDER BY timestamp_unix_nano ASC, id ASC LIMIT ?
			)`, sourceKey, cutoffUnixNano, reaper.batchSize()); execErr != nil {
			return execErr
		}
		res, execErr := tx.ExecContext(ctx, `
			DELETE FROM judge_responses WHERE id IN (
				SELECT id FROM judge_responses WHERE timestamp_unix_nano < ?
				ORDER BY timestamp_unix_nano ASC, id ASC LIMIT ?
			)`, cutoffUnixNano, reaper.batchSize())
		if execErr != nil {
			return execErr
		}
		rows, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if rows > int64(reaper.batchSize()) {
			return errors.New("authoritative judge retention batch exceeded fixed limit")
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return commitErr
		}
		deleted = rows
		return nil
	})
	return deleted, err
}

// reclaimFreedPages returns the pages a prune freed to the file system, in
// steps of RetentionIncrementalVacuumBytes with a pause after each, until the
// free pages are down to a tenth of the file or RetentionVacuumRunBudget is
// spent. It used to return one step of 64 MB per run, so a database pruned
// from 3.2 GB kept 51% of its pages free (GAP-0233).
func (reaper *RetentionReaper) reclaimFreedPages(ctx context.Context, result *RetentionRunResult) error {
	if reaper == nil || reaper.store == nil || reaper.store.db == nil {
		return errors.New("audit retention reclaim store is unavailable")
	}
	if reaper.secureClient {
		release, err := reaper.store.acquireReady()
		if err != nil {
			return err
		}
		defer release()
		var mode, freelist, pageSize int
		if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
			return err
		}
		if mode != sqliteAutoVacuumIncremental {
			return nil
		}
		if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize); err != nil {
			return err
		}
		if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freelist); err != nil {
			return err
		}
		if freelist <= 0 {
			return nil
		}
		pages := max(1, (64<<20)/pageSize)
		if pages > freelist {
			pages = freelist
		}
		_, err = reaper.store.db.ExecContext(ctx, "PRAGMA incremental_vacuum("+strconv.Itoa(pages)+")")
		return err
	}
	deadline := reaper.hooks.now().Add(RetentionVacuumRunBudget)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		more, err := reaper.reclaimStep(ctx)
		if err != nil || !more {
			return err
		}
		if err := reaper.hooks.yield(ctx); err != nil {
			return err
		}
		if !reaper.hooks.now().Before(deadline) {
			result.Backlog = true
			return nil
		}
	}
}

// reclaimStep returns one step of free pages and reports whether more than the
// reserve is left.
func (reaper *RetentionReaper) reclaimStep(ctx context.Context) (bool, error) {
	release, err := reaper.store.acquireReady()
	if err != nil {
		return false, err
	}
	defer release()
	var mode, freelist, pageCount, pageSize int
	if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return false, err
	}
	if mode != sqliteAutoVacuumIncremental {
		return false, nil
	}
	if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize); err != nil {
		return false, err
	}
	if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount); err != nil {
		return false, err
	}
	if err := reaper.store.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freelist); err != nil {
		return false, err
	}
	pages := retentionVacuumStep(freelist, pageCount, pageSize)
	if pages == 0 {
		return false, nil
	}
	if _, err := reaper.store.db.ExecContext(ctx, "PRAGMA incremental_vacuum("+strconv.Itoa(pages)+")"); err != nil {
		return false, err
	}
	return freelist-pages > (pageCount-pages)/retentionVacuumReserveDivisor, nil
}

// retentionVacuumStep is how many free pages to return next: none once the
// free pages are down to the reserve.
func retentionVacuumStep(freelist, pageCount, pageSize int) int {
	reserve := pageCount / retentionVacuumReserveDivisor
	if freelist <= reserve {
		return 0
	}
	return min(retentionVacuumPageLimit(pageSize), freelist-reserve)
}

func retentionVacuumPageLimit(pageSize int) int {
	if pageSize <= 0 {
		return 1
	}
	pages := RetentionIncrementalVacuumBytes / pageSize
	if pages < 1 {
		return 1
	}
	return pages
}

func passiveRetentionCheckpoint(ctx context.Context, store *Store, judge *JudgeBodyStore) error {
	if store == nil {
		return errors.New("audit retention checkpoint store is unavailable")
	}
	release, err := store.acquireReady()
	if err != nil {
		return err
	}
	_, err = store.passiveCheckpoint(ctx)
	release()
	if err != nil {
		return err
	}
	if judge == nil {
		return nil
	}
	judgeRelease, err := judge.acquireRuntime()
	if err != nil {
		return err
	}
	var busy, logFrames, checkpointed int
	err = judge.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(
		&busy, &logFrames, &checkpointed,
	)
	judgeRelease()
	return err
}
