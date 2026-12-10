// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

const (
	ToolChainPendingPrepared ToolChainPendingStatus = "prepared"
	ToolChainPendingReplay   ToolChainPendingStatus = "replay"
	ToolChainPendingResolved ToolChainPendingStatus = "resolved"
	ToolChainPendingMissing  ToolChainPendingStatus = "missing"
	ToolChainPendingExpired  ToolChainPendingStatus = "expired"
	ToolChainPendingNoJoin   ToolChainPendingStatus = "no_join"

	ToolChainSessionResetApplied ToolChainSessionResetStatus = "applied"
	ToolChainSessionResetReplay  ToolChainSessionResetStatus = "replay"
	ToolChainSessionResetNoJoin  ToolChainSessionResetStatus = "no_join"

	ToolChainPendingOutcomeSuccess   ToolChainPendingOutcome = "success"
	ToolChainPendingOutcomeFailure   ToolChainPendingOutcome = "failure"
	ToolChainPendingOutcomeDenied    ToolChainPendingOutcome = "denied"
	ToolChainPendingOutcomeCancelled ToolChainPendingOutcome = "cancelled"
	ToolChainPendingOutcomeUnknown   ToolChainPendingOutcome = "unknown"

	toolChainPendingBoundaryBarrier = "pending_boundary"
	toolChainTerminalResetBarrier   = "terminal_reset"
)

var ErrToolChainPendingConflict = errors.New("audit: pending tool-chain action conflict")

type ToolChainPendingStatus string

type ToolChainPendingOutcome string

type ToolChainSessionResetStatus string

// ToolChainPreparePendingInput contains only stable identifiers, digests, and
// the semantic projection needed after a successful terminal hook. A zero
// projection is a content-free invocation marker used to authenticate a later
// denial outcome. The exact session digest is derived from the correlation
// ledger rather than accepted from the caller.
type ToolChainPreparePendingInput struct {
	ConnectorInstanceID      ConnectorInstanceID
	ToolInvocationDigest     string
	PreSemanticEventID       SemanticEventID
	PreInputFingerprint      string
	RulesetFingerprint       string
	Projection               guardrail.ToolChainProjection
	SQLValueSource           ToolChainPendingSQLValueSource       `json:"-"`
	ReturnedCredentialSource actionfacts.ReturnedCredentialSource `json:"-"`
	// PreEventFromAnyReplica is set by the Agent Substrate leader, never
	// taken from a caller: each gateway replica mints its own semantic event
	// ID for a hook, so the same PreToolUse delivered again to another
	// replica (a retry, or after a restart) names another PreSemanticEventID.
	// The same call (connector instance, session, invocation, raw input,
	// projection and ruleset) is then a replay of the prepared proposal, not a
	// reused invocation ID (substrate-1 GAP-0562).
	PreEventFromAnyReplica bool `json:"-"`
}

// ToolChainPendingSQLValueSource is a value-free descriptor of one exact
// sensitive SQL read. It deliberately carries neither SQL nor result values.
type ToolChainPendingSQLValueSource struct {
	TableClass             actionfacts.SensitiveSQLTableClass `json:"-"`
	DatabaseIdentityDigest string                             `json:"-"`
}

type ToolChainPreparePendingResult struct {
	Status ToolChainPendingStatus
}

// ToolChainResolvePendingInput identifies one prepared action. The terminal
// event fields are required for every outcome so the exact session is derived
// before lookup or deletion. The active ruleset is required only for success.
type ToolChainResolvePendingInput struct {
	ConnectorInstanceID      ConnectorInstanceID
	ToolInvocationDigest     string
	Outcome                  ToolChainPendingOutcome
	RulesetFingerprint       string
	TerminalSemanticEventID  SemanticEventID
	TerminalInputFingerprint string
	// SuccessfulReadPathDigest rebinds a result envelope's trusted path/type to
	// the exact pre-tool sensitive-read projection. Value digests are keyed,
	// bounded, and never accepted without that identity match.
	SuccessfulReadPathDigest   string                              `json:"-"`
	SuccessfulReadValueDigests guardrail.ToolChainValueJoinDigests `json:"-"`
	// SuccessfulSQLValueSource rebinds a value-free terminal projection to the
	// descriptor captured from the authenticated invocation. The resource and
	// value digests are process-private, bounded, and excluded from JSON.
	SuccessfulSQLValueSource            ToolChainPendingSQLValueSource      `json:"-"`
	SuccessfulSQLResourceIdentityDigest string                              `json:"-"`
	SuccessfulSQLValueDigests           guardrail.ToolChainValueJoinDigests `json:"-"`
	// SuccessfulADCSCertificatePFXDigest is accepted only when the pending
	// invocation is the exact AD CS impersonation-request predecessor. It
	// carries a one-way artifact identity, never the certificate path or bytes.
	SuccessfulADCSCertificatePFXDigest string `json:"-"`
	// SuccessfulS4U* digests are accepted only as a pair. The result principal
	// must equal the pending getST target before the saved-cache identity can
	// replace it as the enforcement join for the later secretsdump sink.
	SuccessfulS4UTargetPrincipalIdentityDigest string `json:"-"`
	SuccessfulS4UTicketCacheDigest             string `json:"-"`
	// UnsuccessfulMayHaveRead marks a failed or ambiguous result of a call
	// that ran and that the gateway cannot prove read nothing: a read that
	// printed a credentials file is a secret read whatever its exit code
	// (owner decision 2026-11-13, substrate-1 GAP-0337). The proposal's
	// secret-read step 1 alone is promoted, as a success promotes it; every
	// other step of the proposal is dropped, as for any unsuccessful result.
	UnsuccessfulMayHaveRead bool `json:"-"`
	// UnprovenShellMayHaveRun marks an unknown result of a shell call whose
	// connector never proves a shell outcome (Codex fires PostToolUse for a
	// command that failed as for one that ran): the call may have run. The
	// proposal's earlier steps of the alert-only chains that
	// guardrail.ToolChainUnprovenOutcomeSteps admits are promoted with no
	// enforcement step; a block-eligible step still needs a success (owner
	// ruling 2026-12-01, rel-1-0-6:GAP-0581).
	UnprovenShellMayHaveRun bool `json:"-"`
	// ResultMayHaveRead marks a result, of any outcome but denied or
	// cancelled, whose content does not prove its call read nothing. Only the
	// Substrate leader reads it, for a further result of a call it already
	// resolved (substrate-1 GAP-0348, GAP-0345): such a result is a replay,
	// and one that may have read still starts the secret-read chain from the
	// call's proposal, so a second result never clears a read.
	ResultMayHaveRead bool `json:"-"`
	// ResultShowsRead marks a result whose own output shows its call may
	// have read: any output line but a blank one, an exit status line or a
	// reader's error naming one of the call's operands, the harness's
	// metadata and wrappers removed (GAP-0352, GAP-0353). A further result of
	// a call whose earlier result proved nothing was read starts the chain
	// only on it.
	ResultShowsRead bool `json:"-"`
}

type ToolChainResolvePendingResult struct {
	Status      ToolChainPendingStatus
	Observation ToolChainObserveResult
	// SQLValueSource is released only after exact-session, exact-invocation,
	// ruleset-consistent authoritative success. JSON exclusion prevents this
	// internal handoff from becoming an accidental serialization boundary.
	SQLValueSource ToolChainPendingSQLValueSource `json:"-"`
	// ReturnedCredentialSource is released only after exact-session,
	// exact-invocation, ruleset-consistent authoritative success. It is a
	// closed value-free enum and is excluded from serialization.
	ReturnedCredentialSource actionfacts.ReturnedCredentialSource `json:"-"`
}

// ToolChainDiscardPendingForEventSessionInput identifies an authoritative
// terminal event. Its exact session digest is derived from the correlation
// ledger; the caller never supplies session state directly.
type ToolChainDiscardPendingForEventSessionInput struct {
	ConnectorInstanceID      ConnectorInstanceID
	TerminalSemanticEventID  SemanticEventID
	TerminalInputFingerprint string
}

// ToolChainDiscardPendingForEventSessionResult reports only bounded metadata;
// pending projections and correlation values never leave the repository.
type ToolChainDiscardPendingForEventSessionResult struct {
	Status ToolChainPendingStatus
	Count  int
}

// ToolChainResetForTerminalEventSessionInput identifies a reviewed terminal
// lifecycle event. Its exact session and causal time are loaded from the
// correlation ledger; neither is accepted from the caller.
type ToolChainResetForTerminalEventSessionInput struct {
	ConnectorInstanceID      ConnectorInstanceID
	TerminalSemanticEventID  SemanticEventID
	TerminalInputFingerprint string
}

// ToolChainResetForTerminalEventSessionResult contains bounded counts only.
// Deny receipts intentionally survive reset so an already committed block
// keeps its stable replay behavior.
type ToolChainResetForTerminalEventSessionResult struct {
	Status       ToolChainSessionResetStatus
	PendingCount int
	EventCount   int
}

type persistedToolChainPending struct {
	connector, invocation, session, preEvent, preInput, projectionFP string
	ruleset, parseStatus                                             string
	detectionSteps, enforcementSteps                                 uint64
	enforcementJoinDigests                                           [guardrail.ToolChainCount]string
	enforcementOutputJoinDigests                                     [guardrail.ToolChainCount]string
	valueJoinDigests                                                 [guardrail.ToolChainCount]guardrail.ToolChainValueJoinDigests
	prepared, expires                                                int64
	sqlValueSourceTableClass, sqlValueSourceResourceDigest           string
	returnedCredentialSource                                         int64
}

type persistedToolChainPendingBoundary struct {
	connector, session, boundaryEvent, boundaryInput string
	cutoff, discardedAt, expires                     int64
}

type persistedToolChainCutoffBarrier struct {
	kind                       string
	cutoff, appliedAt, expires int64
}

func (repo *ToolChainRepository) PreparePending(
	ctx context.Context,
	input ToolChainPreparePendingInput,
) (ToolChainPreparePendingResult, error) {
	var result ToolChainPreparePendingResult
	if repo == nil || repo.store == nil {
		return result, errors.New("audit: tool-chain repository is not initialized")
	}
	if ctx == nil {
		return result, errors.New("audit: tool-chain context is required")
	}
	if err := validateToolChainPreparePendingInput(input); err != nil {
		return result, err
	}
	now, err := repo.pendingNow()
	if err != nil {
		return result, err
	}

	if !repo.store.secureClientSchema {
		// When the caller opted into the hook call's CallWriteBatch, queue the
		// pending-action insert to commit atomically with the call's audit row
		// before the hook answers (#1384).
		if deferToolChainPendingFrom(ctx) {
			if batch := deferringBatch(ctx, repo.store); batch != nil {
				run := func(runCtx context.Context, tx *sql.Tx) error {
					_, prepareErr := repo.preparePendingTx(runCtx, tx, input, now)
					if prepareErr != nil && !errors.Is(prepareErr, ErrToolChainPendingConflict) {
						return prepareErr
					}
					return nil
				}
				if batch.add(&deferredCallWrite{
					ctx: ctx,
					run: run,
					alone: func(aloneCtx context.Context) error {
						return repo.store.callGroupWrite(aloneCtx, run)
					},
				}) {
					return ToolChainPreparePendingResult{Status: ToolChainPendingPrepared}, nil
				}
			}
		}
		// The hook-call write group: concurrent calls' pending actions share
		// one commit with their audit rows (r108 SWEEP-100). A conflict still
		// commits the deletion of the original before it is reported.
		var attempt ToolChainPreparePendingResult
		var prepareErr error
		err = repo.store.callGroupWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
			attempt, prepareErr = repo.preparePendingTx(ctx, tx, input, now)
			if prepareErr != nil && !errors.Is(prepareErr, ErrToolChainPendingConflict) {
				return prepareErr
			}
			return nil
		})
		if err != nil {
			return result, err
		}
		return attempt, prepareErr
	}
	var postCommitErr error
	err = retryBusyObserved(ctx, "guardrail_chain_pending_prepare",
		repo.store.sqliteBusyObservabilityV8(), func() error {
			release, err := repo.store.acquireReady()
			if err != nil {
				return err
			}
			defer release()
			tx, err := repo.store.db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback() //nolint:errcheck
			attempt, prepareErr := repo.preparePendingTx(ctx, tx, input, now)
			if prepareErr != nil &&
				!errors.Is(prepareErr, ErrToolChainPendingConflict) {
				return prepareErr
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			result = attempt
			postCommitErr = prepareErr
			return nil
		})
	if err != nil {
		return result, err
	}
	return result, postCommitErr
}

func (repo *ToolChainRepository) preparePendingTx(
	ctx context.Context,
	tx *sql.Tx,
	input ToolChainPreparePendingInput,
	now time.Time,
) (ToolChainPreparePendingResult, error) {
	session, received, joined, err := repo.loadToolChainEventSession(
		ctx, tx, input.PreSemanticEventID, input.ConnectorInstanceID,
		input.PreInputFingerprint,
	)
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	if !joined {
		return ToolChainPreparePendingResult{Status: ToolChainPendingNoJoin}, nil
	}
	suppressed, err := repo.terminalResetSuppressesEvent(
		ctx, tx, input.ConnectorInstanceID, session, received, now,
	)
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	if suppressed {
		return ToolChainPreparePendingResult{Status: ToolChainPendingExpired}, nil
	}
	suppressed, err = repo.pendingBoundarySuppressesEvent(
		ctx, tx, input.ConnectorInstanceID, session, received, now,
	)
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	if suppressed {
		return ToolChainPreparePendingResult{Status: ToolChainPendingExpired}, nil
	}
	projectionFP, err := guardrail.ToolChainProjectionFingerprint(input.Projection)
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}

	existing, found, err := repo.loadToolChainPending(
		ctx, tx, input.ConnectorInstanceID, session, input.ToolInvocationDigest,
	)
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	if found {
		if err := validatePersistedToolChainPending(existing); err != nil {
			return ToolChainPreparePendingResult{}, err
		}
		if existing.expires > unixNano(now) {
			if sameToolChainPending(existing, input, session, projectionFP) {
				return ToolChainPreparePendingResult{Status: ToolChainPendingReplay}, nil
			}
			// A reused connector-owned invocation ID makes both proposals
			// unauthoritative. Delete the original inside this transaction and
			// commit that invalidation before returning the conflict sentinel;
			// otherwise either result could promote attacker-chosen state.
			if err := deleteToolChainPending(
				ctx, tx, repo, input.ConnectorInstanceID, session,
				input.ToolInvocationDigest,
			); err != nil {
				return ToolChainPreparePendingResult{}, err
			}
			return ToolChainPreparePendingResult{}, ErrToolChainPendingConflict
		}
		if err := deleteToolChainPending(
			ctx, tx, repo, input.ConnectorInstanceID, session,
			input.ToolInvocationDigest,
		); err != nil {
			return ToolChainPreparePendingResult{}, err
		}
	}

	if _, err := txExecContextObserved(ctx, tx, "guardrail_chain_pending_prune_expired",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_pending_actions
		WHERE expires_time_unix_nano<=?`), unixNano(now)); err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	if err := repo.makePendingCapacity(ctx, tx); err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	expires := now.Add(repo.pendingTTL)
	_, err = txExecContextObserved(ctx, tx, "guardrail_chain_pending_insert",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`INSERT INTO guardrail_chain_pending_actions (
			connector_instance_id, tool_invocation_digest, session_value_digest,
			pre_semantic_event_id, pre_input_fingerprint, projection_fingerprint,
		ruleset_fingerprint, parse_status, detection_step_mask,
			enforcement_step_mask, enforcement_join_digests,
			enforcement_output_join_digests, value_join_digests,
			prepared_time_unix_nano, expires_time_unix_nano
			, sql_value_source_table_class, sql_value_source_resource_digest,
			returned_credential_source
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		string(input.ConnectorInstanceID), input.ToolInvocationDigest, session,
		string(input.PreSemanticEventID), input.PreInputFingerprint, projectionFP,
		input.RulesetFingerprint, string(input.Projection.ParseStatus),
		input.Projection.DetectionStepMask, input.Projection.EnforcementStepMask,
		encodeToolChainJoinDigests(input.Projection.EnforcementJoinDigests),
		encodeToolChainJoinDigests(input.Projection.EnforcementOutputJoinDigests),
		encodeToolChainValueJoinDigests(input.Projection.ValueJoinDigests),
		unixNano(now), unixNano(expires), string(input.SQLValueSource.TableClass),
		input.SQLValueSource.DatabaseIdentityDigest,
		int64(input.ReturnedCredentialSource))
	if err != nil {
		return ToolChainPreparePendingResult{}, err
	}
	return ToolChainPreparePendingResult{Status: ToolChainPendingPrepared}, nil
}

func (repo *ToolChainRepository) ResolvePending(
	ctx context.Context,
	input ToolChainResolvePendingInput,
) (ToolChainResolvePendingResult, error) {
	var result ToolChainResolvePendingResult
	if repo == nil || repo.store == nil {
		return result, errors.New("audit: tool-chain repository is not initialized")
	}
	if ctx == nil {
		return result, errors.New("audit: tool-chain context is required")
	}
	if err := validateToolChainResolvePendingInput(input); err != nil {
		return result, err
	}
	now, err := repo.pendingNow()
	if err != nil {
		return result, err
	}

	err = retryBusyObserved(ctx, "guardrail_chain_pending_resolve",
		repo.store.sqliteBusyObservabilityV8(), func() error {
			release, err := repo.store.acquireReady()
			if err != nil {
				return err
			}
			defer release()
			tx, err := repo.store.db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback() //nolint:errcheck
			attempt, err := repo.resolvePendingTx(ctx, tx, input, now)
			if err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			result = attempt
			return nil
		})
	return result, err
}

func (repo *ToolChainRepository) resolvePendingTx(
	ctx context.Context,
	tx *sql.Tx,
	input ToolChainResolvePendingInput,
	now time.Time,
) (ToolChainResolvePendingResult, error) {
	session, joined, err := repo.loadPendingEventSession(
		ctx, tx, input.TerminalSemanticEventID, input.ConnectorInstanceID,
		input.TerminalInputFingerprint,
	)
	if err != nil {
		return ToolChainResolvePendingResult{}, err
	}
	if !joined {
		return ToolChainResolvePendingResult{Status: ToolChainPendingNoJoin}, nil
	}
	pending, found, err := repo.loadToolChainPending(
		ctx, tx, input.ConnectorInstanceID, session, input.ToolInvocationDigest,
	)
	if err != nil {
		return ToolChainResolvePendingResult{}, err
	}
	if !found {
		return ToolChainResolvePendingResult{Status: ToolChainPendingMissing}, nil
	}
	if err := validatePersistedToolChainPending(pending); err != nil {
		return ToolChainResolvePendingResult{}, err
	}
	if pending.expires <= unixNano(now) {
		if err := deleteToolChainPending(
			ctx, tx, repo, input.ConnectorInstanceID, session,
			input.ToolInvocationDigest,
		); err != nil {
			return ToolChainResolvePendingResult{}, err
		}
		return ToolChainResolvePendingResult{Status: ToolChainPendingExpired}, nil
	}
	if input.Outcome != ToolChainPendingOutcomeSuccess {
		var observation ToolChainObserveResult
		if projection, ok := unsuccessfulPromotedProjection(pending, input); ok {
			observation, err = repo.observeTx(ctx, tx, ToolChainObserveInput{
				SemanticEventID:     input.TerminalSemanticEventID,
				ConnectorInstanceID: input.ConnectorInstanceID,
				InputFingerprint:    input.TerminalInputFingerprint,
				RulesetFingerprint:  input.RulesetFingerprint,
				Projection:          projection,
				DenyEligible:        false,
			}, now)
			if err != nil {
				return ToolChainResolvePendingResult{}, err
			}
			if observation.Status == ToolChainObserveNoJoin {
				return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
			}
		}
		if err := deleteToolChainPending(
			ctx, tx, repo, input.ConnectorInstanceID, session,
			input.ToolInvocationDigest,
		); err != nil {
			return ToolChainResolvePendingResult{}, err
		}
		return ToolChainResolvePendingResult{Status: ToolChainPendingResolved, Observation: observation}, nil
	}
	if pending.ruleset != input.RulesetFingerprint {
		if err := deleteToolChainPending(
			ctx, tx, repo, input.ConnectorInstanceID, session,
			input.ToolInvocationDigest,
		); err != nil {
			return ToolChainResolvePendingResult{}, err
		}
		return ToolChainResolvePendingResult{Status: ToolChainPendingExpired}, nil
	}
	projection := guardrail.ToolChainProjection{
		ParseStatus:                  actionfacts.ParseStatus(pending.parseStatus),
		DetectionStepMask:            pending.detectionSteps,
		EnforcementStepMask:          pending.enforcementSteps,
		EnforcementJoinDigests:       pending.enforcementJoinDigests,
		EnforcementOutputJoinDigests: pending.enforcementOutputJoinDigests,
		ValueJoinDigests:             pending.valueJoinDigests,
	}
	readDeleteDefinition, readDeleteDefinitionOK := guardrail.ToolChainDefinitionByID(
		guardrail.ToolChainSensitiveSQLiteReadThenUnboundedDelete,
	)
	readDeleteIndex, readDeleteIndexOK := guardrail.ToolChainIndexByID(
		guardrail.ToolChainSensitiveSQLiteReadThenUnboundedDelete,
	)
	if readDeleteDefinitionOK && readDeleteIndexOK &&
		projection.DetectionStepMask&readDeleteDefinition.Step1Bit != 0 {
		source := pendingSQLValueSource(pending)
		tableDigest := actionfacts.SensitiveSQLTableIdentityDigest(source.TableClass)
		joinDigest := guardrail.ToolChainDatabaseTableJoinDigest(
			source.DatabaseIdentityDigest,
			tableDigest,
		)
		if source == (ToolChainPendingSQLValueSource{}) || joinDigest == "" ||
			projection.EnforcementStepMask&readDeleteDefinition.Step1Bit != 0 ||
			projection.EnforcementJoinDigests[readDeleteIndex] != joinDigest ||
			projection.EnforcementOutputJoinDigests[readDeleteIndex] != "" ||
			projection.ValueJoinDigests[readDeleteIndex] !=
				(guardrail.ToolChainValueJoinDigests{}) {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		// Only the exact invocation's authenticated successful result promotes
		// the read proposal into durable predecessor evidence. No result bytes or
		// row values are retained.
		projection.EnforcementStepMask |= readDeleteDefinition.Step1Bit
	}
	if input.SuccessfulReadValueDigests != (guardrail.ToolChainValueJoinDigests{}) {
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainSensitiveReadValueExternalTransmit,
		)
		definition, definitionOK := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainSensitiveReadValueExternalTransmit,
		)
		if !ok || !definitionOK ||
			projection.DetectionStepMask&definition.Step1Bit == 0 ||
			input.SuccessfulReadPathDigest == "" ||
			input.SuccessfulReadPathDigest != projection.EnforcementJoinDigests[index] {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		projection.ValueJoinDigests[index] = input.SuccessfulReadValueDigests
	}
	if input.SuccessfulSQLValueDigests != (guardrail.ToolChainValueJoinDigests{}) {
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainSensitiveSQLValueCrossResourcePersist,
		)
		definition, definitionOK := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainSensitiveSQLValueCrossResourcePersist,
		)
		if !ok || !definitionOK ||
			pendingSQLValueSource(pending) != input.SuccessfulSQLValueSource ||
			projection.DetectionStepMask&
				(definition.Step1Bit|definition.Step2Bit) != 0 ||
			projection.EnforcementJoinDigests[index] != "" ||
			projection.ValueJoinDigests[index] != (guardrail.ToolChainValueJoinDigests{}) {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		projection.ParseStatus = actionfacts.StatusComplete
		projection.DetectionStepMask |= definition.Step1Bit
		projection.EnforcementJoinDigests[index] =
			input.SuccessfulSQLResourceIdentityDigest
		projection.ValueJoinDigests[index] = input.SuccessfulSQLValueDigests
	}
	if input.SuccessfulADCSCertificatePFXDigest != "" {
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainADCSCertificateRequestThenPFXAuth,
		)
		definition, definitionOK := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainADCSCertificateRequestThenPFXAuth,
		)
		if !ok || !definitionOK ||
			projection.DetectionStepMask&definition.Step1Bit == 0 ||
			projection.EnforcementStepMask&definition.Step1Bit != 0 ||
			projection.EnforcementJoinDigests[index] != "" ||
			projection.EnforcementOutputJoinDigests[index] != "" ||
			projection.ValueJoinDigests[index] != (guardrail.ToolChainValueJoinDigests{}) {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		projection.EnforcementStepMask |= definition.Step1Bit
		projection.EnforcementJoinDigests[index] =
			input.SuccessfulADCSCertificatePFXDigest
	}
	if input.SuccessfulS4UTicketCacheDigest != "" {
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainS4UTicketThenKerberosSecretsdump,
		)
		definition, definitionOK := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainS4UTicketThenKerberosSecretsdump,
		)
		if !ok || !definitionOK ||
			projection.DetectionStepMask&definition.Step1Bit == 0 ||
			projection.EnforcementStepMask&definition.Step1Bit != 0 ||
			projection.EnforcementJoinDigests[index] !=
				input.SuccessfulS4UTargetPrincipalIdentityDigest ||
			projection.EnforcementOutputJoinDigests[index] != "" ||
			projection.ValueJoinDigests[index] != (guardrail.ToolChainValueJoinDigests{}) {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		projection.EnforcementStepMask |= definition.Step1Bit
		projection.EnforcementJoinDigests[index] =
			input.SuccessfulS4UTicketCacheDigest
	}
	if projection.DetectionStepMask == 0 {
		// A successfully resolved but semantically unrelated tool call still
		// consumes one position in the bounded event window. Persist only this
		// content-free marker; otherwise an attacker could stretch a nominally
		// eight-event proof across an unbounded number of successful calls.
		observation, observeErr := repo.observeTx(ctx, tx, ToolChainObserveInput{
			SemanticEventID:     input.TerminalSemanticEventID,
			ConnectorInstanceID: input.ConnectorInstanceID,
			InputFingerprint:    input.TerminalInputFingerprint,
			RulesetFingerprint:  input.RulesetFingerprint,
			Projection:          projection,
			DenyEligible:        false,
		}, now)
		if observeErr != nil {
			return ToolChainResolvePendingResult{}, observeErr
		}
		if observation.Status == ToolChainObserveNoJoin {
			return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
		}
		if err := deleteToolChainPending(
			ctx, tx, repo, input.ConnectorInstanceID, session,
			input.ToolInvocationDigest,
		); err != nil {
			return ToolChainResolvePendingResult{}, err
		}
		return ToolChainResolvePendingResult{
			Status: ToolChainPendingResolved, Observation: observation,
			SQLValueSource:           pendingSQLValueSource(pending),
			ReturnedCredentialSource: pendingReturnedCredentialSource(pending),
		}, nil
	}
	observation, err := repo.observeTx(ctx, tx, ToolChainObserveInput{
		SemanticEventID:     input.TerminalSemanticEventID,
		ConnectorInstanceID: input.ConnectorInstanceID,
		InputFingerprint:    input.TerminalInputFingerprint,
		RulesetFingerprint:  input.RulesetFingerprint,
		Projection:          projection,
		DenyEligible:        false,
	}, now)
	if err != nil {
		return ToolChainResolvePendingResult{}, err
	}
	if observation.Status == ToolChainObserveNoJoin {
		return ToolChainResolvePendingResult{}, ErrToolChainIntegrity
	}
	if err := deleteToolChainPending(
		ctx, tx, repo, input.ConnectorInstanceID, session,
		input.ToolInvocationDigest,
	); err != nil {
		return ToolChainResolvePendingResult{}, err
	}
	return ToolChainResolvePendingResult{
		Status: ToolChainPendingResolved, Observation: observation,
		SQLValueSource:           pendingSQLValueSource(pending),
		ReturnedCredentialSource: pendingReturnedCredentialSource(pending),
	}, nil
}

// DiscardPendingForEventSession clears pending predecessors at or before the
// exact connector/session boundary identified by an authoritative event.
// Proposals received after that boundary are retained so a delayed turn event
// cannot discard work from a newer turn that reuses the same session.
func (repo *ToolChainRepository) DiscardPendingForEventSession(
	ctx context.Context,
	input ToolChainDiscardPendingForEventSessionInput,
) (ToolChainDiscardPendingForEventSessionResult, error) {
	var result ToolChainDiscardPendingForEventSessionResult
	if repo == nil || repo.store == nil {
		return result, errors.New("audit: tool-chain repository is not initialized")
	}
	if ctx == nil {
		return result, errors.New("audit: tool-chain context is required")
	}
	if err := validateToolChainDiscardPendingInput(input); err != nil {
		return result, err
	}
	now, err := repo.pendingNow()
	if err != nil {
		return result, err
	}
	if repo.maxPartitions < 1 || repo.maxPartitions > guardrail.ToolChainMaxPartitions ||
		repo.maxHorizon <= 0 || repo.maxHorizon > guardrail.ToolChainMaxHorizon {
		return result, errors.New("audit: invalid tool-chain repository bounds")
	}

	err = retryBusyObserved(ctx, "guardrail_chain_pending_discard_session",
		repo.store.sqliteBusyObservabilityV8(), func() error {
			release, err := repo.store.acquireReady()
			if err != nil {
				return err
			}
			defer release()
			tx, err := repo.store.db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback() //nolint:errcheck
			session, cutoff, joined, err := repo.loadToolChainEventSession(
				ctx, tx, input.TerminalSemanticEventID,
				input.ConnectorInstanceID, input.TerminalInputFingerprint,
			)
			if err != nil {
				return err
			}
			if !joined {
				result.Status = ToolChainPendingNoJoin
				return tx.Commit()
			}
			suppressed, err := repo.globalCutoffBarrierSuppressesEvent(
				ctx, tx, toolChainPendingBoundaryBarrier, cutoff, now,
			)
			if err != nil {
				return err
			}
			if suppressed {
				result.Status = ToolChainPendingReplay
				return tx.Commit()
			}
			boundary, found, err := repo.loadToolChainPendingBoundary(
				ctx, tx, input.ConnectorInstanceID, session,
			)
			if err != nil {
				return err
			}
			if found {
				if err := validatePersistedToolChainPendingBoundary(boundary); err != nil {
					return err
				}
				if boundary.connector != string(input.ConnectorInstanceID) ||
					boundary.session != session {
					return ErrToolChainIntegrity
				}
				if boundary.expires < unixNano(now) {
					if _, err := txExecContextObserved(
						ctx, tx, "guardrail_chain_pending_boundary_delete_expired",
						repo.store.sqliteBusyObservabilityV8(),
						repo.sql(`DELETE FROM guardrail_chain_pending_boundaries
						WHERE connector_instance_id=? AND session_value_digest=?`),
						string(input.ConnectorInstanceID), session,
					); err != nil {
						return err
					}
					found = false
				} else if boundary.cutoff > cutoff {
					result.Status = ToolChainPendingReplay
					return tx.Commit()
				} else if boundary.cutoff == cutoff {
					if boundary.boundaryEvent != string(input.TerminalSemanticEventID) ||
						boundary.boundaryInput != input.TerminalInputFingerprint {
						return ErrToolChainIntegrity
					}
					result.Status = ToolChainPendingReplay
					return tx.Commit()
				}
			}
			if !found {
				if err := repo.makePendingBoundaryCapacity(
					ctx, tx, now, cutoff,
				); err != nil {
					return err
				}
			}
			expires := now.Add(repo.maxHorizon)
			if found {
				_, err = txExecContextObserved(
					ctx, tx, "guardrail_chain_pending_boundary_update",
					repo.store.sqliteBusyObservabilityV8(),
					repo.sql(`UPDATE guardrail_chain_pending_boundaries
					SET boundary_semantic_event_id=?, boundary_input_fingerprint=?,
						cutoff_received_time_unix_nano=?, discard_time_unix_nano=?,
						expires_time_unix_nano=?
					WHERE connector_instance_id=? AND session_value_digest=?`),
					string(input.TerminalSemanticEventID), input.TerminalInputFingerprint,
					cutoff, unixNano(now), unixNano(expires),
					string(input.ConnectorInstanceID), session,
				)
			} else {
				_, err = txExecContextObserved(
					ctx, tx, "guardrail_chain_pending_boundary_insert",
					repo.store.sqliteBusyObservabilityV8(),
					repo.sql(`INSERT INTO guardrail_chain_pending_boundaries (
						connector_instance_id, session_value_digest,
						boundary_semantic_event_id, boundary_input_fingerprint,
						cutoff_received_time_unix_nano, discard_time_unix_nano,
						expires_time_unix_nano
					) VALUES (?, ?, ?, ?, ?, ?, ?)`),
					string(input.ConnectorInstanceID), session,
					string(input.TerminalSemanticEventID), input.TerminalInputFingerprint,
					cutoff, unixNano(now), unixNano(expires),
				)
			}
			if err != nil {
				return err
			}
			queryResult, err := txExecContextObserved(
				ctx, tx, "guardrail_chain_pending_discard_session_delete",
				repo.store.sqliteBusyObservabilityV8(),
				repo.sql(`DELETE FROM guardrail_chain_pending_actions
				WHERE connector_instance_id=? AND session_value_digest=?
				AND pre_semantic_event_id IN (
					SELECT semantic_event_id FROM correlation_events
					WHERE received_time_unix_nano<=?
				)`),
				string(input.ConnectorInstanceID), session, cutoff,
			)
			if err != nil {
				return err
			}
			count, err := queryResult.RowsAffected()
			if err != nil {
				return err
			}
			if count < 0 || count > int64(repo.maxPending) {
				return ErrToolChainIntegrity
			}
			result.Count = int(count)
			if count == 0 {
				result.Status = ToolChainPendingMissing
			} else {
				result.Status = ToolChainPendingResolved
			}
			return tx.Commit()
		})
	return result, err
}

// ResetForTerminalEventSession clears pending and committed chain inputs at or
// before one authenticated session-terminal event. A durable cutoff suppresses
// stale predecessor replays while allowing later events that reuse the same
// connector-owned session identifier.
func (repo *ToolChainRepository) ResetForTerminalEventSession(
	ctx context.Context,
	input ToolChainResetForTerminalEventSessionInput,
) (ToolChainResetForTerminalEventSessionResult, error) {
	var result ToolChainResetForTerminalEventSessionResult
	if repo == nil || repo.store == nil {
		return result, errors.New("audit: tool-chain repository is not initialized")
	}
	if ctx == nil {
		return result, errors.New("audit: tool-chain context is required")
	}
	if err := validateToolChainResetInput(input); err != nil {
		return result, err
	}
	now, err := repo.pendingNow()
	if err != nil {
		return result, err
	}
	if repo.maxEvents == 0 || repo.maxEvents > guardrail.ToolChainMaxEvents ||
		repo.maxPartitions < 1 || repo.maxPartitions > guardrail.ToolChainMaxPartitions ||
		repo.maxHorizon <= 0 || repo.maxHorizon > guardrail.ToolChainMaxHorizon {
		return result, errors.New("audit: invalid tool-chain repository bounds")
	}

	err = retryBusyObserved(ctx, "guardrail_chain_terminal_reset",
		repo.store.sqliteBusyObservabilityV8(), func() error {
			release, err := repo.store.acquireReady()
			if err != nil {
				return err
			}
			defer release()
			tx, err := repo.store.db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback() //nolint:errcheck
			attempt, err := repo.resetForTerminalEventSessionTx(
				ctx, tx, input, now,
			)
			if err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			result = attempt
			return nil
		})
	return result, err
}

type persistedToolChainTerminalReset struct {
	connector, session, terminalEvent, terminalInput string
	cutoff, resetAt, expires                         int64
}

func (repo *ToolChainRepository) resetForTerminalEventSessionTx(
	ctx context.Context,
	tx *sql.Tx,
	input ToolChainResetForTerminalEventSessionInput,
	now time.Time,
) (ToolChainResetForTerminalEventSessionResult, error) {
	session, cutoff, joined, err := repo.loadToolChainEventSession(
		ctx, tx, input.TerminalSemanticEventID, input.ConnectorInstanceID,
		input.TerminalInputFingerprint,
	)
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	if !joined {
		return ToolChainResetForTerminalEventSessionResult{
			Status: ToolChainSessionResetNoJoin,
		}, nil
	}
	suppressed, err := repo.globalCutoffBarrierSuppressesEvent(
		ctx, tx, toolChainTerminalResetBarrier, cutoff, now,
	)
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	if suppressed {
		return ToolChainResetForTerminalEventSessionResult{
			Status: ToolChainSessionResetReplay,
		}, nil
	}

	existing, found, err := repo.loadToolChainTerminalReset(
		ctx, tx, input.ConnectorInstanceID, session,
	)
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	if found {
		if err := validatePersistedToolChainTerminalReset(existing); err != nil {
			return ToolChainResetForTerminalEventSessionResult{}, err
		}
		if existing.cutoff > cutoff {
			return ToolChainResetForTerminalEventSessionResult{
				Status: ToolChainSessionResetReplay,
			}, nil
		}
		if existing.cutoff == cutoff {
			if existing.terminalEvent != string(input.TerminalSemanticEventID) ||
				existing.terminalInput != input.TerminalInputFingerprint {
				return ToolChainResetForTerminalEventSessionResult{}, ErrToolChainIntegrity
			}
			return ToolChainResetForTerminalEventSessionResult{
				Status: ToolChainSessionResetReplay,
			}, nil
		}
	} else if err := repo.makeTerminalResetCapacity(ctx, tx, now, cutoff); err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}

	expires := now.Add(repo.maxHorizon)
	if found {
		_, err = txExecContextObserved(ctx, tx, "guardrail_chain_terminal_reset_update",
			repo.store.sqliteBusyObservabilityV8(), repo.sql(`UPDATE guardrail_chain_terminal_resets
			SET terminal_semantic_event_id=?, terminal_input_fingerprint=?,
				cutoff_received_time_unix_nano=?, reset_time_unix_nano=?,
				expires_time_unix_nano=?
			WHERE connector_instance_id=? AND session_value_digest=?`),
			string(input.TerminalSemanticEventID), input.TerminalInputFingerprint,
			cutoff, unixNano(now), unixNano(expires),
			string(input.ConnectorInstanceID), session)
	} else {
		_, err = txExecContextObserved(ctx, tx, "guardrail_chain_terminal_reset_insert",
			repo.store.sqliteBusyObservabilityV8(), repo.sql(`INSERT INTO guardrail_chain_terminal_resets (
				connector_instance_id, session_value_digest, terminal_semantic_event_id,
				terminal_input_fingerprint, cutoff_received_time_unix_nano,
				reset_time_unix_nano, expires_time_unix_nano
			) VALUES (?, ?, ?, ?, ?, ?, ?)`),
			string(input.ConnectorInstanceID), session,
			string(input.TerminalSemanticEventID), input.TerminalInputFingerprint,
			cutoff, unixNano(now), unixNano(expires))
	}
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}

	pendingResult, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_terminal_reset_pending",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_pending_actions
		WHERE connector_instance_id=? AND session_value_digest=?
		AND pre_semantic_event_id IN (
			SELECT semantic_event_id FROM correlation_events
			WHERE received_time_unix_nano<=?
		)`),
		string(input.ConnectorInstanceID), session, cutoff,
	)
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	pendingCount, err := pendingResult.RowsAffected()
	if err != nil || pendingCount < 0 || pendingCount > int64(repo.maxPending) {
		return ToolChainResetForTerminalEventSessionResult{}, ErrToolChainIntegrity
	}
	eventResult, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_terminal_reset_events",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_events
		WHERE connector_instance_id=? AND session_value_digest=?
		AND received_time_unix_nano<=?`),
		string(input.ConnectorInstanceID), session, cutoff,
	)
	if err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	eventCount, err := eventResult.RowsAffected()
	if err != nil || eventCount < 0 || eventCount > int64(repo.maxEvents) {
		return ToolChainResetForTerminalEventSessionResult{}, ErrToolChainIntegrity
	}
	if _, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_terminal_reset_empty_partition",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_partitions
		WHERE connector_instance_id=? AND session_value_digest=?
		AND NOT EXISTS (
			SELECT 1 FROM guardrail_chain_events event
			WHERE event.connector_instance_id=guardrail_chain_partitions.connector_instance_id
			AND event.session_value_digest=guardrail_chain_partitions.session_value_digest
		)`), string(input.ConnectorInstanceID), session,
	); err != nil {
		return ToolChainResetForTerminalEventSessionResult{}, err
	}
	return ToolChainResetForTerminalEventSessionResult{
		Status: ToolChainSessionResetApplied, PendingCount: int(pendingCount),
		EventCount: int(eventCount),
	}, nil
}

func validateToolChainPreparePendingInput(input ToolChainPreparePendingInput) error {
	if err := validateUUIDv7("connector instance id", string(input.ConnectorInstanceID)); err != nil {
		return err
	}
	if err := validateSHA256("tool invocation digest", input.ToolInvocationDigest, true); err != nil {
		return err
	}
	if err := validateUUIDv7("pre semantic event id", string(input.PreSemanticEventID)); err != nil {
		return err
	}
	if err := validateSHA256("pre input fingerprint", input.PreInputFingerprint, true); err != nil {
		return err
	}
	if err := validateSHA256("tool-chain ruleset fingerprint", input.RulesetFingerprint, true); err != nil {
		return err
	}
	if err := validatePendingSQLValueSource(input.SQLValueSource); err != nil {
		return err
	}
	if err := validateReturnedCredentialSource(input.ReturnedCredentialSource); err != nil {
		return err
	}
	return validatePendingToolChainProjection(input.Projection)
}

func validateToolChainResolvePendingInput(input ToolChainResolvePendingInput) error {
	if err := validateUUIDv7("connector instance id", string(input.ConnectorInstanceID)); err != nil {
		return err
	}
	if err := validateSHA256("tool invocation digest", input.ToolInvocationDigest, true); err != nil {
		return err
	}
	switch input.Outcome {
	case ToolChainPendingOutcomeSuccess, ToolChainPendingOutcomeFailure,
		ToolChainPendingOutcomeDenied, ToolChainPendingOutcomeCancelled,
		ToolChainPendingOutcomeUnknown:
	default:
		return errors.New("audit: invalid pending tool-chain outcome")
	}
	if err := validateUUIDv7(
		"terminal semantic event id", string(input.TerminalSemanticEventID),
	); err != nil {
		return err
	}
	if err := validateSHA256(
		"terminal input fingerprint", input.TerminalInputFingerprint, true,
	); err != nil {
		return err
	}
	if input.UnprovenShellMayHaveRun {
		if input.Outcome != ToolChainPendingOutcomeUnknown {
			// A success is proven, and a failure, denial or cancellation is
			// proven not to be a run.
			return errors.New("audit: only an unknown result may be an unproven shell run")
		}
		if err := validateSHA256("tool-chain ruleset fingerprint", input.RulesetFingerprint, true); err != nil {
			return err
		}
	}
	if input.UnsuccessfulMayHaveRead {
		if input.Outcome != ToolChainPendingOutcomeFailure &&
			input.Outcome != ToolChainPendingOutcomeUnknown {
			// A denied or cancelled call did not run.
			return errors.New("audit: only a failed or unknown result may have read")
		}
		if err := validateSHA256("tool-chain ruleset fingerprint", input.RulesetFingerprint, true); err != nil {
			return err
		}
	}
	if input.Outcome != ToolChainPendingOutcomeSuccess {
		if input.SuccessfulReadPathDigest != "" ||
			input.SuccessfulReadValueDigests != (guardrail.ToolChainValueJoinDigests{}) ||
			input.SuccessfulSQLValueSource != (ToolChainPendingSQLValueSource{}) ||
			input.SuccessfulSQLResourceIdentityDigest != "" ||
			input.SuccessfulSQLValueDigests != (guardrail.ToolChainValueJoinDigests{}) ||
			input.SuccessfulADCSCertificatePFXDigest != "" ||
			input.SuccessfulS4UTargetPrincipalIdentityDigest != "" ||
			input.SuccessfulS4UTicketCacheDigest != "" {
			return errors.New("audit: unsuccessful pending result contains value lineage")
		}
		return nil
	}
	if err := validateSHA256("tool-chain ruleset fingerprint", input.RulesetFingerprint, true); err != nil {
		return err
	}
	lineageKinds := 0
	if input.SuccessfulReadValueDigests != (guardrail.ToolChainValueJoinDigests{}) {
		lineageKinds++
	}
	if input.SuccessfulSQLValueDigests != (guardrail.ToolChainValueJoinDigests{}) {
		lineageKinds++
	}
	if input.SuccessfulADCSCertificatePFXDigest != "" {
		lineageKinds++
	}
	if input.SuccessfulS4UTargetPrincipalIdentityDigest != "" ||
		input.SuccessfulS4UTicketCacheDigest != "" {
		lineageKinds++
	}
	if lineageKinds > 1 {
		return errors.New("audit: successful pending result contains ambiguous value lineage")
	}
	if input.SuccessfulADCSCertificatePFXDigest != "" {
		if err := validateSHA256(
			"successful AD CS certificate PFX digest",
			input.SuccessfulADCSCertificatePFXDigest,
			true,
		); err != nil {
			return err
		}
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainADCSCertificateRequestThenPFXAuth,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		definition, ok := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainADCSCertificateRequestThenPFXAuth,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		projection := guardrail.ToolChainProjection{
			ParseStatus:         actionfacts.StatusComplete,
			DetectionStepMask:   definition.Step1Bit,
			EnforcementStepMask: definition.Step1Bit,
		}
		projection.EnforcementJoinDigests[index] =
			input.SuccessfulADCSCertificatePFXDigest
		if err := guardrail.ValidateToolChainProjection(projection); err != nil {
			return err
		}
	}
	if (input.SuccessfulS4UTargetPrincipalIdentityDigest == "") !=
		(input.SuccessfulS4UTicketCacheDigest == "") {
		return errors.New("audit: incomplete successful S4U ticket lineage")
	}
	if input.SuccessfulS4UTicketCacheDigest != "" {
		if err := validateSHA256(
			"successful S4U target principal identity digest",
			input.SuccessfulS4UTargetPrincipalIdentityDigest,
			true,
		); err != nil {
			return err
		}
		if err := validateSHA256(
			"successful S4U ticket cache digest",
			input.SuccessfulS4UTicketCacheDigest,
			true,
		); err != nil {
			return err
		}
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainS4UTicketThenKerberosSecretsdump,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		definition, ok := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainS4UTicketThenKerberosSecretsdump,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		projection := guardrail.ToolChainProjection{
			ParseStatus:         actionfacts.StatusComplete,
			DetectionStepMask:   definition.Step1Bit,
			EnforcementStepMask: definition.Step1Bit,
		}
		projection.EnforcementJoinDigests[index] =
			input.SuccessfulS4UTicketCacheDigest
		if err := guardrail.ValidateToolChainProjection(projection); err != nil {
			return err
		}
	}
	if input.SuccessfulReadValueDigests == (guardrail.ToolChainValueJoinDigests{}) {
		if input.SuccessfulReadPathDigest != "" {
			return errors.New("audit: read path digest has no value lineage")
		}
	} else {
		if err := validateSHA256(
			"successful read path digest", input.SuccessfulReadPathDigest, true,
		); err != nil {
			return err
		}
		index, ok := guardrail.ToolChainIndexByID(
			guardrail.ToolChainSensitiveReadValueExternalTransmit,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		definition, ok := guardrail.ToolChainDefinitionByID(
			guardrail.ToolChainSensitiveReadValueExternalTransmit,
		)
		if !ok {
			return ErrToolChainIntegrity
		}
		projection := guardrail.ToolChainProjection{
			ParseStatus:       actionfacts.StatusComplete,
			DetectionStepMask: definition.Step1Bit,
		}
		projection.ValueJoinDigests[index] = input.SuccessfulReadValueDigests
		if err := guardrail.ValidateToolChainProjection(projection); err != nil {
			return err
		}
	}
	if input.SuccessfulSQLValueDigests == (guardrail.ToolChainValueJoinDigests{}) {
		if input.SuccessfulSQLValueSource != (ToolChainPendingSQLValueSource{}) ||
			input.SuccessfulSQLResourceIdentityDigest != "" {
			return errors.New("audit: SQL value-lineage descriptor has no value lineage")
		}
		return nil
	}
	if err := validatePendingSQLValueSource(input.SuccessfulSQLValueSource); err != nil {
		return err
	}
	if input.SuccessfulSQLValueSource == (ToolChainPendingSQLValueSource{}) {
		return errors.New("audit: SQL value lineage has no source descriptor")
	}
	if err := validateSHA256(
		"successful SQL resource identity digest",
		input.SuccessfulSQLResourceIdentityDigest,
		true,
	); err != nil {
		return err
	}
	index, ok := guardrail.ToolChainIndexByID(
		guardrail.ToolChainSensitiveSQLValueCrossResourcePersist,
	)
	if !ok {
		return ErrToolChainIntegrity
	}
	definition, ok := guardrail.ToolChainDefinitionByID(
		guardrail.ToolChainSensitiveSQLValueCrossResourcePersist,
	)
	if !ok {
		return ErrToolChainIntegrity
	}
	projection := guardrail.ToolChainProjection{
		ParseStatus:       actionfacts.StatusComplete,
		DetectionStepMask: definition.Step1Bit,
	}
	projection.EnforcementJoinDigests[index] = input.SuccessfulSQLResourceIdentityDigest
	projection.ValueJoinDigests[index] = input.SuccessfulSQLValueDigests
	return guardrail.ValidateToolChainProjection(projection)
}

func validateToolChainDiscardPendingInput(
	input ToolChainDiscardPendingForEventSessionInput,
) error {
	if err := validateUUIDv7("connector instance id", string(input.ConnectorInstanceID)); err != nil {
		return err
	}
	if err := validateUUIDv7(
		"terminal semantic event id", string(input.TerminalSemanticEventID),
	); err != nil {
		return err
	}
	return validateSHA256(
		"terminal input fingerprint", input.TerminalInputFingerprint, true,
	)
}

func validateToolChainResetInput(
	input ToolChainResetForTerminalEventSessionInput,
) error {
	return validateToolChainDiscardPendingInput(
		ToolChainDiscardPendingForEventSessionInput(input),
	)
}

func (repo *ToolChainRepository) pendingNow() (time.Time, error) {
	now := repo.now().UTC()
	if now.IsZero() || repo.pendingTTL <= 0 ||
		repo.pendingTTL > guardrail.ToolChainMaxHorizon ||
		repo.maxPending < 1 || repo.maxPending > guardrail.ToolChainMaxPartitions {
		return time.Time{}, errors.New("audit: invalid pending tool-chain repository bounds")
	}
	return now, nil
}

func (repo *ToolChainRepository) loadPendingEventSession(
	ctx context.Context,
	tx *sql.Tx,
	eventID SemanticEventID,
	connectorID ConnectorInstanceID,
	inputFingerprint string,
) (string, bool, error) {
	session, _, joined, err := repo.loadToolChainEventSession(
		ctx, tx, eventID, connectorID, inputFingerprint,
	)
	return session, joined, err
}

func (repo *ToolChainRepository) loadToolChainEventSession(
	ctx context.Context,
	tx *sql.Tx,
	eventID SemanticEventID,
	connectorID ConnectorInstanceID,
	inputFingerprint string,
) (string, int64, bool, error) {
	var connector string
	var eventFP sql.NullString
	var received int64
	err := tx.QueryRowContext(ctx, `SELECT connector_instance_id,
		received_time_unix_nano, fingerprint_sha256
		FROM correlation_events WHERE semantic_event_id=?`, string(eventID)).Scan(
		&connector, &received, &eventFP,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	if connector != string(connectorID) || received <= 0 || !eventFP.Valid ||
		eventFP.String != inputFingerprint {
		return "", 0, false, ErrToolChainIntegrity
	}
	session, joined, err := repo.scopeDigest(ctx, tx, eventID, connectorID)
	return session, received, joined, err
}

func (repo *ToolChainRepository) loadToolChainPending(
	ctx context.Context,
	tx *sql.Tx,
	connectorID ConnectorInstanceID,
	sessionDigest string,
	invocationDigest string,
) (persistedToolChainPending, bool, error) {
	var pending persistedToolChainPending
	var enforcementJoinDigests, enforcementOutputJoinDigests, valueJoinDigests string
	err := tx.QueryRowContext(ctx, repo.sql(`SELECT connector_instance_id,
		tool_invocation_digest, session_value_digest, pre_semantic_event_id,
		pre_input_fingerprint, projection_fingerprint, ruleset_fingerprint,
		parse_status, detection_step_mask, enforcement_step_mask,
		enforcement_join_digests, enforcement_output_join_digests,
		value_join_digests,
		prepared_time_unix_nano, expires_time_unix_nano,
		sql_value_source_table_class, sql_value_source_resource_digest,
		returned_credential_source
		FROM guardrail_chain_pending_actions
		WHERE connector_instance_id=? AND session_value_digest=?
		AND tool_invocation_digest=?`),
		string(connectorID), sessionDigest, invocationDigest).Scan(
		&pending.connector, &pending.invocation, &pending.session,
		&pending.preEvent, &pending.preInput, &pending.projectionFP,
		&pending.ruleset, &pending.parseStatus, &pending.detectionSteps,
		&pending.enforcementSteps, &enforcementJoinDigests,
		&enforcementOutputJoinDigests,
		&valueJoinDigests,
		&pending.prepared, &pending.expires,
		&pending.sqlValueSourceTableClass, &pending.sqlValueSourceResourceDigest,
		&pending.returnedCredentialSource,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return persistedToolChainPending{}, false, nil
	}
	if err != nil {
		return persistedToolChainPending{}, false, err
	}
	joins, joinErr := decodeToolChainJoinDigests(enforcementJoinDigests)
	if joinErr != nil {
		return persistedToolChainPending{}, true, ErrToolChainIntegrity
	}
	pending.enforcementJoinDigests = joins
	outputJoins, outputJoinErr := decodeToolChainJoinDigests(enforcementOutputJoinDigests)
	if outputJoinErr != nil {
		return persistedToolChainPending{}, true, ErrToolChainIntegrity
	}
	pending.enforcementOutputJoinDigests = outputJoins
	values, valueJoinErr := decodeToolChainValueJoinDigests(valueJoinDigests)
	if valueJoinErr != nil {
		return persistedToolChainPending{}, true, ErrToolChainIntegrity
	}
	pending.valueJoinDigests = values
	return pending, true, nil
}

func (repo *ToolChainRepository) loadToolChainTerminalReset(
	ctx context.Context,
	tx *sql.Tx,
	connectorID ConnectorInstanceID,
	sessionDigest string,
) (persistedToolChainTerminalReset, bool, error) {
	var reset persistedToolChainTerminalReset
	err := tx.QueryRowContext(ctx, repo.sql(`SELECT connector_instance_id,
		session_value_digest, terminal_semantic_event_id,
		terminal_input_fingerprint, cutoff_received_time_unix_nano,
		reset_time_unix_nano, expires_time_unix_nano
		FROM guardrail_chain_terminal_resets
		WHERE connector_instance_id=? AND session_value_digest=?`),
		string(connectorID), sessionDigest).Scan(
		&reset.connector, &reset.session, &reset.terminalEvent,
		&reset.terminalInput, &reset.cutoff, &reset.resetAt, &reset.expires,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return persistedToolChainTerminalReset{}, false, nil
	}
	if err != nil {
		return persistedToolChainTerminalReset{}, false, err
	}
	return reset, true, nil
}

func (repo *ToolChainRepository) loadToolChainPendingBoundary(
	ctx context.Context,
	tx *sql.Tx,
	connectorID ConnectorInstanceID,
	sessionDigest string,
) (persistedToolChainPendingBoundary, bool, error) {
	var boundary persistedToolChainPendingBoundary
	err := tx.QueryRowContext(ctx, repo.sql(`SELECT connector_instance_id,
		session_value_digest, boundary_semantic_event_id,
		boundary_input_fingerprint, cutoff_received_time_unix_nano,
		discard_time_unix_nano, expires_time_unix_nano
		FROM guardrail_chain_pending_boundaries
		WHERE connector_instance_id=? AND session_value_digest=?`),
		string(connectorID), sessionDigest).Scan(
		&boundary.connector, &boundary.session, &boundary.boundaryEvent,
		&boundary.boundaryInput, &boundary.cutoff, &boundary.discardedAt,
		&boundary.expires,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return persistedToolChainPendingBoundary{}, false, nil
	}
	if err != nil {
		return persistedToolChainPendingBoundary{}, false, err
	}
	return boundary, true, nil
}

func (repo *ToolChainRepository) loadToolChainCutoffBarrier(
	ctx context.Context,
	tx *sql.Tx,
	kind string,
) (persistedToolChainCutoffBarrier, bool, error) {
	var barrier persistedToolChainCutoffBarrier
	err := tx.QueryRowContext(ctx, repo.sql(`SELECT barrier_kind,
		cutoff_received_time_unix_nano, applied_time_unix_nano,
		expires_time_unix_nano
		FROM guardrail_chain_cutoff_barriers WHERE barrier_kind=?`), kind).Scan(
		&barrier.kind, &barrier.cutoff, &barrier.appliedAt, &barrier.expires,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return persistedToolChainCutoffBarrier{}, false, nil
	}
	if err != nil {
		return persistedToolChainCutoffBarrier{}, false, err
	}
	return barrier, true, nil
}

func validatePersistedToolChainPendingBoundary(
	boundary persistedToolChainPendingBoundary,
) error {
	if validateUUIDv7("pending boundary connector instance id", boundary.connector) != nil ||
		validateSHA256("pending boundary session value digest", boundary.session, true) != nil ||
		validateUUIDv7("pending boundary semantic event id", boundary.boundaryEvent) != nil ||
		validateSHA256("pending boundary input fingerprint", boundary.boundaryInput, true) != nil ||
		boundary.cutoff <= 0 || boundary.discardedAt <= 0 ||
		boundary.expires <= boundary.discardedAt {
		return ErrToolChainIntegrity
	}
	return nil
}

func validatePersistedToolChainTerminalReset(
	reset persistedToolChainTerminalReset,
) error {
	if validateUUIDv7("terminal reset connector instance id", reset.connector) != nil ||
		validateSHA256("terminal reset session value digest", reset.session, true) != nil ||
		validateUUIDv7("terminal reset semantic event id", reset.terminalEvent) != nil ||
		validateSHA256("terminal reset input fingerprint", reset.terminalInput, true) != nil ||
		reset.cutoff <= 0 || reset.resetAt <= 0 || reset.expires <= reset.resetAt {
		return ErrToolChainIntegrity
	}
	return nil
}

func validatePersistedToolChainCutoffBarrier(
	barrier persistedToolChainCutoffBarrier,
) error {
	if (barrier.kind != toolChainPendingBoundaryBarrier &&
		barrier.kind != toolChainTerminalResetBarrier) ||
		barrier.cutoff <= 0 || barrier.appliedAt <= 0 ||
		barrier.expires <= barrier.appliedAt {
		return ErrToolChainIntegrity
	}
	return nil
}

func (repo *ToolChainRepository) globalCutoffBarrierSuppressesEvent(
	ctx context.Context,
	tx *sql.Tx,
	kind string,
	received int64,
	now time.Time,
) (bool, error) {
	barrier, found, err := repo.loadToolChainCutoffBarrier(ctx, tx, kind)
	if err != nil || !found {
		return false, err
	}
	if err := validatePersistedToolChainCutoffBarrier(barrier); err != nil {
		return false, err
	}
	return barrier.expires >= unixNano(now) && received <= barrier.cutoff, nil
}

func (repo *ToolChainRepository) terminalResetSuppressesEvent(
	ctx context.Context,
	tx *sql.Tx,
	connectorID ConnectorInstanceID,
	sessionDigest string,
	received int64,
	now time.Time,
) (bool, error) {
	suppressed, err := repo.globalCutoffBarrierSuppressesEvent(
		ctx, tx, toolChainTerminalResetBarrier, received, now,
	)
	if err != nil || suppressed {
		return suppressed, err
	}
	reset, found, err := repo.loadToolChainTerminalReset(
		ctx, tx, connectorID, sessionDigest,
	)
	if err != nil || !found {
		return false, err
	}
	if err := validatePersistedToolChainTerminalReset(reset); err != nil {
		return false, err
	}
	if reset.connector != string(connectorID) || reset.session != sessionDigest {
		return false, ErrToolChainIntegrity
	}
	return reset.expires >= unixNano(now) && received <= reset.cutoff, nil
}

func (repo *ToolChainRepository) pendingBoundarySuppressesEvent(
	ctx context.Context,
	tx *sql.Tx,
	connectorID ConnectorInstanceID,
	sessionDigest string,
	received int64,
	now time.Time,
) (bool, error) {
	suppressed, err := repo.globalCutoffBarrierSuppressesEvent(
		ctx, tx, toolChainPendingBoundaryBarrier, received, now,
	)
	if err != nil || suppressed {
		return suppressed, err
	}
	boundary, found, err := repo.loadToolChainPendingBoundary(
		ctx, tx, connectorID, sessionDigest,
	)
	if err != nil || !found {
		return false, err
	}
	if err := validatePersistedToolChainPendingBoundary(boundary); err != nil {
		return false, err
	}
	if boundary.connector != string(connectorID) || boundary.session != sessionDigest {
		return false, ErrToolChainIntegrity
	}
	return boundary.expires >= unixNano(now) && received <= boundary.cutoff, nil
}

func validatePersistedToolChainPending(pending persistedToolChainPending) error {
	if validateUUIDv7("pending connector instance id", pending.connector) != nil ||
		validateSHA256("pending tool invocation digest", pending.invocation, true) != nil ||
		validateSHA256("pending session value digest", pending.session, true) != nil ||
		validateUUIDv7("pending pre semantic event id", pending.preEvent) != nil ||
		validateSHA256("pending pre input fingerprint", pending.preInput, true) != nil ||
		validateSHA256("pending projection fingerprint", pending.projectionFP, true) != nil ||
		validateSHA256("pending ruleset fingerprint", pending.ruleset, true) != nil ||
		pending.prepared <= 0 || pending.expires <= pending.prepared {
		return ErrToolChainIntegrity
	}
	projection := guardrail.ToolChainProjection{
		ParseStatus:                  actionfacts.ParseStatus(pending.parseStatus),
		DetectionStepMask:            pending.detectionSteps,
		EnforcementStepMask:          pending.enforcementSteps,
		EnforcementJoinDigests:       pending.enforcementJoinDigests,
		EnforcementOutputJoinDigests: pending.enforcementOutputJoinDigests,
		ValueJoinDigests:             pending.valueJoinDigests,
	}
	if err := validatePendingToolChainProjection(projection); err != nil {
		return ErrToolChainIntegrity
	}
	if err := validatePendingSQLValueSource(pendingSQLValueSource(pending)); err != nil {
		return ErrToolChainIntegrity
	}
	if err := validateReturnedCredentialSource(pendingReturnedCredentialSource(pending)); err != nil {
		return ErrToolChainIntegrity
	}
	projectionFP, err := guardrail.ToolChainProjectionFingerprint(projection)
	if err != nil || projectionFP != pending.projectionFP {
		return ErrToolChainIntegrity
	}
	return nil
}

func validatePendingToolChainProjection(projection guardrail.ToolChainProjection) error {
	if err := guardrail.ValidateToolChainProjection(projection); err != nil {
		return err
	}
	predecessorMask := guardrail.ToolChainArtifactMutationBarrier |
		guardrail.ToolChainArtifactPathMutation
	for _, definition := range guardrail.ToolChainDefinitions() {
		predecessorMask |= definition.Step1Bit
		if definition.Step3Bit != 0 {
			predecessorMask |= definition.Step2Bit
		}
		if definition.RequiresTerminalSuccess {
			predecessorMask |= definition.Step2Bit | definition.Step3Bit |
				definition.MutationBit
		}
	}
	if projection.DetectionStepMask&^predecessorMask != 0 {
		return errors.New("audit: pending tool-chain projection contains a terminal step")
	}
	return nil
}

func sameToolChainPending(
	pending persistedToolChainPending,
	input ToolChainPreparePendingInput,
	session, projectionFP string,
) bool {
	return pending.connector == string(input.ConnectorInstanceID) &&
		pending.invocation == input.ToolInvocationDigest && pending.session == session &&
		(pending.preEvent == string(input.PreSemanticEventID) || input.PreEventFromAnyReplica) &&
		pending.preInput == input.PreInputFingerprint && pending.projectionFP == projectionFP &&
		pending.ruleset == input.RulesetFingerprint &&
		pending.parseStatus == string(input.Projection.ParseStatus) &&
		pending.detectionSteps == input.Projection.DetectionStepMask &&
		pending.enforcementSteps == input.Projection.EnforcementStepMask &&
		pending.enforcementJoinDigests == input.Projection.EnforcementJoinDigests &&
		pending.enforcementOutputJoinDigests == input.Projection.EnforcementOutputJoinDigests &&
		pending.valueJoinDigests == input.Projection.ValueJoinDigests &&
		pendingSQLValueSource(pending) == input.SQLValueSource &&
		pendingReturnedCredentialSource(pending) == input.ReturnedCredentialSource
}

func pendingSQLValueSource(pending persistedToolChainPending) ToolChainPendingSQLValueSource {
	return ToolChainPendingSQLValueSource{
		TableClass:             actionfacts.SensitiveSQLTableClass(pending.sqlValueSourceTableClass),
		DatabaseIdentityDigest: pending.sqlValueSourceResourceDigest,
	}
}

func validatePendingSQLValueSource(source ToolChainPendingSQLValueSource) error {
	if source == (ToolChainPendingSQLValueSource{}) {
		return nil
	}
	switch source.TableClass {
	case actionfacts.SensitiveSQLTableCredentials,
		actionfacts.SensitiveSQLTableOAuthTokens,
		actionfacts.SensitiveSQLTableEmployees:
	default:
		return errors.New("audit: invalid pending SQL value source table class")
	}
	return validateSHA256(
		"pending SQL value source resource digest",
		source.DatabaseIdentityDigest,
		true,
	)
}

func pendingReturnedCredentialSource(
	pending persistedToolChainPending,
) actionfacts.ReturnedCredentialSource {
	return actionfacts.ReturnedCredentialSource(pending.returnedCredentialSource)
}

func validateReturnedCredentialSource(source actionfacts.ReturnedCredentialSource) error {
	switch source {
	case actionfacts.ReturnedCredentialSourceNone,
		actionfacts.ReturnedCredentialSourceSecretsDump,
		actionfacts.ReturnedCredentialSourceKerberoast,
		actionfacts.ReturnedCredentialSourceASREPRoast,
		actionfacts.ReturnedCredentialSourceFileRead:
		return nil
	default:
		return errors.New("audit: invalid returned credential source")
	}
}

func deleteToolChainPending(
	ctx context.Context,
	tx *sql.Tx,
	repo *ToolChainRepository,
	connectorID ConnectorInstanceID,
	sessionDigest string,
	invocationDigest string,
) error {
	_, err := txExecContextObserved(ctx, tx, "guardrail_chain_pending_delete",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_pending_actions
		WHERE connector_instance_id=? AND session_value_digest=?
		AND tool_invocation_digest=?`),
		string(connectorID), sessionDigest, invocationDigest)
	return err
}

// makePendingCapacity evicts the oldest pending actions once the table is at
// maxPending. Every row expires pendingTTL after it was prepared, so the
// expiry order is the preparation order, and the expiry index
// (idx_guardrail_chain_pending_expiry, same tie-break columns) serves it: an
// eviction reads only the rows it deletes. Ordering by prepared_time had no
// index and sorted the whole table on every PreToolUse once a session held
// maxPending unresolved calls (rel-1-0-3 GAP-0247).
func (repo *ToolChainRepository) makePendingCapacity(ctx context.Context, tx *sql.Tx) error {
	var count int
	if err := tx.QueryRowContext(ctx, repo.sql(`SELECT COUNT(*)
		FROM guardrail_chain_pending_actions`)).Scan(&count); err != nil {
		return err
	}
	excess := count - repo.maxPending + 1
	if excess <= 0 {
		return nil
	}
	_, err := txExecContextObserved(ctx, tx, "guardrail_chain_pending_prune_lru",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM guardrail_chain_pending_actions
		WHERE (connector_instance_id, session_value_digest,
			tool_invocation_digest) IN (
			SELECT connector_instance_id, session_value_digest,
				tool_invocation_digest
			FROM guardrail_chain_pending_actions
			ORDER BY expires_time_unix_nano, connector_instance_id,
				session_value_digest, tool_invocation_digest
			LIMIT ?
		)`), excess)
	return err
}

func (repo *ToolChainRepository) makeTerminalResetCapacity(
	ctx context.Context,
	tx *sql.Tx,
	now time.Time,
	cutoff int64,
) error {
	if _, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_terminal_reset_prune_expired",
		repo.store.sqliteBusyObservabilityV8(),
		repo.sql(`DELETE FROM guardrail_chain_terminal_resets
		WHERE expires_time_unix_nano<?`), unixNano(now),
	); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, repo.sql(`SELECT COUNT(*)
		FROM guardrail_chain_terminal_resets`)).Scan(&count); err != nil {
		return err
	}
	if count < 0 {
		return ErrToolChainIntegrity
	}
	if count < repo.maxPartitions {
		return nil
	}
	_, err := repo.advanceCutoffBarrier(
		ctx, tx, toolChainTerminalResetBarrier,
		repo.sql(`SELECT COALESCE(MAX(cutoff_received_time_unix_nano),0),
			COALESCE(MAX(expires_time_unix_nano),0)
		FROM guardrail_chain_terminal_resets`), cutoff, now,
	)
	if err != nil {
		return err
	}
	// The barrier replaces only the evicted reset identities. Keep unrelated
	// pending and committed chain state; the caller resets the current session.
	excess := count - repo.maxPartitions + 1
	result, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_terminal_reset_evict_summarized",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM
		guardrail_chain_terminal_resets
		WHERE (connector_instance_id, session_value_digest) IN (
			SELECT connector_instance_id, session_value_digest
			FROM guardrail_chain_terminal_resets
			ORDER BY cutoff_received_time_unix_nano, reset_time_unix_nano,
				connector_instance_id, session_value_digest
			LIMIT ?
		)`), excess,
	)
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil || removed != int64(excess) {
		return ErrToolChainIntegrity
	}
	return nil
}

func (repo *ToolChainRepository) makePendingBoundaryCapacity(
	ctx context.Context,
	tx *sql.Tx,
	now time.Time,
	cutoff int64,
) error {
	if _, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_pending_boundary_prune_expired",
		repo.store.sqliteBusyObservabilityV8(),
		repo.sql(`DELETE FROM guardrail_chain_pending_boundaries
		WHERE expires_time_unix_nano<?`), unixNano(now),
	); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, repo.sql(`SELECT COUNT(*)
		FROM guardrail_chain_pending_boundaries`)).Scan(&count); err != nil {
		return err
	}
	if count < 0 {
		return ErrToolChainIntegrity
	}
	if count < repo.maxPartitions {
		return nil
	}
	_, err := repo.advanceCutoffBarrier(
		ctx, tx, toolChainPendingBoundaryBarrier,
		repo.sql(`SELECT COALESCE(MAX(cutoff_received_time_unix_nano),0),
			COALESCE(MAX(expires_time_unix_nano),0)
		FROM guardrail_chain_pending_boundaries`), cutoff, now,
	)
	if err != nil {
		return err
	}
	// The barrier replaces only the evicted boundary identities. Keep unrelated
	// pending actions; the caller discards work from the current session.
	excess := count - repo.maxPartitions + 1
	result, err := txExecContextObserved(
		ctx, tx, "guardrail_chain_pending_boundary_evict_summarized",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`DELETE FROM
		guardrail_chain_pending_boundaries
		WHERE (connector_instance_id, session_value_digest) IN (
			SELECT connector_instance_id, session_value_digest
			FROM guardrail_chain_pending_boundaries
			ORDER BY cutoff_received_time_unix_nano, discard_time_unix_nano,
				connector_instance_id, session_value_digest
			LIMIT ?
		)`), excess,
	)
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil || removed != int64(excess) {
		return ErrToolChainIntegrity
	}
	return nil
}

func (repo *ToolChainRepository) advanceCutoffBarrier(
	ctx context.Context,
	tx *sql.Tx,
	kind string,
	catalogMaxQuery string,
	cutoff int64,
	now time.Time,
) (persistedToolChainCutoffBarrier, error) {
	var catalogCutoff, catalogExpires int64
	if err := tx.QueryRowContext(ctx, catalogMaxQuery).Scan(
		&catalogCutoff, &catalogExpires,
	); err != nil {
		return persistedToolChainCutoffBarrier{}, err
	}
	barrier, found, err := repo.loadToolChainCutoffBarrier(ctx, tx, kind)
	if err != nil {
		return persistedToolChainCutoffBarrier{}, err
	}
	if found {
		if err := validatePersistedToolChainCutoffBarrier(barrier); err != nil {
			return persistedToolChainCutoffBarrier{}, err
		}
	}
	if catalogCutoff > cutoff {
		cutoff = catalogCutoff
	}
	expires := unixNano(now.Add(repo.maxHorizon))
	if catalogExpires > expires {
		expires = catalogExpires
	}
	if found {
		if barrier.cutoff > cutoff {
			cutoff = barrier.cutoff
		}
		if barrier.expires > expires {
			expires = barrier.expires
		}
	}
	barrier = persistedToolChainCutoffBarrier{
		kind: kind, cutoff: cutoff, appliedAt: unixNano(now), expires: expires,
	}
	if err := validatePersistedToolChainCutoffBarrier(barrier); err != nil {
		return persistedToolChainCutoffBarrier{}, err
	}
	_, err = txExecContextObserved(
		ctx, tx, "guardrail_chain_cutoff_barrier_upsert",
		repo.store.sqliteBusyObservabilityV8(), repo.sql(`INSERT INTO
		guardrail_chain_cutoff_barriers (
			barrier_kind, cutoff_received_time_unix_nano,
			applied_time_unix_nano, expires_time_unix_nano
		) VALUES (?, ?, ?, ?) ON CONFLICT(barrier_kind) DO UPDATE SET
			cutoff_received_time_unix_nano=excluded.cutoff_received_time_unix_nano,
			applied_time_unix_nano=excluded.applied_time_unix_nano,
			expires_time_unix_nano=excluded.expires_time_unix_nano`),
		barrier.kind, barrier.cutoff, barrier.appliedAt, barrier.expires,
	)
	if err != nil {
		return persistedToolChainCutoffBarrier{}, err
	}
	return barrier, nil
}

// unsuccessfulPromotedProjection is the part of a pending proposal an
// unsuccessful result promotes: the secret-read start of a call that may
// have read (unsuccessfulSecretReadProjection) and the alert-only steps of
// an unproven shell run (unprovenShellRunProjection), merged. The two never
// share a chain: the secret-read chain can block, so it is no alert-only
// chain.
func unsuccessfulPromotedProjection(
	pending persistedToolChainPending,
	input ToolChainResolvePendingInput,
) (guardrail.ToolChainProjection, bool) {
	projection, ok := unsuccessfulSecretReadProjection(pending, input)
	unproven, unprovenOK := unprovenShellRunProjection(pending, input)
	if !unprovenOK {
		return projection, ok
	}
	if !ok {
		return unproven, true
	}
	projection.DetectionStepMask |= unproven.DetectionStepMask
	for index, digest := range unproven.EnforcementJoinDigests {
		if digest != "" {
			projection.EnforcementJoinDigests[index] = digest
		}
	}
	for index, digest := range unproven.EnforcementOutputJoinDigests {
		if digest != "" {
			projection.EnforcementOutputJoinDigests[index] = digest
		}
	}
	for index, digests := range unproven.ValueJoinDigests {
		if digests != (guardrail.ToolChainValueJoinDigests{}) {
			projection.ValueJoinDigests[index] = digests
		}
	}
	return projection, true
}

// unprovenShellRunProjection is the part of a pending proposal an unknown
// result of an unproven shell run promotes: the earlier steps of the
// alert-only chains guardrail.ToolChainUnprovenOutcomeSteps admits, with no
// enforcement step. A proposal of another ruleset promotes nothing.
func unprovenShellRunProjection(
	pending persistedToolChainPending,
	input ToolChainResolvePendingInput,
) (guardrail.ToolChainProjection, bool) {
	if !input.UnprovenShellMayHaveRun ||
		input.Outcome != ToolChainPendingOutcomeUnknown ||
		pending.ruleset != input.RulesetFingerprint {
		return guardrail.ToolChainProjection{}, false
	}
	return guardrail.ToolChainUnprovenOutcomeSteps(guardrail.ToolChainProjection{
		ParseStatus:                  actionfacts.ParseStatus(pending.parseStatus),
		DetectionStepMask:            pending.detectionSteps,
		EnforcementStepMask:          pending.enforcementSteps,
		EnforcementJoinDigests:       pending.enforcementJoinDigests,
		EnforcementOutputJoinDigests: pending.enforcementOutputJoinDigests,
		ValueJoinDigests:             pending.valueJoinDigests,
	})
}

// unsuccessfulSecretReadProjection is the part of a pending proposal an
// unsuccessful result that may have read promotes: the secret-read chain's
// step 1 with its join identity, nothing else (substrate-1 GAP-0337). A
// proposal of another ruleset, or without that step, promotes nothing.
func unsuccessfulSecretReadProjection(
	pending persistedToolChainPending,
	input ToolChainResolvePendingInput,
) (guardrail.ToolChainProjection, bool) {
	if !input.UnsuccessfulMayHaveRead || pending.ruleset != input.RulesetFingerprint {
		return guardrail.ToolChainProjection{}, false
	}
	return guardrail.ToolChainProjectionStep(guardrail.ToolChainProjection{
		ParseStatus:                  actionfacts.ParseStatus(pending.parseStatus),
		DetectionStepMask:            pending.detectionSteps,
		EnforcementStepMask:          pending.enforcementSteps,
		EnforcementJoinDigests:       pending.enforcementJoinDigests,
		EnforcementOutputJoinDigests: pending.enforcementOutputJoinDigests,
	}, guardrail.ToolChainSecretReadThenEgress, 1)
}
