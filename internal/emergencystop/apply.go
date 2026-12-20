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

package emergencystop

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ApplyOptions configures a single transactional directive application.
type ApplyOptions struct {
	Store             Store
	Actor             string
	Now               func() time.Time
	RequireChainedSeq bool
	// ResetStore permits Z0 `release --all --reset-store` to recover from an
	// invalid/corrupt store by quarantining corrupt files while preserving
	// recovered issuer sequence floors.
	ResetStore bool
	// Enabled, when non-nil and false, refuses engage directives while still
	// allowing release directives so operators can always recover.
	Enabled *bool
	// PokeGateway notifies the running gateway to reload state immediately.
	PokeGateway func(ctx context.Context) error
	// PokeHelper notifies the Linux sensor helper (e.g. SIGUSR1) immediately.
	PokeHelper func(ctx context.Context) error
	// AfterStateCommitted runs optional layer actions (e.g. Z0 first sweep,
	// sandbox fan-out) after state.json + latch are durably committed.
	AfterStateCommitted func(ctx context.Context, snap *Snapshot, res *ApplyResult) error
}

// ApplyResult summarizes a committed Apply transaction.
type ApplyResult struct {
	Epoch        uint64
	Action       Action
	DirectiveID  string
	Issuer       string
	Seq          uint64
	ActiveCount  int
	ReleasedIDs  []string
	ExpiredIDs   []string
	StateSHA256  string
	Quarantined  []string
	Warnings     []string
	LayerResults map[string]string
	Snapshot     *Snapshot
}

// Apply validates and commits a single engage or release directive through the
// single Go writer protocol, preserving the exact write order that eliminates
// mid-release false-invalid races:
//
//	Engage:  state.json(N+1) -> history -> latch(N+1) -> poke gateway/helper -> after-commit -> receipt
//	Release: state.json(N+1) -> history -> poke gateway FIRST -> rewrite/remove latch -> poke helper -> after-commit -> receipt
func Apply(ctx context.Context, dir *Directive, opts ApplyOptions) (*ApplyResult, error) {
	if opts.Store == nil {
		return nil, errors.New("emergencystop: Store is required")
	}
	if dir == nil {
		return nil, errors.New("emergencystop: directive is nil")
	}
	d := *dir
	if err := d.Validate(); err != nil {
		return nil, fmt.Errorf("emergencystop: %w", err)
	}
	if opts.Enabled != nil && !*opts.Enabled && d.Action == ActionEngage {
		return nil, fmt.Errorf("%w: emergency_stop.enabled is false in config.yaml", ErrDisabled)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	if d.NotAfter != "" {
		notAfter, err := time.Parse(time.RFC3339, d.NotAfter)
		if err != nil {
			return nil, fmt.Errorf("emergencystop: invalid not_after: %w", err)
		}
		if now.After(notAfter.Add(SignedClockSkew)) {
			return nil, fmt.Errorf("%w: directive not_after %s exceeded", ErrExpiredDelivery, d.NotAfter)
		}
	}

	unlock, err := opts.Store.Lock(ctx)
	if err != nil {
		return nil, err
	}
	unlocked := false
	releaseLock := func() {
		if !unlocked {
			unlocked = true
			unlock()
		}
	}
	defer releaseLock()

	state, stateExisted, stateErr := opts.Store.LoadState()
	latchDoc, latchExisted, latchErr := opts.Store.ReadLatch()

	var quarantined []string
	// The same fail-closed invariants LoadSnapshot enforces (2a-2d and the
	// invariant-3 tamper case): a latch at the epoch of a state with no
	// stored directives is a latch nobody cleared at a release.
	latchAtReleasedEpoch := stateErr == nil && latchErr == nil && stateExisted && latchExisted &&
		state != nil && len(state.ActiveDirectives) == 0 && latchDoc.Epoch == state.Epoch
	storeInvalid := stateErr != nil || latchErr != nil ||
		(!stateExisted && latchExisted) ||
		(stateExisted && latchExisted && state != nil && latchDoc.Epoch > state.Epoch) ||
		latchAtReleasedEpoch

	if storeInvalid {
		if !opts.ResetStore || d.Action != ActionRelease || !d.Scope.All {
			reason := "corrupt or inconsistent emergency-stop store"
			switch {
			case stateErr != nil:
				reason = stateErr.Error()
			case latchErr != nil:
				reason = latchErr.Error()
			case !stateExisted && latchExisted:
				reason = "latch exists without state.json"
			case stateExisted && latchExisted && state != nil && latchDoc.Epoch > state.Epoch:
				reason = fmt.Sprintf("latch epoch (%d) exceeds state epoch (%d)", latchDoc.Epoch, state.Epoch)
			case latchAtReleasedEpoch:
				reason = fmt.Sprintf("latch present at epoch %d while state has no active directives", state.Epoch)
			}
			return nil, fmt.Errorf("%w: %s (recover with release --all --reset-store)", ErrStateInvalid, reason)
		}
		// Preserve issuer floors and highest known epoch before quarantining.
		recoveredFloors := recoverFloors(opts.Store, state)
		var maxEpoch uint64
		if state != nil && state.Epoch > maxEpoch {
			maxEpoch = state.Epoch
		}
		if latchExisted && latchErr == nil && latchDoc.Epoch > maxEpoch {
			maxEpoch = latchDoc.Epoch
		}
		if rec, ok, rerr := opts.Store.ReadReceipt(); rerr == nil && ok && rec.Epoch > maxEpoch {
			maxEpoch = rec.Epoch
		}
		if hist, herr := opts.Store.ReadHistoryAfter(0); herr == nil {
			for _, h := range hist {
				if h.Epoch > maxEpoch {
					maxEpoch = h.Epoch
				}
			}
		}
		// The reset directive passes the anti-replay and chain checks against
		// the recovered floors BEFORE anything is moved: a replayed or
		// chain-gapped reset must leave the invalid store (and its
		// fail-closed deny) exactly as it found it.
		if err := checkDirectiveSeq(&d, recoveredFloors[d.Issuer], opts.RequireChainedSeq); err != nil {
			return nil, err
		}
		moved, qerr := opts.Store.QuarantineCorrupt(now)
		if qerr != nil {
			return nil, fmt.Errorf("emergencystop: quarantine corrupt files: %w", qerr)
		}
		quarantined = moved
		state = NewEmptyState()
		state.Epoch = maxEpoch
		state.Floors = recoveredFloors
	} else if !stateExisted {
		state = NewEmptyState()
		// Preserve issuer anti-replay floors even if state.json was removed
		// outside --reset-store (manual cleanup or interrupted reset).
		state.Floors = recoverFloors(opts.Store, nil)
	}

	// Anti-replay & chained sequence check (floors are NEVER lowered).
	if err := checkDirectiveSeq(&d, state.Floors[d.Issuer], opts.RequireChainedSeq); err != nil {
		return nil, err
	}

	// Prune already-expired directives before mutating active list.
	nowUnix := now.Unix()
	var kept []ActiveDirective
	var expiredIDs []string
	for _, ad := range state.ActiveDirectives {
		if ad.ExpiresAtUnix > 0 && nowUnix >= ad.ExpiresAtUnix {
			expiredIDs = append(expiredIDs, ad.Directive.ID)
			continue
		}
		kept = append(kept, ad)
	}

	var releasedIDs []string
	switch d.Action {
	case ActionEngage:
		for _, ad := range kept {
			if ad.Directive.ID == d.ID {
				return nil, fmt.Errorf("%w: directive %q is already active", ErrDuplicateDirectiveID, d.ID)
			}
		}
		if len(kept) >= MaxActiveDirectives {
			return nil, fmt.Errorf("emergencystop: maximum active directives (%d) reached", MaxActiveDirectives)
		}
		var expiresAt int64
		if d.TTLSeconds > 0 {
			expiresAt = now.Add(time.Duration(d.TTLSeconds) * time.Second).Unix()
		}
		kept = append(kept, ActiveDirective{
			Directive:     d,
			IngestedAt:    now.Format(time.RFC3339),
			ExpiresAtUnix: expiresAt,
			Actor:         opts.Actor,
		})

	case ActionRelease:
		if d.Scope.All {
			for _, ad := range kept {
				releasedIDs = append(releasedIDs, ad.Directive.ID)
			}
			kept = []ActiveDirective{}
		} else {
			want := make(map[string]struct{}, len(d.ReleaseIDs))
			for _, id := range d.ReleaseIDs {
				want[id] = struct{}{}
			}
			next := make([]ActiveDirective, 0, len(kept))
			for _, ad := range kept {
				if _, match := want[ad.Directive.ID]; match {
					releasedIDs = append(releasedIDs, ad.Directive.ID)
					continue
				}
				next = append(next, ad)
			}
			kept = next
		}
	}

	state.Epoch++
	state.Floors[d.Issuer] = d.Seq
	if kept == nil {
		kept = []ActiveDirective{}
	}
	state.ActiveDirectives = kept

	// Step 1 (both engage & release): commit state.json atomically at epoch N+1.
	stateSHA, err := opts.Store.WriteState(state)
	if err != nil {
		return nil, err
	}

	// Step 1b: append the immutable history entry right after state.json so
	// the gateway reload the pokes below trigger imports this engage or
	// release at once (importMissedHistoryLocked), not at the next reload.
	hist := HistoryEntry{
		Schema:      HistorySchema,
		Epoch:       state.Epoch,
		AppliedAt:   now.Format(time.RFC3339),
		Actor:       opts.Actor,
		Directive:   d,
		ReleasedIDs: releasedIDs,
		ResetStore:  opts.ResetStore,
	}
	historyErr := opts.Store.AppendHistory(hist)

	snap := CompileSnapshot(state)
	latchEntries := snap.LatchEntries(now)
	res := &ApplyResult{
		Epoch:        state.Epoch,
		Action:       d.Action,
		DirectiveID:  d.ID,
		Issuer:       d.Issuer,
		Seq:          d.Seq,
		ActiveCount:  len(kept),
		ReleasedIDs:  releasedIDs,
		ExpiredIDs:   expiredIDs,
		StateSHA256:  stateSHA,
		Quarantined:  quarantined,
		LayerResults: make(map[string]string),
		Snapshot:     snap,
	}
	if historyErr != nil {
		res.Warnings = append(res.Warnings, "append history: "+historyErr.Error())
	}

	if d.Action == ActionEngage {
		// Engage Step 2: write latch at epoch N+1.
		if len(latchEntries) > 0 {
			if err := opts.Store.WriteLatch(state.Epoch, latchEntries); err != nil {
				return res, err
			}
		} else if latchExisted {
			if err := opts.Store.RemoveLatch(); err != nil {
				res.Warnings = append(res.Warnings, "remove stale latch: "+err.Error())
			}
		}
		// Engage Step 3: poke gateway & helper.
		if opts.PokeGateway != nil {
			if perr := opts.PokeGateway(ctx); perr != nil {
				res.Warnings = append(res.Warnings, "gateway reload: "+perr.Error())
			}
		}
		if opts.PokeHelper != nil {
			if perr := opts.PokeHelper(ctx); perr != nil {
				res.Warnings = append(res.Warnings, "sensor helper notify: "+perr.Error())
			}
		}
	} else {
		// Release Step 2: poke gateway FIRST while state.Epoch > latch.Epoch
		// so gateway never observes latch.Epoch > state.Epoch.
		if opts.PokeGateway != nil {
			if perr := opts.PokeGateway(ctx); perr != nil {
				res.Warnings = append(res.Warnings, "gateway reload: "+perr.Error())
			}
		}
		// Release Step 3: rewrite latch if stops remain, else remove latch.
		if len(latchEntries) > 0 {
			if err := opts.Store.WriteLatch(state.Epoch, latchEntries); err != nil {
				return res, err
			}
		} else {
			if err := opts.Store.RemoveLatch(); err != nil {
				return res, err
			}
		}
		// Release Step 4: poke helper.
		if opts.PokeHelper != nil {
			if perr := opts.PokeHelper(ctx); perr != nil {
				res.Warnings = append(res.Warnings, "sensor helper notify: "+perr.Error())
			}
		}
	}

	// Persist the initial receipt under the store lock before releasing it for
	// slow follow-up layer sweeps (sandbox stop / process termination), so a
	// concurrent `release --all` never blocks behind an 8-minute fan-out.
	receipt := Receipt{
		Schema:       ReceiptSchema,
		Epoch:        state.Epoch,
		Action:       d.Action,
		DirectiveID:  d.ID,
		Issuer:       d.Issuer,
		Seq:          d.Seq,
		AppliedAt:    now.Format(time.RFC3339),
		Actor:        opts.Actor,
		ActiveCount:  len(kept),
		ReleasedIDs:  releasedIDs,
		StateSHA256:  stateSHA,
		LayerResults: res.LayerResults,
	}
	if rerr := opts.Store.WriteReceipt(receipt); rerr != nil {
		res.Warnings = append(res.Warnings, "write receipt: "+rerr.Error())
	}
	committedEpoch := state.Epoch
	releaseLock()

	if opts.AfterStateCommitted != nil {
		if aerr := opts.AfterStateCommitted(ctx, snap, res); aerr != nil {
			res.Warnings = append(res.Warnings, aerr.Error())
		}
		if len(res.LayerResults) > 0 {
			// Best-effort merge of LayerResults into receipt.json only if no
			// newer epoch has committed while the fan-out ran.
			if relock, lerr := opts.Store.Lock(ctx); lerr == nil {
				cur, ok, serr := opts.Store.LoadState()
				if serr == nil && ok && cur != nil && cur.Epoch == committedEpoch {
					receipt.LayerResults = res.LayerResults
					if rerr := opts.Store.WriteReceipt(receipt); rerr != nil {
						res.Warnings = append(res.Warnings, "update receipt: "+rerr.Error())
					}
				}
				relock()
			}
		}
	}
	return res, nil
}

// checkDirectiveSeq enforces anti-replay (seq > floor) and, for chained
// issuers, prev_seq == floor.
func checkDirectiveSeq(d *Directive, floor uint64, requireChained bool) error {
	if d.Seq <= floor {
		return fmt.Errorf("%w: issuer %q seq %d <= floor %d", ErrReplay, d.Issuer, d.Seq, floor)
	}
	if requireChained {
		if d.PrevSeq == nil || *d.PrevSeq != floor {
			got := "nil"
			if d.PrevSeq != nil {
				got = fmt.Sprintf("%d", *d.PrevSeq)
			}
			return fmt.Errorf("%w: issuer %q prev_seq %s != floor %d", ErrChainGap, d.Issuer, got, floor)
		}
	}
	return nil
}

func recoverFloors(store Store, current *State) map[string]uint64 {
	floors := make(map[string]uint64)
	if current != nil {
		for k, v := range current.Floors {
			if v > floors[k] {
				floors[k] = v
			}
		}
	}
	if rec, ok, err := store.ReadReceipt(); err == nil && ok && rec.Issuer != "" && rec.Seq > floors[rec.Issuer] {
		floors[rec.Issuer] = rec.Seq
	}
	if hist, err := store.ReadHistoryAfter(0); err == nil {
		for _, h := range hist {
			if h.Directive.Issuer != "" && h.Directive.Seq > floors[h.Directive.Issuer] {
				floors[h.Directive.Issuer] = h.Directive.Seq
			}
		}
	}
	return floors
}

// NextLocalSeq returns floor[issuer] + 1 from the store (or 1 when absent).
// Safe for Z0/OSS local CLI callers; race-free because Apply re-checks under lock.
func NextLocalSeq(store Store, issuer string) (uint64, error) {
	if issuer == "" {
		issuer = LocalAdminIssuer
	}
	state, existed, err := store.LoadState()
	if err != nil {
		// Fall back to recovered floors from history/receipt for --reset-store.
		floors := recoverFloors(store, nil)
		return floors[issuer] + 1, nil
	}
	if !existed || state == nil {
		return 1, nil
	}
	return state.Floors[issuer] + 1, nil
}

// ResyncFloor raises floor[issuer] to acceptSeq (never lowering it) so an
// operator can recover a chained signed issuer from EMERGENCY_STOP_CHAIN_GAP.
func ResyncFloor(ctx context.Context, store Store, issuer string, acceptSeq uint64, actor string, now time.Time) (uint64, error) {
	if !issuerPattern.MatchString(issuer) {
		return 0, fmt.Errorf("emergencystop: invalid issuer %q", issuer)
	}
	if acceptSeq > MaxSeq {
		return 0, fmt.Errorf("emergencystop: accept_seq exceeds %d", MaxSeq)
	}
	unlock, err := store.Lock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()

	state, existed, err := store.LoadState()
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrStateInvalid, err)
	}
	if !existed || state == nil {
		state = NewEmptyState()
	}
	if acceptSeq < state.Floors[issuer] {
		return 0, fmt.Errorf("emergencystop: cannot lower issuer %q floor from %d to %d", issuer, state.Floors[issuer], acceptSeq)
	}
	state.Floors[issuer] = acceptSeq
	state.Epoch++
	if _, err := store.WriteState(state); err != nil {
		return 0, err
	}
	// If active directives exist, keep latch epoch synced with state.Epoch.
	snap := CompileSnapshot(state)
	if entries := snap.LatchEntries(now); len(entries) > 0 {
		if err := store.WriteLatch(state.Epoch, entries); err != nil {
			return state.Epoch, err
		}
	}
	return state.Epoch, nil
}

// PruneExpired removes directives whose TTL has elapsed at now from state.json
// and updates or removes the public outage latch under the store lock. It is a
// no-op when no active directive has expired and no stale latch remains, and it
// never clears an invalid/corrupt store.
func PruneExpired(ctx context.Context, store Store, now time.Time) ([]ActiveDirective, uint64, error) {
	if store == nil {
		return nil, 0, errors.New("emergencystop: Store is required")
	}
	now = now.UTC()
	unlock, err := store.Lock(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer unlock()

	state, stateExisted, stateErr := store.LoadState()
	latchDoc, latchExisted, latchErr := store.ReadLatch()
	if stateErr != nil || latchErr != nil ||
		(!stateExisted && latchExisted) ||
		(stateExisted && latchExisted && state != nil && latchDoc.Epoch > state.Epoch) {
		return nil, 0, ErrStateInvalid
	}
	if !stateExisted || state == nil {
		return nil, 0, nil
	}
	nowUnix := now.Unix()
	var kept, expired []ActiveDirective
	for _, ad := range state.ActiveDirectives {
		if ad.ExpiresAtUnix > 0 && nowUnix >= ad.ExpiresAtUnix {
			expired = append(expired, ad)
		} else {
			kept = append(kept, ad)
		}
	}
	if len(expired) == 0 {
		if len(kept) == 0 && latchExisted {
			if err := store.RemoveLatch(); err != nil {
				return nil, state.Epoch, err
			}
		}
		return nil, state.Epoch, nil
	}
	state.Epoch++
	state.ActiveDirectives = kept
	if _, err := store.WriteState(state); err != nil {
		return nil, state.Epoch, err
	}
	snap := CompileSnapshot(state)
	if entries := snap.LatchEntries(now); len(entries) > 0 {
		if err := store.WriteLatch(state.Epoch, entries); err != nil {
			return expired, state.Epoch, err
		}
	} else {
		if err := store.RemoveLatch(); err != nil {
			return expired, state.Epoch, err
		}
	}
	return expired, state.Epoch, nil
}
