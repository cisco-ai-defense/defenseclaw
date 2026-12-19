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

package contain

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// Report outcomes (EnforcementReport.Outcome).
const (
	OutcomeFrozen       = "frozen"
	OutcomeTerminated   = "terminated" // exited within the SIGTERM grace
	OutcomeKilled       = "killed"
	OutcomeResumed      = "resumed"
	OutcomeStale        = "stale" // recorded PID gone or reused: never resumed
	OutcomeFailed       = "failed"
	OutcomeCapped       = "capped"
	OutcomeRespawnStorm = "respawn_storm"
	OutcomeDropped      = "dropped"
	OutcomeUnavailable  = "unavailable"
)

// Unavailable reasons.
const (
	UnavailableStateInvalid = "state_invalid"
	UnavailableLayerOff     = "layer_off"
	UnavailableList         = "process_table_unreadable"
)

// Counts are per-connector outcome counters of one sweep.
type Counts struct {
	Frozen, Terminated, Killed, Resumed, Stale, Failed int64
}

// Report summarizes one sweep (zero PII: connectors and counts only).
type Report struct {
	Epoch        uint64
	Mode         emergencystop.Mode
	DirectiveIDs []string
	Rounds       int
	Signals      int
	Reasserted   int64
	Capped       bool
	// Storm reports that a respawn storm is active (the guardian backs off).
	Storm bool
	// StormRows counts storming (connector, owner) keys per connector that
	// are due a coalesced respawn_storm row.
	StormRows   map[string]int64
	Excluded    map[string]int
	ByConnector map[string]*Counts
	// Contained is the number of identities still recorded after the sweep.
	Contained   int
	Unavailable string
	Warnings    []string
}

func (r *Report) counts(connector string) *Counts {
	if r.ByConnector == nil {
		r.ByConnector = make(map[string]*Counts)
	}
	c := r.ByConnector[connector]
	if c == nil {
		c = &Counts{}
		r.ByConnector[connector] = c
	}
	return c
}

func (r *Report) warn(format string, args ...any) {
	if len(r.Warnings) < 16 {
		r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
	}
}

// Activity reports whether the sweep froze, ended or resumed anything.
func (r Report) Activity() bool {
	for _, c := range r.ByConnector {
		if c.Frozen+c.Terminated+c.Killed+c.Resumed > 0 {
			return true
		}
	}
	return false
}

// Totals sums the per-connector counters.
func (r Report) Totals() Counts {
	var t Counts
	for _, c := range r.ByConnector {
		t.Frozen += c.Frozen
		t.Terminated += c.Terminated
		t.Killed += c.Killed
		t.Resumed += c.Resumed
		t.Stale += c.Stale
		t.Failed += c.Failed
	}
	return t
}

// Summary is a one-line zero-PII description.
func (r Report) Summary() string {
	t := r.Totals()
	parts := []string{
		fmt.Sprintf("frozen=%d", t.Frozen), fmt.Sprintf("terminated=%d", t.Terminated),
		fmt.Sprintf("killed=%d", t.Killed), fmt.Sprintf("resumed=%d", t.Resumed),
		fmt.Sprintf("stale=%d", t.Stale), fmt.Sprintf("failed=%d", t.Failed),
		fmt.Sprintf("contained=%d", r.Contained), fmt.Sprintf("rounds=%d", r.Rounds),
		fmt.Sprintf("signals=%d", r.Signals),
	}
	if r.Reasserted > 0 {
		parts = append(parts, fmt.Sprintf("reasserted=%d", r.Reasserted))
	}
	if r.Capped {
		parts = append(parts, "capped=true")
	}
	if r.Storm {
		parts = append(parts, "respawn_storm=true")
	}
	if r.Unavailable != "" {
		parts = append(parts, "unavailable="+r.Unavailable)
	}
	if n := excludedTotal(r.Excluded); n > 0 {
		parts = append(parts, fmt.Sprintf("excluded=%d", n))
	}
	return strings.Join(parts, " ")
}

func excludedTotal(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// Rows converts the sweep into gateway enforcement report rows.
func (r Report) Rows() []EnforcementReport {
	mode := string(r.Mode)
	if mode == "" {
		mode = string(emergencystop.ModeContain)
	}
	dirID := ""
	if len(r.DirectiveIDs) > 0 {
		dirID = r.DirectiveIDs[0]
	}
	ids := r.DirectiveIDs
	if len(ids) > emergencystop.MaxCorrelationDirectiveIDs {
		ids = ids[:emergencystop.MaxCorrelationDirectiveIDs]
	}
	row := func(connector, outcome string, count int64) EnforcementReport {
		return EnforcementReport{
			Epoch: r.Epoch, DirectiveID: dirID, DirectiveIDs: ids, Mode: mode,
			Layer: emergencystop.LayerProcess, Connector: connector, Outcome: outcome, Count: count,
			Summary: r.Summary(),
		}
	}
	connectors := make([]string, 0, len(r.ByConnector))
	for c := range r.ByConnector {
		connectors = append(connectors, c)
	}
	sort.Strings(connectors)
	var out []EnforcementReport
	for _, c := range connectors {
		n := r.ByConnector[c]
		for _, o := range []struct {
			outcome string
			count   int64
		}{
			{OutcomeFrozen, n.Frozen}, {OutcomeTerminated, n.Terminated}, {OutcomeKilled, n.Killed},
			{OutcomeResumed, n.Resumed}, {OutcomeStale, n.Stale}, {OutcomeFailed, n.Failed},
		} {
			if o.count > 0 {
				out = append(out, row(c, o.outcome, o.count))
			}
		}
	}
	stormConnectors := make([]string, 0, len(r.StormRows))
	for c := range r.StormRows {
		stormConnectors = append(stormConnectors, c)
	}
	sort.Strings(stormConnectors)
	for _, c := range stormConnectors {
		out = append(out, row(c, OutcomeRespawnStorm, r.StormRows[c]))
	}
	if r.Capped {
		out = append(out, row("", OutcomeCapped, int64(r.Signals)))
	}
	if r.Unavailable != "" && r.Unavailable != UnavailableLayerOff {
		out = append(out, row("", OutcomeUnavailable, 0))
	}
	return out
}

// Engine runs containment sweeps. One Engine per enforcer (it owns its
// StormTracker); sweeps across processes are serialized by a lock file.
type Engine struct {
	List     Lister
	Signaler Signaler
	Ledger   Ledger
	// LockPath serializes sweeps across the Z0 CLI and the guardian
	// (default Ledger.Path + ".lock").
	LockPath    string
	LockTimeout time.Duration
	Storms      *StormTracker
	Select      SelectOptions
	// TerminateGrace is the SIGTERM grace (default 3 s, max 30 s).
	TerminateGrace time.Duration
	// MaxSignals caps signals per sweep (default and max MaxSignalsPerSweep).
	MaxSignals int
	// Disabled, when non-empty, turns the process layer off: nothing new is
	// signaled and every recorded identity is resumed.
	Disabled string
	Now      func() time.Time
	Sleep    func(ctx context.Context, d time.Duration) error
	// PollInterval is the SIGTERM grace poll period (default 100 ms).
	PollInterval time.Duration
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) sleep(ctx context.Context, d time.Duration) error {
	if e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (e *Engine) grace() time.Duration {
	g := e.TerminateGrace
	if g <= 0 {
		g = DefaultTerminateGrace
	}
	return min(g, MaxTerminateGrace)
}

// ClampGrace converts a configured grace in seconds (0 = default).
func ClampGrace(seconds int) time.Duration {
	if seconds <= 0 {
		return DefaultTerminateGrace
	}
	return min(time.Duration(seconds)*time.Second, MaxTerminateGrace)
}

type budget struct{ left, used int }

func (b *budget) take() bool {
	if b.left <= 0 {
		return false
	}
	b.left--
	b.used++
	return true
}

// sweepState is the in-memory ledger of one sweep.
type sweepState struct {
	entries map[string]ContainedEntry
	dirty   bool
}

func (s *sweepState) list() []ContainedEntry {
	out := make([]ContainedEntry, 0, len(s.entries))
	for _, v := range s.entries {
		out = append(out, v)
	}
	return out
}

// Sweep enforces snap once: it resumes (bottom-up) every recorded identity no
// active contain/terminate directive covers, freezes (top-down) every newly
// covered contain target, and terminates every covered terminate target.
// A nil snap resumes everything recorded. An invalid snap fails closed:
// nothing is resumed and nothing new is signaled.
func (e *Engine) Sweep(ctx context.Context, snap *emergencystop.Snapshot) (rep Report, err error) {
	if e == nil || e.Signaler == nil {
		return rep, errors.New("contain: engine has no signaler")
	}
	now := e.now()
	if snap != nil {
		rep.Epoch = snap.Epoch
	}
	lockPath := e.LockPath
	if lockPath == "" && e.Ledger.Path != "" {
		lockPath = e.Ledger.Path + ".lock"
	}
	if lockPath != "" {
		timeout := e.LockTimeout
		if timeout <= 0 {
			timeout = e.grace() + 15*time.Second
		}
		unlock, lockErr := acquireLock(ctx, lockPath, timeout)
		if lockErr != nil {
			return rep, lockErr
		}
		defer unlock()
	}

	loaded, lerr := e.Ledger.Load()
	if lerr != nil {
		rep.warn("%v", lerr)
	}
	st := &sweepState{entries: make(map[string]ContainedEntry, len(loaded))}
	for _, entry := range loaded {
		st.entries[entry.identity().key()] = entry
	}
	limit := e.MaxSignals
	if limit <= 0 || limit > MaxSignalsPerSweep {
		limit = MaxSignalsPerSweep
	}
	b := &budget{left: limit}
	defer func() { rep.Signals = b.used }()

	if snap != nil && snap.Invalid {
		rep.Unavailable = UnavailableStateInvalid
		rep.Contained = len(st.entries)
		return rep, nil
	}
	active, _ := e.layerActive(snap, now)
	if active {
		for _, ad := range snap.ActiveDirectives(now) {
			if emergencystop.ModeRank(ad.Directive.Mode) >= emergencystop.ModeRank(emergencystop.ModeContain) {
				rep.Mode = emergencystop.StricterMode(rep.Mode, ad.Directive.Mode)
				if len(rep.DirectiveIDs) < emergencystop.MaxCorrelationDirectiveIDs {
					rep.DirectiveIDs = append(rep.DirectiveIDs, ad.Directive.ID)
				}
			}
		}
	}
	enforce := active && e.Disabled == ""
	if active && e.Disabled != "" {
		rep.Unavailable = e.Disabled
	}

	e.resumeUncovered(snap, now, enforce, st, b, &rep)

	if enforce {
		if e.List == nil {
			rep.Unavailable = UnavailableList
		} else if procs, listErr := e.List(); listErr != nil && len(procs) == 0 {
			rep.Unavailable = UnavailableList
			rep.warn("list processes: %v", listErr)
		} else {
			first := Select(procs, snap, now, e.Select)
			rep.Excluded = first.Excluded
			rootHits := map[stormKey]bool{}
			e.containPass(ctx, snap, now, first, st, b, &rep, rootHits)
			e.terminatePass(ctx, snap, now, first, st, b, &rep, rootHits)
			if e.Storms == nil {
				e.Storms = NewStormTracker()
			}
			for k := range rootHits {
				e.Storms.record(k.connector, k.owner, now)
			}
			rep.Storm = e.Storms.Active(now)
			rep.StormRows = e.Storms.storms(now)
		}
	}

	if st.dirty {
		if saveErr := e.Ledger.Save(st.list()); saveErr != nil {
			rep.warn("%v", saveErr)
		}
	}
	rep.Contained = len(st.entries)
	return rep, nil
}

// layerActive is ProcessLayerActive for this engine: groups-scoped
// directives reach it only when it resolves owner groups (Select.Facts).
func (e *Engine) layerActive(snap *emergencystop.Snapshot, now time.Time) (bool, time.Time) {
	return processLayerActive(snap, now, e.Select.Facts != nil)
}

// covered reports whether a recorded identity is still under an active
// contain/terminate directive: its own directive is still active, or the
// process layer still matches its connector and owner.
func (e *Engine) covered(snap *emergencystop.Snapshot, now time.Time, entry ContainedEntry) bool {
	if snap == nil {
		return false
	}
	for _, ad := range snap.ActiveDirectives(now) {
		d := ad.Directive
		if d.ID == entry.DirectiveID && emergencystop.ModeRank(d.Mode) >= emergencystop.ModeRank(emergencystop.ModeContain) &&
			surfaceReachesProcess(d.Surfaces) && scopeReachesProcessFor(d.Scope, e.Select.Facts != nil) {
			return true
		}
	}
	_, ok := decide(snap, entry.Connector, entry.identity(), "", now, e.Select)
	return ok
}

func (e *Engine) resumeUncovered(snap *emergencystop.Snapshot, now time.Time, enforce bool, st *sweepState, b *budget, rep *Report) {
	if len(st.entries) == 0 {
		return
	}
	pending := st.list()
	sortBottomUp(pending)
	for _, entry := range pending {
		if enforce && e.covered(snap, now, entry) {
			continue
		}
		if !b.take() {
			rep.Capped = true
			continue // stays recorded; the next sweep resumes it
		}
		key := entry.identity().key()
		err := e.Signaler.Signal(entry.identity(), OpResume)
		switch {
		case err == nil:
			rep.counts(entry.Connector).Resumed++
			delete(st.entries, key)
		case errors.Is(err, ErrGone) || errors.Is(err, ErrIdentityMismatch):
			// Never resume a reused PID; a gone process needs nothing.
			rep.counts(entry.Connector).Stale++
			delete(st.entries, key)
		default:
			rep.counts(entry.Connector).Failed++
			entry.ResumeFailures++
			if entry.ResumeFailures >= MaxResumeFailures {
				delete(st.entries, key)
				rep.warn("resume of pid %d failed %d times; dropped: %v", entry.PID, entry.ResumeFailures, err)
			} else {
				st.entries[key] = entry
			}
		}
		st.dirty = true
	}
}

// freezeTargets freezes ts top-down with a write-ahead ledger record so a
// crash between the signal and the record can never strand a frozen process.
// It returns the targets frozen now.
func (e *Engine) freezeTargets(ts []Target, epoch uint64, now time.Time, st *sweepState, b *budget, rep *Report) []Target {
	if len(ts) == 0 {
		return nil
	}
	room := MaxContainedEntries - len(st.entries)
	if room <= 0 {
		rep.Capped = true
		return nil
	}
	if len(ts) > room {
		ts = ts[:room]
		rep.Capped = true
	}
	stamp := now.UTC().Format(time.RFC3339)
	for _, t := range ts {
		st.entries[t.key()] = ContainedEntry{
			PID: t.PID, PPID: t.PPID, StartIdentity: t.StartIdentity, UID: t.UID, SID: t.SID,
			Connector: t.Connector, DirectiveID: t.DirectiveID, Epoch: epoch, Depth: t.Depth, FrozenAt: stamp,
		}
	}
	if err := e.Ledger.Save(st.list()); err != nil {
		// Without a durable record a frozen process could never be resumed.
		for _, t := range ts {
			delete(st.entries, t.key())
		}
		rep.warn("record contained identities: %v", err)
		for _, t := range ts {
			rep.counts(t.Connector).Failed++
		}
		return nil
	}
	var frozen []Target
	for _, t := range ts {
		if !b.take() {
			rep.Capped = true
			delete(st.entries, t.key())
			continue
		}
		if err := e.Signaler.Signal(t.Identity, OpFreeze); err != nil {
			delete(st.entries, t.key())
			if !errors.Is(err, ErrGone) && !errors.Is(err, ErrIdentityMismatch) {
				rep.counts(t.Connector).Failed++
			}
			continue
		}
		frozen = append(frozen, t)
	}
	st.dirty = true
	return frozen
}

// freezeRounds freezes want-targets top-down and re-lists until a round finds
// nothing new (two consecutive snapshots agree) or MaxFreezeRounds is reached,
// catching children forked while their parents were being stopped.
func (e *Engine) freezeRounds(snap *emergencystop.Snapshot, now time.Time, first Selection, want func(Target) bool,
	extra func() []Target, st *sweepState, b *budget, rep *Report) []Target {
	var all []Target
	sel := first
	for round := 1; round <= MaxFreezeRounds; round++ {
		rep.Rounds = max(rep.Rounds, round)
		var fresh []Target
		seen := map[string]bool{}
		for _, t := range sel.Targets {
			if want(t) {
				if _, recorded := st.entries[t.key()]; !recorded && !seen[t.key()] {
					seen[t.key()] = true
					fresh = append(fresh, t)
				}
			}
		}
		if extra != nil {
			for _, t := range extra() {
				if _, recorded := st.entries[t.key()]; !recorded && !seen[t.key()] {
					seen[t.key()] = true
					fresh = append(fresh, t)
				}
			}
		}
		if len(fresh) == 0 {
			break
		}
		sortTopDown(fresh)
		frozen := e.freezeTargets(fresh, rep.Epoch, now, st, b, rep)
		all = append(all, frozen...)
		if b.left <= 0 || round == MaxFreezeRounds {
			break
		}
		procs, err := e.List()
		if err != nil && len(procs) == 0 {
			rep.warn("re-list processes: %v", err)
			break
		}
		sel = Select(procs, snap, now, e.Select)
	}
	return all
}

func (e *Engine) containPass(_ context.Context, snap *emergencystop.Snapshot, now time.Time, first Selection,
	st *sweepState, b *budget, rep *Report, rootHits map[stormKey]bool) {
	isContain := func(t Target) bool { return t.Mode == emergencystop.ModeContain }
	frozen := e.freezeRounds(snap, now, first, isContain, nil, st, b, rep)
	for _, t := range frozen {
		rep.counts(t.Connector).Frozen++
		if t.Depth == 0 {
			rootHits[stormKey{t.Connector, t.owner()}] = true
		}
	}
	// SIGSTOP is idempotent: re-assert it on recorded identities so a user's
	// SIGCONT cannot thaw a contained tree. Windows suspend counts are not.
	if e.Signaler.FreezeIsIdempotent() {
		for _, t := range first.Targets {
			if !isContain(t) || b.left <= 0 {
				continue
			}
			if _, recorded := st.entries[t.key()]; !recorded {
				continue
			}
			if justFrozen(frozen, t) {
				continue
			}
			if b.take() && e.Signaler.Signal(t.Identity, OpFreeze) == nil {
				rep.Reasserted++
			}
		}
	}
}

func justFrozen(frozen []Target, t Target) bool {
	for _, f := range frozen {
		if f.key() == t.key() {
			return true
		}
	}
	return false
}

func (e *Engine) terminatePass(ctx context.Context, snap *emergencystop.Snapshot, now time.Time, first Selection,
	st *sweepState, b *budget, rep *Report, rootHits map[stormKey]bool) {
	isTerminate := func(t Target) bool { return t.Mode == emergencystop.ModeTerminate }
	captured := map[string]Target{}
	var roots []Target
	for _, t := range first.Targets {
		if !isTerminate(t) {
			continue
		}
		captured[t.key()] = t
		if t.Depth == 0 {
			roots = append(roots, t)
		}
	}
	if len(captured) == 0 {
		return
	}
	// 1. SIGTERM the roots that are not already frozen.
	var asked []Target
	for _, t := range roots {
		if _, frozen := st.entries[t.key()]; frozen {
			continue
		}
		if !b.take() {
			rep.Capped = true
			break
		}
		err := e.Signaler.Signal(t.Identity, OpTerminate)
		if err == nil {
			asked = append(asked, t)
		}
	}
	// 2. Bounded grace.
	if len(asked) > 0 {
		deadline := e.now().Add(e.grace())
		poll := e.PollInterval
		if poll <= 0 {
			poll = 100 * time.Millisecond
		}
		for e.now().Before(deadline) {
			alive := false
			for _, t := range asked {
				if e.Signaler.Alive(t.Identity) {
					alive = true
					break
				}
			}
			if !alive || e.sleep(ctx, poll) != nil {
				break
			}
		}
		for _, t := range asked {
			if !e.Signaler.Alive(t.Identity) {
				rep.counts(t.Connector).Terminated++
				rootHits[stormKey{t.Connector, t.owner()}] = true
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	// 3. Freeze-sweep survivors, respawns and children (including those
	//    reparented away from an exited root, still pinned by identity).
	survivors := func() []Target {
		var out []Target
		for _, t := range captured {
			if e.Signaler.Alive(t.Identity) {
				out = append(out, t)
			}
		}
		return out
	}
	next := first
	if procs, err := e.List(); err == nil || len(procs) > 0 {
		next = Select(procs, snap, now, e.Select)
	}
	frozenNow := e.freezeRounds(snap, now, next, isTerminate, survivors, st, b, rep)
	// 4. Kill every frozen terminate target: the ones frozen now and the ones
	//    an earlier contain directive froze that terminate now covers.
	kill := map[string]Target{}
	for _, t := range frozenNow {
		kill[t.key()] = t
	}
	for _, t := range next.Targets {
		if isTerminate(t) {
			if _, recorded := st.entries[t.key()]; recorded {
				kill[t.key()] = t
			}
		}
	}
	ordered := make([]Target, 0, len(kill))
	for _, t := range kill {
		ordered = append(ordered, t)
	}
	sortTopDown(ordered)
	for _, t := range ordered {
		if !b.take() {
			rep.Capped = true
			break // stays frozen and recorded; the next sweep kills it
		}
		err := e.Signaler.Signal(t.Identity, OpKill)
		switch {
		case err == nil:
			rep.counts(t.Connector).Killed++
			delete(st.entries, t.key())
			st.dirty = true
			if t.Depth == 0 {
				rootHits[stormKey{t.Connector, t.owner()}] = true
			}
		case errors.Is(err, ErrGone) || errors.Is(err, ErrIdentityMismatch):
			delete(st.entries, t.key())
			st.dirty = true
		default:
			rep.counts(t.Connector).Failed++ // stays frozen and recorded
		}
	}
}
