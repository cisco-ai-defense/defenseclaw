//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"time"
)

// beginScopeLaunch keeps the recovery identity durable throughout a scope
// launch. The starter may only enter a scope after the nonce is on disk; its
// returned InvocationID must be saved before the record becomes ready.
func (r *Runtime) beginScopeLaunch(ctx context.Context, requested *record,
	start func(context.Context, string, string) (string, error)) error {
	return r.beginScopeLaunchWithReady(ctx, requested, start, nil)
}

// onReady runs with r.mu held and must only publish state protected by that
// lock. This makes its watcher and the ready record visible together.
func (r *Runtime) beginScopeLaunchWithReady(ctx context.Context, requested *record,
	start func(context.Context, string, string) (string, error), onReady func(*record)) error {
	if requested == nil || !requested.valid(requested.Name) || requested.Phase != "creating" ||
		requested.ScopeNonce != "" || requested.ScopeInvocation != "" || start == nil {
		return errors.New("box scope: invalid launch request")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	rec := *requested
	r.mu.Lock()
	refuse := r.admissionClosedLocked() || r.unavailable || r.failed[requested.Name]
	prior := r.records[requested.Name]
	if prior == nil || *prior != *requested {
		refuse = true
	}
	for name, existing := range r.records {
		if name != requested.Name && existing.ID == requested.ID {
			refuse = true
		}
	}
	if refuse {
		r.mu.Unlock()
		return errors.New("box scope: runtime cannot reserve this name")
	}
	// Reserve before reading randomness or writing the intent so every
	// concurrent router name check sees this create in flight.
	// Never publish the mutable transaction value itself. Readers use mu,
	// while the launch changes rec between durable checkpoints.
	reservedState := rec
	r.records[rec.Name] = &reservedState
	r.mu.Unlock()

	var nonceBytes [16]byte
	if _, err := io.ReadFull(r.randomSource, nonceBytes[:]); err != nil {
		r.mu.Lock()
		r.records[rec.Name] = prior
		r.mu.Unlock()
		return errors.New("box scope: launch identity is unavailable")
	}
	rec.ScopeNonce = hex.EncodeToString(nonceBytes[:])
	if err := r.store.save(&rec); err != nil {
		// A failed atomic save may leave its outcome uncertain. Refuse every
		// name until a reload can establish the durable state.
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return errors.New("box scope: launch intent could not be saved")
	}
	r.mu.Lock()
	closing := r.admissionClosedLocked()
	nonceState := rec
	r.records[rec.Name] = &nonceState
	r.mu.Unlock()
	clearUnstarted := func() error {
		// Clear only when the starter has not requested a host scope. Keep
		// reloadMu through the durable clear and in-memory publication.
		rec.ScopeNonce = ""
		if saveErr := r.store.save(&rec); saveErr != nil {
			// The first publication may have landed despite its error. A
			// second durable save resolves that uncertainty while the starter
			// is still known never to have run.
			if retryErr := r.store.save(&rec); retryErr != nil {
				r.mu.Lock()
				r.uncertainLaunch = true
				r.mu.Unlock()
				return errors.Join(errors.New("box scope: unlaunched intent could not be cleared"), saveErr, retryErr)
			}
		}
		r.mu.Lock()
		unlaunchedState := rec
		r.records[rec.Name] = &unlaunchedState
		r.mu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil || closing {
		if clearErr := clearUnstarted(); clearErr != nil {
			return clearErr
		}
		return errors.New("box scope: launch was cancelled before start")
	}
	abort := func(reason string) error {
		// Withdraw this launch's watcher before the unlocked scope stop, so
		// the gateway refuses the scope's bindings while the stop runs.
		r.mu.Lock()
		if watched, ok := r.watchedScopes[rec.Name]; ok &&
			watched == (scopeIdentity{id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation}) {
			delete(r.watchedScopes, rec.Name)
		}
		r.mu.Unlock()
		updated, stopErr := r.stopRecordScope(&rec, "error")
		r.mu.Lock()
		stoppedState := *updated
		r.records[rec.Name] = &stoppedState
		if stopErr != nil {
			r.unavailable = true
		}
		r.mu.Unlock()
		return errors.Join(errors.New(reason), stopErr)
	}

	invocation, startErr := start(ctx, rec.ID, rec.ScopeNonce)
	if invocation == "" && errors.Is(startErr, errBoxScopeNeverStarted) {
		return errors.Join(startErr, clearUnstarted())
	}
	if !validScopeInvocation(invocation) {
		// A starter that returns no valid InvocationID may have requested a
		// unit that becomes visible later. An absent unit now cannot prove
		// there will never be one. Keep the nonce and close admission.
		r.mu.Lock()
		r.uncertainLaunch = true
		r.unavailable = true
		r.mu.Unlock()
		revokeErr := r.revokeSecretSession(rec.ID)
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		stopErr := r.scopeStopper(stopCtx, rec.ID, rec.ScopeNonce, "")
		cancel()
		rec.Phase = "uncertain"
		saveErr := r.store.save(&rec)
		r.mu.Lock()
		uncertainState := rec
		r.records[rec.Name] = &uncertainState
		if revokeErr == nil && stopErr == nil && saveErr == nil && len(r.failed) == 0 {
			r.scopeIsolated = map[string]bool{rec.Name: true}
			// The stop attempt found no owned live unit, and the uncertain
			// identity is durable. A delayed start may still appear, so its
			// name remains quarantined. Keep Box admission closed through
			// unavailable, but allow the router to prove that an unrelated
			// name belongs only to another backend.
			r.uncertainLaunch = false
		}
		r.mu.Unlock()
		return errors.Join(errors.New("box scope: launch identity is uncertain"), revokeErr, stopErr, saveErr)
	}
	rec.ScopeInvocation = invocation
	if err := r.store.save(&rec); err != nil {
		startErr = errors.New("box scope: invocation identity could not be saved")
	} else {
		r.mu.Lock()
		invocationState := rec
		r.records[rec.Name] = &invocationState
		r.mu.Unlock()
	}
	if startErr != nil || ctx.Err() != nil {
		return abort("box scope: launch did not complete")
	}

	r.mu.Lock()
	closing = r.admissionClosedLocked()
	r.mu.Unlock()
	if closing {
		return abort("box scope: runtime is closing")
	}
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	if err := r.store.save(&rec); err != nil {
		// A live scope must be stopped before a failed ready publication can
		// release the name. The old creating record still holds its nonce.
		rec.Phase = "creating"
		return abort("box scope: ready state could not be saved")
	}
	r.mu.Lock()
	closing = r.admissionClosedLocked()
	readyState := rec
	if !rec.Restarting && onReady != nil {
		// Publish the watcher under the same lock as the ready record, so
		// no gateway read sees this ready scope without its watcher. A
		// restart publishes its watcher only with the completed record
		// below; until then admission refuses the ready scope.
		onReady(&readyState)
	}
	r.records[rec.Name] = &readyState
	r.mu.Unlock()
	if closing || ctx.Err() != nil {
		return abort("box scope: launch was cancelled after ready save")
	}
	if !rec.Restarting {
		return nil
	}
	// The first ready save retains the recovery marker until every abort
	// condition has been checked. A second durable save is the success
	// boundary: a crash before it recovers the prior stopped identity; a
	// crash afterward recovers an ordinary ready scope.
	completed := rec
	completed.Restarting = false
	if completed.PendingPolicyDigest != "" {
		completed.RepoPolicyDigest = completed.PendingPolicyDigest
		completed.PendingPolicyDigest = ""
	}
	if err := r.store.save(&completed); err != nil {
		return abort("box scope: completed restart could not be saved")
	}
	r.mu.Lock()
	completedState := completed
	if onReady != nil {
		onReady(&completedState)
	}
	r.records[rec.Name] = &completedState
	closing = r.admissionClosedLocked()
	r.mu.Unlock()
	if closing || ctx.Err() != nil {
		return abort("box scope: launch was cancelled after restart save")
	}
	return nil
}
