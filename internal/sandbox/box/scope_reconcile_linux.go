//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"time"
)

var errDelayedBoxScope = errors.New("box scope: ambiguous launch remains quarantined")

// stopRecordScope is shared by startup recovery and orderly daemon shutdown.
// Identity is retained in memory and on disk until both kill and the durable
// record update succeed, so a later recovery can retry an uncertain stop.
func (r *Runtime) stopRecordScope(rec *record, phase string) (*record, error) {
	// Disable the helper capability before the potentially slow cgroup stop.
	// A failed stop must never leave this daemon serving the old credential.
	revokeErr := r.revokeSecretSession(rec.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	stopErr := r.scopeStopper(ctx, rec.ID, rec.ScopeNonce, rec.ScopeInvocation)
	cancel()
	// A failed stop still cuts off this binding's ingress routes. The record
	// and name remain held until both scope and credential cleanup succeed.
	bindingErr := r.revokeBoxBindings(rec.ID, rec.Name, rec.BindingID)
	err := errors.Join(revokeErr, stopErr, bindingErr)
	updated := *rec
	if rec.Phase == "uncertain" || (rec.ScopeNonce != "" && rec.ScopeInvocation == "") {
		// A crash can occur after the manager starts the unit but before its
		// InvocationID is saved. An absent unit now cannot rule out a
		// delayed user-manager start. Keep the nonce on disk and refuse this
		// Box name and Box admission until explicit remediation. A complete
		// record inventory can still exclude unrelated backend names.
		if err == nil {
			return &updated, errDelayedBoxScope
		}
		return &updated, errors.Join(errDelayedBoxScope, err)
	}
	updated.Phase = "error"
	if err == nil {
		candidate := updated
		candidate.Phase = phase
		candidate.ScopeInvocation = ""
		candidate.ScopeNonce = ""
		candidate.BindingID = ""
		if phase == "stopped" {
			candidate.Restarting = false
			candidate.PendingPolicyDigest = ""
		}
		err = r.store.save(&candidate)
		if err == nil {
			updated = candidate
		}
	}
	return &updated, err
}

// reconcileRecordLoad runs before a load is published. A previous daemon's
// scope must be stopped and its helper revoked before any name is served.
func (r *Runtime) reconcileRecordLoad(loaded *recordLoad) {
	for _, rec := range loaded.records {
		r.mu.Lock()
		watched, watching := r.watchedScopes[rec.Name]
		memory := r.records[rec.Name]
		stillReady := memory != nil && memory.Phase == "ready" && watched == (scopeIdentity{
			id: memory.ID, nonce: memory.ScopeNonce, invocation: memory.ScopeInvocation,
		})
		r.mu.Unlock()
		if watching && stillReady && rec.Phase == "ready" && watched == (scopeIdentity{
			id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation,
		}) {
			// This daemon owns and still watches this exact live scope.
			// Recovery stops only scopes left by another daemon or whose
			// durable identity no longer matches the watched one.
			continue
		}
		if rec.Restarting && rec.ScopeInvocation == "" && rec.ScopeNonce == "" {
			r.restoreLoadedRestart(rec, loaded)
			r.reconcileMemoryScope(rec, loaded)
			continue
		}
		// A creating record with neither identity was saved before scope
		// entry. There is no process to stop, but its name remains held.
		if rec.ScopeInvocation == "" && rec.ScopeNonce == "" && rec.Phase != "ready" {
			r.reconcileMemoryScope(rec, loaded)
			continue
		}
		phase := "error"
		// A complete creation-policy provenance lets Start recheck the
		// policy and credentials after a daemon crash. Keep the prior home
		// only when the scope was proven stopped first.
		if rec.Phase == "ready" && rec.Options != nil && rec.RepoPolicyDigest != "" {
			phase = "stopped"
		}
		before := *rec
		updated, err := r.stopRecordScope(rec, phase)
		if err == nil && before.ScopeNonce != "" && before.ScopeInvocation != "" &&
			updated.ScopeNonce == "" && updated.ScopeInvocation == "" {
			if loaded.stoppedScopes == nil {
				loaded.stoppedScopes = make(map[string]scopeIdentity)
			}
			loaded.stoppedScopes[rec.Name] = scopeIdentity{
				id: before.ID, nonce: before.ScopeNonce, invocation: before.ScopeInvocation,
			}
		}
		if err != nil {
			loaded.unavailable = true
			loaded.scopeAttemptFailed = true
			if err == errDelayedBoxScope && before.Phase == "uncertain" &&
				before.ScopeInvocation == "" && validScopeInvocation(before.ScopeNonce) {
				if loaded.scopedUncertain == nil {
					loaded.scopedUncertain = make(map[string]bool)
				}
				loaded.scopedUncertain[rec.Name] = true
			} else {
				loaded.otherUnavailable = true
			}
			r.logf("box runtime: recovered scope could not be reconciled for %s", rec.Name)
		}
		*rec = *updated
		if err == nil && rec.Restarting && rec.ScopeInvocation == "" && rec.ScopeNonce == "" {
			r.restoreLoadedRestart(rec, loaded)
		}
		r.reconcileMemoryScope(rec, loaded)
	}
}

// reconcileMemoryScope handles a save that published a stopped/error record
// but reported failure after publication. The previous in-memory identity
// remains authoritative until this process stops that exact scope again.
func (r *Runtime) reconcileMemoryScope(rec *record, loaded *recordLoad) {
	if rec.ScopeNonce != "" || rec.ScopeInvocation != "" ||
		(rec.Phase != "stopped" && rec.Phase != "error") {
		return
	}
	r.mu.Lock()
	existing := r.records[rec.Name]
	wasUnavailable := r.unavailable
	var prior record
	if existing != nil {
		prior = *existing
	}
	r.mu.Unlock()
	if !wasUnavailable || existing == nil || prior.ID != rec.ID ||
		prior.ScopeNonce == "" || prior.ScopeInvocation == "" {
		return
	}
	identity := scopeIdentity{id: prior.ID, nonce: prior.ScopeNonce, invocation: prior.ScopeInvocation}
	if stopped, ok := loaded.stoppedScopes[rec.Name]; ok && stopped == identity {
		return
	}
	updated, err := r.stopRecordScope(&prior, rec.Phase)
	if err != nil {
		loaded.globalUnavailable()
		loaded.scopeAttemptFailed = true
		r.logf("box runtime: in-memory scope could not be reconciled for %s", rec.Name)
		return
	}
	*rec = *updated
	if loaded.stoppedScopes == nil {
		loaded.stoppedScopes = make(map[string]scopeIdentity)
	}
	loaded.stoppedScopes[rec.Name] = identity
}

// restoreLoadedRestart closes a crash window after a stopped Box saved a
// fresh creating intent. A missing nonce proves the scope was never entered;
// a cleared nonce after stopRecordScope proves it was stopped. Both cases
// may retain the old home without trusting a partial rendered policy.
func (r *Runtime) restoreLoadedRestart(rec *record, loaded *recordLoad) {
	if rec.Phase != "creating" && rec.Phase != "error" {
		loaded.globalUnavailable()
		return
	}
	if err := r.revokeSecretSession(rec.ID); err != nil {
		loaded.globalUnavailable()
		return
	}
	indexed, hasIndex := loaded.bindingIndexes[rec.ID]
	if err := r.revokeBoxBindingsOwned(indexed, hasIndex, rec.ID, rec.Name, rec.BindingID); err != nil {
		loaded.globalUnavailable()
		return
	}
	candidate := *rec
	candidate.Phase = "stopped"
	candidate.Restarting = false
	candidate.PendingPolicyDigest = ""
	candidate.BindingID = ""
	if err := r.store.save(&candidate); err != nil {
		loaded.globalUnavailable()
		return
	}
	*rec = candidate
}
