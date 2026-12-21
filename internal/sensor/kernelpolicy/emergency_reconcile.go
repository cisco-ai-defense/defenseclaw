// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// The Emergency Stop's apply step. It runs inside every pass in observe and
// enforce (after the listing, before the plan) and, in consume, on its own
// when the root CLI pokes the helper (SIGUSR1), at start, when the event
// stream sees Tetragon again and on a timer that exists only while a stop
// is engaged. It touches emergency-family names only, and nothing else in
// the controller touches them: the demote, promote, retain, failSafe and
// delete steps of the controls skip the family.

// Poke asks for an Emergency Stop pass now (the root CLI's SIGUSR1 on engage
// and release). It never blocks; pokes that arrive during a pass collapse
// into one more pass.
func (c *Controller) Poke() {
	select {
	case c.poke <- struct{}{}:
	default:
	}
}

// recordedEmergency are the emergency-family names this helper recorded.
func (c *Controller) recordedEmergency() []string {
	var out []string
	for _, name := range sortedKeys(c.recorded) {
		if family, _ := FamilyOfName(name); isEmergencyFamily(family) {
			out = append(out, name)
		}
	}
	return out
}

// emergencyDemand reads the Emergency Stop store (disengaged when the layer
// is absent).
func (c *Controller) emergencyDemand() EmergencyDemand {
	if c.cfg.Emergency == nil {
		return EmergencyDemand{}
	}
	return c.cfg.Emergency(c.cfg.Now())
}

// reconcileEmergency makes Tetragon hold exactly the emergency policy the
// demand asks for: add before delete, and on release or expiry delete at
// once. A replacement that fails to load leaves the previous deny in place
// (an engaged stop errs toward enforcement); a full release never waits on
// anything.
func (c *Controller) reconcileEmergency(ctx context.Context, g guardedClient, agent Agent, listed []LoadedPolicy, demand EmergencyDemand) {
	now := c.cfg.Now()
	c.emergencyExpiry = demand.NextExpiry
	byName := map[string]LoadedPolicy{}
	for _, lp := range listed {
		byName[lp.Name] = lp
	}
	prev := c.st.Emergency
	overridden := uint64(0)
	if prev != nil {
		overridden = prev.OverriddenEpoch
	}

	// A recorded name Tetragon no longer lists: a Tetragon restart (its pid
	// changed; the policy is added again below) or an operator's delete
	// (honored until the epoch changes).
	for _, name := range sortedApplied(c.st.Applied) {
		applied := c.st.Applied[name]
		if !isEmergencyFamily(applied.Family) {
			continue
		}
		_, present := byName[name]
		switch {
		case applied.PID != agent.PID, applied.Pending:
			if present {
				applied.PID, applied.Pending = agent.PID, false
				c.st.Applied[name] = applied
			} else {
				delete(c.st.Applied, name)
			}
		case !present:
			delete(c.st.Applied, name)
			overridden = demand.Epoch
			if prev != nil && prev.Epoch != 0 {
				overridden = prev.Epoch
			}
			c.change(Change{Event: EventOperatorOverride, Policy: name, Family: FamilyEmergency, Reason: string(OverrideDeleted)})
		}
	}
	for _, name := range c.recordedEmergency() {
		if _, present := byName[name]; !present {
			c.forgetLoaded(name)
		}
	}
	c.syncTally()
	if overridden != demand.Epoch {
		// A new engage or release is a new intent: the operator's delete of
		// the previous epoch's policy does not carry over.
		overridden = 0
	}

	status := EmergencyStatus{Epoch: demand.Epoch, NotApplicable: len(demand.NotApplicable), OverriddenEpoch: overridden}
	var want *Policy
	switch {
	case !demand.Engaged && !demand.Active():
		// Disengaged: nothing to load, and the status goes away.
	case demand.Invalid:
		status.State, status.Reason = EmergencyNotApplicable, ReasonEmergencyStateInvalid
	case !demand.Active():
		status.State, status.Reason = EmergencyNotApplicable, ReasonEmergencyScopeNotKernel
		if demand.BelowKernel == len(demand.NotApplicable) {
			status.Reason = ReasonEmergencyModeNotReached
		}
	default:
		status.Mode = string(demand.StrictestMode())
		status.DirectiveIDs = demand.DirectiveIDs()
		if len(status.DirectiveIDs) > emergencystop.MaxCorrelationDirectiveIDs {
			status.DirectiveIDs = status.DirectiveIDs[:emergencystop.MaxCorrelationDirectiveIDs]
		}
		status.ExpiresAt = demand.NextExpiry
		if reason := emergencyGate(c.cfg.Intent.Mode, agent); reason != "" {
			status.State, status.Reason = EmergencyUnavailable, reason
			break
		}
		compiled := compileEmergency(EmergencyInput{
			Demand: demand, Enrollment: c.enrollment, Installs: c.installs, Roots: c.roots.Roots,
			FS: c.cfg.FS, OwnBinaries: c.cfg.EmergencyOwnBinaries,
		})
		status.Notes, status.Global, status.UIDs = compiled.Notes, compiled.Global, compiled.UIDs
		if compiled.Policy == nil {
			status.State, status.Reason = EmergencyNotApplicable, ReasonEmergencyNoNativeBinaries
			break
		}
		status.Policy = compiled.Policy.Name
		if overridden != 0 {
			status.State, status.Reason = EmergencyOverridden, ReasonEmergencyOperatorDeleted
			break
		}
		want = compiled.Policy
	}

	loaded := false
	if want != nil {
		lp, present := byName[want.Name]
		switch {
		case present && !c.recorded[want.Name]:
			// A policy of this name that this helper did not load: never
			// touched, never counted as ours.
			status.State, status.Reason = EmergencyUnavailable, ReasonEmergencyForeignName
			c.warn(WarnForeignName + ":" + want.Name)
		case present && (lp.State == StateLoadError || lp.State == StateError):
			if now.Before(c.retryAt[want.Name]) {
				status.State, status.Reason = EmergencyPending, ReasonEmergencyLoadFailed
				break
			}
			c.retryAt[want.Name] = now.Add(c.cfg.Intervals.RetryBackoff)
			if err := c.remove(ctx, g, want.Name, true); err != nil {
				status.State, status.Reason = EmergencyPending, ReasonEmergencyLoadFailed
				break
			}
			present = false
		case present && lp.State == StateEnabled && !lp.Mode.Enforcing():
			// An operator moved it to monitor: reported, never fought.
			status.State, status.Reason = EmergencyOverridden, ReasonEmergencyOperatorMonitor
			loaded = true
		case present:
			status.State, loaded = EmergencyEnforcing, true
		}
		if !present && status.State == "" {
			if err := c.load(ctx, g, agent, *want); err != nil {
				status.State, status.Reason = EmergencyPending, ReasonEmergencyLoadFailed
			} else {
				status.State, loaded = EmergencyEnforcing, true
			}
		}
	}

	// Delete every other emergency name: after the replacement loaded, or
	// at once when nothing is wanted (release, expiry, a scope the kernel
	// layer does not take, an unmet requirement).
	for _, name := range c.recordedEmergency() {
		if want != nil && name == want.Name {
			continue
		}
		if want != nil && !loaded {
			continue
		}
		_, present := byName[name]
		if err := c.remove(ctx, g, name, present); err != nil && status.State == EmergencyEnforcing {
			status.Notes = addUnique(status.Notes, ReasonEmergencyLoadFailed+":stale_not_removed")
		}
	}
	c.emergencyWant = want
	if status.State == EmergencyUnavailable || status.State == EmergencyPending {
		c.warn(WarnEmergencyStop + ":" + status.State + ":" + status.Reason)
	}
	c.setEmergencyStatus(status)
}

// WarnEmergencyStop:<state>:<reason> is an engaged Emergency Stop the
// kernel layer could not enforce (unavailable) or not yet (pending).
const WarnEmergencyStop = "kernel_emergency_stop"

// setEmergencyStatus publishes the layer's status; State "" is disengaged
// and removes it.
func (c *Controller) setEmergencyStatus(status EmergencyStatus) {
	if status.State == "" {
		c.st.Emergency = nil
		return
	}
	status.ChangedAt = c.cfg.Now().UTC()
	if prev := c.st.Emergency; prev != nil && prev.sameAs(status) {
		status.ChangedAt = prev.ChangedAt
	}
	c.st.Emergency = &status
}

// noteEmergencyUnreachable marks an engaged layer unavailable while the
// helper cannot reach Tetragon: what is loaded keeps running, unconfirmed.
func (c *Controller) noteEmergencyUnreachable() {
	if c.st.Emergency == nil || (c.st.Emergency.State != EmergencyEnforcing && c.st.Emergency.State != EmergencyPending) {
		return
	}
	status := *c.st.Emergency
	status.State, status.Reason = EmergencyUnavailable, WarnTetragonUnavailable
	c.setEmergencyStatus(status)
}

// emergencyExpiryWait is how long until the earliest kernel directive
// expires (observe and enforce, whose reconcile ticker covers the rest);
// false while none will.
func (c *Controller) emergencyExpiryWait() (time.Duration, bool) {
	if c.emergencyExpiry.IsZero() {
		return 0, false
	}
	wait := c.emergencyExpiry.Sub(c.cfg.Now()) + emergencyExpirySlack
	if wait < emergencyExpirySlack {
		wait = emergencyExpirySlack
	}
	return wait, true
}

// emergencyRetireWait is consume's re-check while a stop is engaged: the
// reconcile interval (to put the policy back after a Tetragon restart and
// to notice a release whose poke was lost), or the next expiry if sooner.
// false while disengaged: consume then runs no timer at all.
func (c *Controller) emergencyRetireWait() (time.Duration, bool) {
	if c.st.Emergency == nil {
		return 0, false
	}
	wait := c.cfg.Intervals.Reconcile
	if expiry, ok := c.emergencyExpiryWait(); ok && expiry < wait {
		wait = expiry
	}
	return wait, true
}

// keepOnRetire is the consume retire step's exception: the Emergency Stop's
// own policy, which emergencyRetirePass owns. Off retires it with the rest.
func (c *Controller) keepOnRetire(name string) bool {
	if c.cfg.Intent.Mode != ModeConsume || c.cfg.Emergency == nil {
		return false
	}
	family, _ := FamilyOfName(name)
	return isEmergencyFamily(family)
}

// retirable counts the recorded names the retire step should delete.
func (c *Controller) retirable() int {
	n := 0
	for name := range c.recorded {
		if !c.keepOnRetire(name) {
			n++
		}
	}
	return n
}

// emergencyRetirePass is the Emergency Stop's pass in consume and off. A
// disengaged store with nothing recorded costs one read of it and no
// Tetragon call.
func (c *Controller) emergencyRetirePass(ctx context.Context, trigger string) {
	demand := c.emergencyDemand()
	if !demand.Engaged && len(c.recordedEmergency()) == 0 {
		c.emergencyExpiry, c.emergencyWant = time.Time{}, nil
		if c.st.Emergency != nil {
			c.st.Emergency = nil
			c.persist()
		}
		return
	}
	if c.cfg.Intent.Mode == ModeOff {
		// Off never adds a policy; the retire step removes recorded ones.
		c.reconcileEmergencyOffline(demand, ReasonEmergencyModeOff)
		c.persist()
		return
	}
	// The cleanup of an uninstall or rollback holds this lock; an add must
	// never race it.
	unlock, err := tryLock(c.cfg.Dirs)
	if err != nil {
		reason := ReasonEmergencyReconcilerBusy
		if !errors.Is(err, ErrReconcilerRunning) {
			reason = err.Error()
		}
		c.reconcileEmergencyOffline(demand, reason)
		c.persist()
		return
	}
	defer unlock()
	c.reloadRecord()
	dial := c.cfg.EmergencyDial
	if dial == nil {
		dial = c.cfg.Dial
	}
	callCtx, cancel := context.WithTimeout(ctx, c.cfg.Intervals.Call)
	defer cancel()
	unreachable := func(err error) {
		c.cfg.Logger.Warn("emergency stop: tetragon unreachable", "trigger", trigger, "error", err)
		c.reconcileEmergencyOffline(demand, WarnTetragonUnavailable)
		c.persist()
	}
	client, closeFn, err := dial(callCtx)
	if err != nil {
		unreachable(err)
		return
	}
	if closeFn != nil {
		defer closeFn()
	}
	g := guardEmergency(client, c.mayTouch)
	agent, err := g.Agent(callCtx)
	if err != nil {
		unreachable(err)
		return
	}
	listed, err := g.ListTracingPolicies(callCtx)
	if err != nil {
		unreachable(err)
		return
	}
	if c.cfg.Enrollment != nil {
		if enrollment, err := c.cfg.Enrollment(); err == nil {
			c.enrollment = enrollment
		}
	}
	c.installs = ResolveInstalls(c.cfg.FS, c.enrollment, ResolveOptions{ExtraPrefixes: c.cfg.ExtraPrefixes})
	if procs, err := c.cfg.Procs(c.enrollment.Has); err == nil {
		c.roots = c.tracker.Update(c.cfg.FS, procs, c.installs, c.enrollment)
	}
	c.reconcileEmergency(callCtx, g, agent, listed, demand)
	c.cfg.Logger.Info("emergency stop kernel pass", "trigger", trigger, "epoch", demand.Epoch,
		"state", emergencyStateOf(c.st.Emergency), "directives", len(demand.Directives))
	c.persist()
}

// reconcileEmergencyOffline publishes the status of a pass that could not
// reach Tetragon (or may not, in off).
func (c *Controller) reconcileEmergencyOffline(demand EmergencyDemand, reason string) {
	c.emergencyExpiry = demand.NextExpiry
	if !demand.Engaged {
		if len(c.recordedEmergency()) == 0 {
			c.st.Emergency = nil
		}
		return
	}
	status := EmergencyStatus{Epoch: demand.Epoch, NotApplicable: len(demand.NotApplicable), State: EmergencyUnavailable, Reason: reason}
	if prev := c.st.Emergency; prev != nil {
		status.OverriddenEpoch, status.Policy = prev.OverriddenEpoch, prev.Policy
	}
	if demand.Active() {
		status.Mode, status.DirectiveIDs, status.ExpiresAt = string(demand.StrictestMode()), demand.DirectiveIDs(), demand.NextExpiry
	} else {
		status.State, status.Reason = EmergencyNotApplicable, ReasonEmergencyScopeNotKernel
		if demand.Invalid {
			status.Reason = ReasonEmergencyStateInvalid
		} else if demand.BelowKernel == len(demand.NotApplicable) {
			status.Reason = ReasonEmergencyModeNotReached
		}
	}
	c.setEmergencyStatus(status)
}

func emergencyStateOf(s *EmergencyStatus) string {
	if s == nil {
		return "off"
	}
	return s.State
}

// guardEmergency is consume's allowlist for the Emergency Stop's own pass:
// the consume reads, Delete of a recorded name, and Add of an
// emergency-family policy only. Configure is never needed (the policy is
// rendered enforce; a new scope is a new name).
func guardEmergency(inner Client, mayTouch func(string) bool) guardedClient {
	g := guard(inner, ModeConsume, mayTouch)
	g.allowed[RPCAdd] = true
	g.emergencyOnly = true
	return g
}

// emergencyOnlyAdd refuses any document that is not an emergency-family
// policy, for a guard that may add only those.
func emergencyOnlyAdd(yaml []byte) error {
	tp, err := decodePolicy(stripComments(yaml))
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrRPCNotAllowed, RPCAdd, err)
	}
	if family, ok := FamilyOfName(tp.Metadata.Name); !ok || !isEmergencyFamily(family) {
		return fmt.Errorf("%w: %s %q is not an emergency policy", ErrRPCNotAllowed, RPCAdd, tp.Metadata.Name)
	}
	return nil
}
